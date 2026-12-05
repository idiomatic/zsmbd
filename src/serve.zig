//! `zsmbd serve`: runs libsmbd on the store until SIGTERM or SIGINT, with
//! the control socket's hooks and libsmbd's host (shares and NT hashes from
//! the store, its log to std.log). zsmbd's unit tests never reach this
//! file, which would pull libsmbd's tests into their binary.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const store = @import("store/store.zig");
const Db = store.Db;
const auth = @import("policy/auth.zig");
const ephemeral = @import("policy/ephemeral.zig");
const control = @import("control/control.zig");
const smbd = @import("smbd.zig");
const cli = @import("cli.zig");
const Cli = cli.Cli;
const shutdown = @import("shutdown.zig");

pub fn run(c: *Cli) !void {
    var smb_addr: []const u8 = cli.defaultSmbPort(std.c.geteuid());
    var spec: ephemeral.Spec = .init(c.gpa);
    defer spec.deinit();
    while (c.next()) |opt| {
        if (std.mem.eql(u8, opt, "--smb"))
            smb_addr = try c.need()
        else if (std.mem.eql(u8, opt, "--share"))
            spec.addShare(try c.need()) catch |e| return badSpec(opt, e)
        else
            return error.Usage;
    }
    if (c.db.users == null) {
        const buf = try c.gpa.alloc(u8, max_stdin + 1);
        defer cli.freeSecret(c, buf);
        const text = try readStdin(c, buf);
        spec.addText("stdin", text) catch |e| return badSpec("--users -", e);
    }
    for (spec.shares.items) |x| c.db.addEphemeralShare(x) catch |e| return refused("--share", x.name, e);
    for (spec.logins.items) |l| c.db.addEphemeralUser(l.name, l.nt_hash) catch |e| return refused("--users -", l.name, e);

    const saddr = try cli.parseAddr(smb_addr, "0.0.0.0");
    raiseDescriptorLimit();

    const settings = try auth.serverSettings(c.gpa, c.db);
    defer settings.free(c.gpa);
    var srv: smbd.Server = try .init(c.gpa, c.io, storeHost(c.db), smbConfig(settings));
    defer srv.deinit();
    var listener = saddr.listen(c.io, .{ .reuse_address = true }) catch |e| {
        std.log.err("cannot listen for SMB on {f}: {s} (ports below 1024 need root; try --smb 4450)", .{ saddr, @errorName(e) });
        return e;
    };
    defer listener.deinit(c.io);
    // The bound address: port 0 becomes a real one (zsmbt reads it here).
    std.log.info("zsmbd: SMB on {f} as {s}", .{ listener.socket.address, srv.cfg.server_name });
    if (!smbd.hardware_aes) std.log.warn("this build has no AES instructions (CPU {s}), so signing and encryption are slow; if this CPU has them, rebuild with -Dcpu=native", .{@import("builtin").cpu.model.name});

    var sv: Serving = .{ .c = c, .srv = &srv };
    sv.warnGuestShares();

    var control_socket: ?*control.Listener = null;
    if (c.control) |path| {
        if (control.Listener.start(c.gpa, c.io, path, sv.hooks())) |l| {
            control_socket = l;
            std.log.info("zsmbd: control socket {s}", .{path});
        } else |e| std.log.warn("no control socket at {s}: {s}; CLI changes reach clients on their next connection", .{ path, @errorName(e) });
    }
    defer if (control_socket) |l| l.stop();
    try shutdown.install();
    try srv.start(&listener);
    var watcher = c.io.concurrent(stopOnSignal, .{ c.io, &srv }) catch |e| {
        srv.stop();
        return e;
    };
    srv.wait() catch {};
    // A signal stopped the SMB server: its clients are gone and their
    // opens closed.
    watcher.await(c.io);
    std.log.info("zsmbd: stopped", .{});
}

/// Set the soft descriptor limit to the most the process can open, so
/// libsmbd's caps on file opens, which follow the soft limit, grow with
/// it (many hosts start services at 256 or 1,024). Says nothing unless it
/// fails.
fn raiseDescriptorLimit() void {
    const lim = std.posix.getrlimit(.NOFILE) catch |e| return std.log.warn("descriptor limit not raised: {s}", .{@errorName(e)});
    const want = @min(lim.max, maxDescriptors());
    if (want == lim.cur) return;
    std.posix.setrlimit(.NOFILE, .{ .cur = want, .max = lim.max }) catch |e| {
        // setrlimit(2), COMPATIBILITY: macOS may refuse more than OPEN_MAX.
        const fallback = @min(lim.max, darwin_open_max);
        if (is_darwin and fallback > lim.cur) {
            if (std.posix.setrlimit(.NOFILE, .{ .cur = fallback, .max = lim.max })) return else |_| {}
        }
        std.log.warn("descriptor limit stays {d}, not {d}: {s}", .{ lim.cur, want, @errorName(e) });
    };
}

const is_darwin = @import("builtin").os.tag.isDarwin();

/// <sys/syslimits.h>'s OPEN_MAX.
const darwin_open_max = 10240;

/// The most descriptors the process can open: elsewhere the hard limit;
/// on macOS also `kern.maxfilesperproc`, where opens stop whatever the
/// limits say (it takes a soft limit above it, even an unlimited one, so
/// a soft limit above it is lowered to it, and libsmbd reads a real one).
fn maxDescriptors() u64 {
    if (!is_darwin) return std.math.maxInt(u64);
    var n: c_int = 0;
    var len: usize = @sizeOf(c_int);
    if (std.c.sysctlbyname("kern.maxfilesperproc", &n, &len, null, 0) != 0 or n <= 0) return darwin_open_max;
    return @intCast(n);
}

fn stopOnSignal(io: Io, srv: *smbd.Server) void {
    shutdown.wait(io);
    srv.stop();
}

fn smbConfig(s: auth.ServerSettings) smbd.Config {
    return .{ .server_name = s.server_name, .workgroup = s.workgroup, .signing_required = s.signing_required, .encrypt = s.encrypt };
}

/// Reports an ephemeral entry the store refused; a failure, exit 1.
fn refused(opt: []const u8, name: []const u8, e: anyerror) error{Reported} {
    std.debug.print("zsmbd: {s} {s}: {s}\n", .{ opt, name, auth.describe(e) });
    return error.Reported;
}

/// Reports a bad `--share` or `--users -`; a usage error.
fn badSpec(opt: []const u8, e: anyerror) error{Usage} {
    std.debug.print("zsmbd: {s}: {s}\n", .{ opt, auth.describe(e) });
    return error.Usage;
}

/// The most `--users -` reads: about 15,000 users-file lines.
const max_stdin = 1024 * 1024;

/// All of stdin (the users file of `--users -`), read into `buf` (at least
/// `max_stdin + 1` bytes, allocated whole so no growth leaves a copy of
/// the hashes behind); the reader's own buffer is wiped after.
fn readStdin(c: *Cli, buf: []u8) ![]u8 {
    defer c.wipeStdin();
    const n = c.stdinReader().readSliceShort(buf) catch |e| {
        std.debug.print("zsmbd: --users -: cannot read stdin: {s}\n", .{@errorName(e)});
        return error.Reported;
    };
    if (n > max_stdin) {
        std.debug.print("zsmbd: --users -: more than {d} bytes on stdin\n", .{max_stdin});
        return error.Reported;
    }
    return buf[0..n];
}

// ---------------------------------------------------------------- control hooks

/// What the control socket's hooks need: the SMB server and the command
/// line's store.
const Serving = struct {
    c: *Cli,
    srv: *smbd.Server,

    fn hooks(s: *Serving) control.Hooks {
        return .{ .ctx = s, .share = share, .user = user, .settings = settings, .kick = kick, .users = users, .shares = shares, .activity = activity, .source = source };
    }

    fn from(ctx: ?*anyopaque) *Serving {
        return @ptrCast(@alignCast(ctx.?));
    }

    /// Share `name` changed in the store: warn, and drop the clients it
    /// shuts out.
    fn share(ctx: ?*anyopaque, name: []const u8) usize {
        const s = from(ctx);
        s.warnGuestShare(name);
        return s.srv.reconcileShare(name, .none) catch |e| {
            std.log.warn("share {s} changed, but its clients weren't checked: {s}", .{ name, @errorName(e) });
            return 0;
        };
    }

    fn user(ctx: ?*anyopaque, name: []const u8) usize {
        return from(ctx).srv.reconcileUser(name) catch |e| {
            std.log.warn("user {s} changed, but their clients weren't checked: {s}", .{ name, @errorName(e) });
            return 0;
        };
    }

    /// Re-reads the settings; a bad value keeps the old ones.
    fn settings(ctx: ?*anyopaque) void {
        const s = from(ctx);
        const new = auth.serverSettings(s.c.gpa, s.c.db) catch |e| return std.log.warn("settings not reloaded: {s}", .{@errorName(e)});
        defer new.free(s.c.gpa);
        s.srv.setConfig(smbConfig(new)) catch |e| return std.log.warn("settings not reloaded: {s}", .{@errorName(e)});
        s.warnGuestShares();
    }

    fn kick(ctx: ?*anyopaque, id: u64) bool {
        return from(ctx).srv.kick(id);
    }

    fn users(ctx: ?*anyopaque, gpa: Allocator) anyerror![]store.User {
        return from(ctx).c.db.listUsers(gpa);
    }

    fn shares(ctx: ?*anyopaque, gpa: Allocator) anyerror![]store.Share {
        return from(ctx).c.db.listShares(gpa);
    }

    /// Resolved at each request, as the CLI and console resolve theirs, so
    /// a file created or moved since the start compares alike.
    fn source(ctx: ?*anyopaque, gpa: Allocator, part: store.Part) anyerror!store.Source {
        return from(ctx).c.db.source(gpa, part);
    }

    /// One line of JSON, which the web console passes to its page unread.
    fn activity(ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
        var out: Io.Writer.Allocating = .init(gpa);
        errdefer out.deinit();
        try from(ctx).srv.writeActivity(gpa, &out.writer);
        try out.writer.writeByte('\n');
        return out.toOwnedSlice();
    }

    /// Warns about each guest share while signing is required.
    fn warnGuestShares(s: *Serving) void {
        if (!s.srv.signingRequired()) return;
        const all = s.c.db.listShares(s.c.gpa) catch return;
        defer store.freeShares(s.c.gpa, all);
        for (all) |sh| warnGuest(sh);
    }

    /// Warns if share `name` admits guests while signing is required.
    fn warnGuestShare(s: *Serving, name: []const u8) void {
        if (!s.srv.signingRequired()) return;
        const all = s.c.db.listShares(s.c.gpa) catch return;
        defer store.freeShares(s.c.gpa, all);
        for (all) |sh| if (std.ascii.eqlIgnoreCase(sh.name, name)) warnGuest(sh);
    }
};

/// Anonymous sessions can't sign, so while signing is required a guest
/// share admits no guests.
fn warnGuest(sh: store.Share) void {
    if (sh.guest_ok) std.log.warn("share {s} allows guests, but signing is required and anonymous sessions can't sign, so guests are refused; set signing_required = no to admit them", .{sh.name});
}

// ---------------------------------------------------------------- libsmbd's host

fn storeHost(db: *Db) smbd.Host {
    return .{ .ctx = db, .vtable = &.{ .listShares = hostShares, .ntHash = hostNtHash, .log = hostLog } };
}

fn hostDb(ctx: ?*anyopaque) *Db {
    return @ptrCast(@alignCast(ctx.?));
}

fn hostError(e: store.Error) smbd.Error {
    return if (e == error.OutOfMemory) error.OutOfMemory else error.HostFailed;
}

fn hostShares(ctx: ?*anyopaque, gpa: Allocator) smbd.Error![]smbd.Share {
    const stored = hostDb(ctx).listShares(gpa) catch |e| return hostError(e);
    defer gpa.free(stored);
    // The strings move to the new list.
    const out = gpa.alloc(smbd.Share, stored.len) catch {
        for (stored) |sh| sh.free(gpa);
        return error.OutOfMemory;
    };
    for (stored, out) |sh, *o| o.* = .{ .name = sh.name, .path = sh.path, .comment = sh.comment, .read_only = sh.read_only, .guest_ok = sh.guest_ok };
    return out;
}

fn hostNtHash(ctx: ?*anyopaque, name: []const u8) smbd.Error!?[16]u8 {
    return hostDb(ctx).ntHash(name) catch |e| hostError(e);
}

fn hostLog(_: ?*anyopaque, level: smbd.Level, conn_id: u64, kind: []const u8, msg: []const u8) void {
    const f = "[{d}] {s}: {s}";
    const args = .{ conn_id, kind, msg };
    switch (level) {
        .err => std.log.err(f, args),
        .warn => std.log.warn(f, args),
        .info => std.log.info(f, args),
    }
}
