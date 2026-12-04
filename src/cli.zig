//! zsmbd commands: run the server and manage users, shares, and settings.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Db = @import("store/store.zig").Db;
const db_mod = @import("store/store.zig");
const auth = @import("policy/auth.zig");
const web = @import("web/server.zig");
const smbd = @import("smbd.zig");
const ephemeral = @import("policy/ephemeral.zig");
const control = @import("control/control.zig");
const crypto = @import("shared/crypto.zig");

pub const usage =
    \\usage: zsmbd [--config FILE] [--users FILE|-] [--socket PATH] <command>
    \\       zsmbd --version
    \\
    \\  serve [--smb [ADDR:]PORT]    default: 0.0.0.0:445 (0.0.0.0:4450 as user)
    \\        [--web [ADDR:]PORT]    admin web console, off unless given
    \\        [--share NAME:PATH[:OPTIONS[:TEXT]]]    ephemeral
    \\  user list
    \\  user add LOGIN                 no password: can't sign in until one is set
    \\  user passwd LOGIN              prompts for the SMB password
    \\  user nopasswd LOGIN            clears it
    \\  user del LOGIN
    \\  share list
    \\  share add SHARE PATH           new shares only
    \\  share comment SHARE TEXT
    \\  share readonly SHARE
    \\  share readwrite SHARE
    \\  share guest SHARE              allow guests (no sign-in)
    \\  share noguest SHARE
    \\  share del SHARE
    \\  web start [[ADDR:]PORT]        start the web console of a running serve;
    \\                                 prints its sign-in link
    \\  web stop                       stop it
    \\  get [KEY]                      show settings
    \\  set KEY VALUE
    \\  hash [LOGIN]                   hash an SMB password; with LOGIN, print
    \\                                 a users-file line
    \\  help
    \\
    \\--config FILE keeps settings and shares in a plain-text file, and --users FILE
    \\keeps users in another; both may be edited by hand. user commands need
    \\--users, and share, get, and set need --config. serve keeps a part it has
    \\no file for in memory, so it ends with the run.
    \\--users - (serve only) reads users-file lines (name:nt_hash) from stdin:
    \\the only users, in memory, unchangeable until serve exits.
    \\Ephemeral shares (--share, repeatable; OPTIONS are ro, rw, guest, and
    \\noguest) live in memory, can't change, and can't take a stored share's name.
    \\Passwords are read from stdin, one per line, without echo at a terminal.
    \\A running serve is told of share, user, and setting changes through a control
    \\socket beside its first file (FILE.sock); --socket PATH moves it, none
    \\disables it. The web console signs in with a token, printed in a link
    \\when it starts; zsmbd web start prints it again.
    \\
;

/// The commands `run` takes, so main can reject others before opening a store.
pub const commands = [_][]const u8{ "serve", "user", "share", "web", "get", "set", "hash", "help" };

pub fn isCommand(s: []const u8) bool {
    for (commands) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

/// The usage header and the synopsis lines of `cmd` (with their continuation
/// lines), or all of the usage when `cmd` is not a command.
pub fn printUsage(w: *Io.Writer, cmd: ?[]const u8) Io.Writer.Error!void {
    const name = cmd orelse return w.writeAll(usage);
    if (!isCommand(name) or std.mem.eql(u8, name, "help")) return w.writeAll(usage);
    var it = std.mem.splitScalar(u8, usage, '\n');
    try w.print("{s}\n", .{it.first()});
    var in_cmd = false;
    while (it.next()) |l| {
        if (std.mem.startsWith(u8, l, "    ")) {
            // A continuation of the line before.
            if (in_cmd) try w.print("{s}\n", .{l});
            continue;
        }
        const t = std.mem.trimStart(u8, l, " ");
        in_cmd = l.len > t.len and std.mem.startsWith(u8, t, name) and (t.len == name.len or t[name.len] == ' ');
        if (in_cmd) try w.print("{s}\n", .{l});
    }
    try w.writeAll("Run `zsmbd help` for more.\n");
}

pub const Cli = struct {
    gpa: Allocator,
    io: Io,
    db: *Db,
    out: *Io.Writer,
    args: []const [:0]const u8,
    /// The control socket of a running `serve` on this store, if any.
    control: ?[]const u8 = null,
    pos: usize = 0,
    stdin_buf: [1024]u8 = undefined,
    stdin: ?Io.File.Reader = null,

    fn next(c: *Cli) ?[]const u8 {
        if (c.pos >= c.args.len) return null;
        defer c.pos += 1;
        return c.args[c.pos];
    }
    fn need(c: *Cli) ![]const u8 {
        return c.next() orelse error.Usage;
    }
};

pub fn run(c: *Cli) !void {
    const cmd = try c.need();
    if (std.mem.eql(u8, cmd, "serve")) return serve(c);
    if (std.mem.eql(u8, cmd, "user")) return userCmd(c);
    if (std.mem.eql(u8, cmd, "share")) return shareCmd(c);
    if (std.mem.eql(u8, cmd, "web")) return webCmd(c);
    if (std.mem.eql(u8, cmd, "get")) return getCmd(c);
    if (std.mem.eql(u8, cmd, "hash")) return hashCmd(c);
    if (std.mem.eql(u8, cmd, "set")) return setCmd(c);
    return error.Usage;
}

fn setCmd(c: *Cli) !void {
    const key = try c.need();
    const raw = try c.need();
    if (c.next() != null) return error.Usage;
    const value = try auth.normalizeSetting(key, raw);
    try c.db.setSetting(key, value);
    tell(c, "settings", "");
}

/// Prompts for an SMB password.
fn readPassword(c: *Cli) ![]u8 {
    std.debug.print("SMB password: ", .{});
    const stdin = Io.File.stdin();
    // One reader for the whole command, so consecutive lines aren't lost.
    if (c.stdin == null) c.stdin = stdin.reader(c.io, &c.stdin_buf);
    // At a terminal, don't echo the password.
    const saved: ?std.posix.termios = if (try stdin.isTty(c.io)) std.posix.tcgetattr(stdin.handle) catch null else null;
    if (saved) |t| {
        var quiet = t;
        quiet.lflag.ECHO = false;
        EchoGuard.arm(stdin.handle, t);
        std.posix.tcsetattr(stdin.handle, .FLUSH, quiet) catch {};
    }
    defer if (saved) |t| {
        std.posix.tcsetattr(stdin.handle, .FLUSH, t) catch {};
        EchoGuard.disarm();
    };
    const line = (try c.stdin.?.interface.takeDelimiter('\n')) orelse return error.EmptyPassword;
    // The line is in the reader's buffer; wipe it once copied.
    defer std.crypto.secureZero(u8, line);
    const pw = std.mem.trimEnd(u8, line, "\r");
    std.debug.print("\n", .{});
    return c.gpa.dupe(u8, pw);
}

/// Turns echo back on if SIGINT or SIGTERM ends the process at a password
/// prompt, then lets the signal do what it would have.
const EchoGuard = struct {
    var fd: std.posix.fd_t = -1;
    var mode: std.posix.termios = undefined;
    var old_int: std.posix.Sigaction = undefined;
    var old_term: std.posix.Sigaction = undefined;

    fn arm(tty: std.posix.fd_t, t: std.posix.termios) void {
        fd = tty;
        mode = t;
        const act: std.posix.Sigaction = .{ .handler = .{ .handler = handler }, .mask = std.posix.sigemptyset(), .flags = std.posix.SA.RESETHAND };
        std.posix.sigaction(.INT, &act, &old_int);
        std.posix.sigaction(.TERM, &act, &old_term);
    }

    fn disarm() void {
        std.posix.sigaction(.INT, &old_int, null);
        std.posix.sigaction(.TERM, &old_term, null);
        fd = -1;
    }

    fn handler(sig: std.posix.SIG) callconv(.c) void {
        // tcsetattr and raise are async-signal-safe.
        if (fd >= 0) std.posix.tcsetattr(fd, .FLUSH, mode) catch {};
        _ = std.c.write(2, "\n", 1);
        // RESETHAND restored the default, so this ends the process as the
        // signal would have.
        _ = std.c.raise(sig);
    }
};

fn freeSecret(c: *Cli, p: []const u8) void {
    std.crypto.secureZero(u8, @constCast(p));
    c.gpa.free(p);
}

fn userCmd(c: *Cli) !void {
    const sub = try c.need();
    if (std.mem.eql(u8, sub, "list")) {
        if (c.next() != null) return error.Usage;
        if (try listFromServe(c, .users)) return;
        const users = try c.db.listUsers(c.gpa);
        defer db_mod.freeUsers(c.gpa, users);
        return writeUsers(c.out, users);
    }
    const login = try c.need();
    if (c.next() != null) return error.Usage;
    if (std.mem.eql(u8, sub, "add")) {
        if (try c.db.findUser(c.gpa, login)) |u| {
            c.gpa.free(u.name);
            return error.UserExists;
        }
        try auth.addUser(c.db, login);
    } else if (std.mem.eql(u8, sub, "nopasswd")) {
        try auth.clearPassword(c.gpa, c.db, login);
    } else if (std.mem.eql(u8, sub, "passwd")) {
        c.gpa.free((try c.db.findUser(c.gpa, login) orelse return error.NotFound).name);
        const pw = try readPassword(c);
        defer freeSecret(c, pw);
        try auth.setPassword(c.gpa, c.db, login, pw);
    } else if (std.mem.eql(u8, sub, "del")) {
        try auth.deleteUser(c.db, login);
    } else return error.Usage;
    tell(c, "user", login);
}

/// Prints a users-file line, or the NT hash alone, for a users file on
/// another machine. Uses no store: `c.db` is unset.
fn hashCmd(c: *Cli) !void {
    const name = c.next();
    if (c.next() != null) return error.Usage;
    if (name) |n| try auth.validateUserName(n);
    const pw = try readPassword(c);
    defer freeSecret(c, pw);
    try auth.validatePassword(pw);
    const nt = try crypto.ntHash(c.gpa, pw);
    if (name) |n| {
        const line = try db_mod.userLine(c.gpa, n, nt);
        defer freeSecret(c, line);
        return c.out.writeAll(line);
    }
    try c.out.print("{s}\n", .{std.fmt.bytesToHex(nt, .lower)});
}

fn shareCmd(c: *Cli) !void {
    const sub = try c.need();
    if (std.mem.eql(u8, sub, "list")) {
        if (c.next() != null) return error.Usage;
        if (try listFromServe(c, .shares)) return;
        const shares = try c.db.listShares(c.gpa);
        defer db_mod.freeShares(c.gpa, shares);
        return writeShares(c.out, shares);
    }
    const name = try c.need();
    if (std.mem.eql(u8, sub, "add")) {
        const path = try c.need();
        if (c.next() != null) return error.Usage;
        try auth.validateShareName(name);
        try auth.validateSharePath(c.gpa, path);
        // Adding over an existing share would quietly reset its options.
        const shares = try c.db.listShares(c.gpa);
        defer db_mod.freeShares(c.gpa, shares);
        for (shares) |s| if (std.ascii.eqlIgnoreCase(s.name, name)) return error.ShareExists;
        try c.db.putShare(.{ .name = name, .path = path });
    } else if (std.mem.eql(u8, sub, "del")) {
        if (c.next() != null) return error.Usage;
        if (!try c.db.deleteShare(name)) return error.NotFound;
    } else {
        // Changes to one option of an existing share.
        const comment = if (std.mem.eql(u8, sub, "comment")) try c.need() else null;
        if (c.next() != null) return error.Usage;
        const shares = try c.db.listShares(c.gpa);
        defer db_mod.freeShares(c.gpa, shares);
        var share = for (shares) |s| {
            if (std.ascii.eqlIgnoreCase(s.name, name)) break s;
        } else return error.NotFound;
        if (comment) |t| {
            try auth.validateComment(t);
            share.comment = t;
        } else if (std.mem.eql(u8, sub, "readonly")) share.read_only = true //
        else if (std.mem.eql(u8, sub, "readwrite")) share.read_only = false //
        else if (std.mem.eql(u8, sub, "guest")) share.guest_ok = true //
        else if (std.mem.eql(u8, sub, "noguest")) share.guest_ok = false //
        else return error.Usage;
        try c.db.putShare(share);
    }
    tell(c, "share", name);
}

/// One user per line: name, `password` or `no password`, and `ephemeral`
/// for one given to `serve` (only a running `serve` knows those).
fn writeUsers(w: *Io.Writer, users: []const db_mod.User) !void {
    for (users) |u| try w.print("{s}\t{s}{s}\n", .{ u.name, if (u.has_password) "password" else "no password", if (u.ephemeral) "\tephemeral" else "" });
}

/// One share per line: name, path, flags, and the comment.
fn writeShares(w: *Io.Writer, shares: []const db_mod.Share) !void {
    for (shares) |s| {
        try w.print("{s}\t{s}{s}{s}{s}", .{ s.name, s.path, if (s.read_only) "\tread-only" else "", if (s.guest_ok) "\tguest" else "", if (s.ephemeral) "\tephemeral" else "" });
        if (s.comment.len > 0) try w.print("\t# {s}", .{s.comment});
        try w.writeAll("\n");
    }
}

/// Prints the list of a running `serve` on this store, which includes its
/// ephemeral entries, and returns true; false when none answers, and the
/// store's own list will do.
fn listFromServe(c: *Cli, what: control.List) !bool {
    const path = c.control orelse return false;
    var buf: [control.reply_max]u8 = undefined;
    switch (control.fetchList(c.io, c.gpa, path, what, &buf)) {
        .lines => |l| {
            defer c.gpa.free(l);
            try c.out.writeAll(l);
            return true;
        },
        .no_server => return false,
        .denied => std.debug.print("zsmbd: warning: a running server wasn't asked (permission denied on {s}); its ephemeral entries aren't shown\n", .{path}),
        .failed => |why| std.debug.print("zsmbd: warning: a running server wasn't asked ({s}); its ephemeral entries aren't shown\n", .{why}),
    }
    return false;
}

/// Tells a running `serve` on this store (through its control socket) about
/// the change just written, so it can drop connections whose access the
/// change tightens. Silent when no server is running.
fn tell(c: *Cli, verb: []const u8, name: []const u8) void {
    const path = c.control orelse return;
    var line: [control.max_line]u8 = undefined;
    const text = if (name.len == 0) verb else std.fmt.bufPrint(&line, "{s} {s}", .{ verb, name }) catch return;
    var reply: [control.reply_max]u8 = undefined;
    switch (control.notify(c.io, path, text, &reply)) {
        .done => |n| if (n > 0) std.debug.print("zsmbd: {s}: {d} connection{s} dropped; each reconnects under the new rules\n", .{ name, n, if (n == 1) "" else "s" }),
        .no_server => {},
        .text => {},
        .refused => |why| std.debug.print("zsmbd: warning: a running server refused to be told: {s}\n", .{why}),
        .denied => std.debug.print("zsmbd: warning: a running server was not told (permission denied on {s}); the change reaches clients on their next connection\n", .{path}),
        .failed => |why| std.debug.print("zsmbd: warning: a running server was not told: {s}\n", .{why}),
    }
}

/// `web start [[ADDR:]PORT]` and `web stop`, sent to a running `serve`.
fn webCmd(c: *Cli) !void {
    const sub = try c.need();
    var line: [control.max_line]u8 = undefined;
    const text: []const u8 = if (std.mem.eql(u8, sub, "stop")) blk: {
        if (c.next() != null) return error.Usage;
        break :blk "web stop";
    } else if (std.mem.eql(u8, sub, "start")) blk: {
        const arg = c.next();
        if (c.next() != null) return error.Usage;
        break :blk if (arg) |a| (std.fmt.bufPrint(&line, "web start {s}", .{a}) catch return error.Usage) else "web start";
    } else return error.Usage;
    const path = c.control orelse return webFail("no control socket for this store (give --socket PATH)");
    var reply: [control.reply_max]u8 = undefined;
    switch (control.notify(c.io, path, text, &reply)) {
        .text => |t| try c.out.print("{s}\n", .{t}),
        .done => try c.out.print("done\n", .{}),
        .no_server => return webFail("no server is running on this store"),
        .denied => return webFail("permission denied on the control socket"),
        .refused => |t| return webFail(t),
        .failed => |why| return webFail(why),
    }
}

fn webFail(why: []const u8) noreturn {
    std.debug.print("zsmbd: {s}\n", .{why});
    std.process.exit(1);
}

fn getCmd(c: *Cli) !void {
    const only = c.next();
    if (c.next() != null) return error.Usage;
    if (only) |k| _ = auth.findSetting(k) orelse return error.InvalidSetting;
    for (auth.settings) |s| {
        if (only) |k| if (!std.mem.eql(u8, k, s.key)) continue;
        const v = try c.db.getSetting(c.gpa, s.key);
        defer if (v) |x| c.gpa.free(x);
        try c.out.print("{s} = {s}\n", .{ s.key, v orelse if (s.default.len > 0) s.default else "(automatic)" });
    }
}

fn serve(c: *Cli) !void {
    var web_addr: ?[]const u8 = null;
    var smb_addr: []const u8 = defaultSmbPort(std.c.geteuid());
    var spec: ephemeral.Spec = .init(c.gpa);
    defer spec.deinit();
    while (c.next()) |opt| {
        if (std.mem.eql(u8, opt, "--web"))
            web_addr = try c.need()
        else if (std.mem.eql(u8, opt, "--smb"))
            smb_addr = try c.need()
        else if (std.mem.eql(u8, opt, "--share"))
            spec.addShare(try c.need()) catch |e| return badSpec(opt, e)
        else
            return error.Usage;
    }
    if (c.db.users == null) {
        const text = try readStdin(c);
        defer freeSecret(c, text);
        spec.addText("stdin", text) catch |e| return badSpec("--users -", e);
    }
    for (spec.shares.items) |x| c.db.addEphemeralShare(x) catch |e| return refused("--share", x.name, e);
    for (spec.logins.items) |l| c.db.addEphemeralUser(l.name, l.nt_hash) catch |e| return refused("--users -", l.name, e);

    // The web console is opt-in: it runs only with `--web`.
    const addr = if (web_addr) |a| try parseAddr(a, "127.0.0.1") else null;
    const saddr = try parseAddr(smb_addr, "0.0.0.0");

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

    var admin: web.Admin = undefined;
    var sv: Serving = .{ .c = c, .srv = &srv, .admin = &admin };
    sv.warnGuestSigning(null);
    admin = .{ .gpa = c.gpa, .io = c.io, .db = c.db, .live = .{
        .ctx = &sv,
        .writeActivity = liveActivity,
        .kick = liveKick,
        .reload = liveReload,
        .shareChanged = liveShareChanged,
        .userChanged = liveUserChanged,
    } };

    var control_socket: ?*control.Listener = null;
    if (c.control) |path| {
        if (control.Listener.start(c.gpa, c.io, path, .{ .ctx = &sv, .share = ctlShare, .user = ctlUser, .settings = ctlSettings, .web_start = ctlWebStart, .web_stop = ctlWebStop, .users = ctlUsers, .shares = ctlShares })) |l| {
            control_socket = l;
            std.log.info("zsmbd: control socket {s}", .{path});
        } else |e| std.log.warn("no control socket at {s}: {s}; CLI changes reach clients on their next connection", .{ path, @errorName(e) });
    }
    defer if (control_socket) |l| l.stop();
    if (addr) |a| {
        try admin.start(a);
        // The terminal, not the log: the link signs in.
        var link: [128]u8 = undefined;
        std.debug.print("\n  Web console: sign in at {s}\n  (`zsmbd web start` prints this link again)\n\n", .{admin.signInLink(&link) orelse "?"});
    } else std.log.info("zsmbd: no web console (give --web PORT to start it)", .{});
    try srv.start(&listener);
    defer srv.stop();
    const watcher = try Shutdown.watch(&srv);
    try srv.wait();
    // A signal stopped the SMB server: its clients are gone and their
    // opens closed. The web console's connection threads are detached, so
    // the process ends them rather than unwinding (which would close the
    // store under them).
    watcher.join();
    _ = admin.stop();
    if (control_socket) |l| l.stop();
    std.log.info("zsmbd: stopped", .{});
    std.process.exit(0);
}

/// SIGTERM and SIGINT stop `serve` cleanly. The handler only writes the
/// signal's number to a pipe (all a handler may safely do); a thread
/// reading it stops the server. The handler is reset after one signal, so a
/// second one ends the process at once.
const Shutdown = struct {
    var pipe: [2]std.c.fd_t = .{ -1, -1 };

    fn watch(srv: *smbd.Server) !std.Thread {
        if (std.c.pipe(&pipe) != 0) return error.SystemResources;
        const t = try std.Thread.spawn(.{}, wait, .{srv});
        const act: std.posix.Sigaction = .{
            .handler = .{ .handler = handler },
            .mask = std.posix.sigemptyset(),
            .flags = std.posix.SA.RESETHAND | std.posix.SA.RESTART,
        };
        std.posix.sigaction(.TERM, &act, null);
        std.posix.sigaction(.INT, &act, null);
        return t;
    }

    fn handler(sig: std.posix.SIG) callconv(.c) void {
        const b = [1]u8{@intCast(@backingInt(sig))};
        _ = std.c.write(pipe[1], &b, 1);
    }

    fn wait(srv: *smbd.Server) void {
        var b: [1]u8 = undefined;
        while (std.c.read(pipe[0], &b, 1) != 1) {}
        std.log.info("zsmbd: {s}: stopping (again to quit at once)", .{if (b[0] == @backingInt(std.posix.SIG.INT)) "SIGINT" else "SIGTERM"});
        srv.stop();
    }
};

fn smbConfig(s: auth.ServerSettings) smbd.Config {
    return .{ .server_name = s.server_name, .workgroup = s.workgroup, .signing_required = s.signing_required, .encrypt = s.encrypt };
}

/// What the control socket's and web console's hooks need: the SMB server,
/// the web console, and the command line's store.
const Serving = struct {
    c: *Cli,
    srv: *smbd.Server,
    admin: *web.Admin,

    /// Re-reads the settings; a bad value keeps the old ones.
    fn reload(s: *Serving) void {
        const settings = auth.serverSettings(s.c.gpa, s.c.db) catch |e| return std.log.warn("settings not reloaded: {s}", .{@errorName(e)});
        defer settings.free(s.c.gpa);
        s.srv.setConfig(smbConfig(settings)) catch |e| return std.log.warn("settings not reloaded: {s}", .{@errorName(e)});
        s.warnGuestSigning(null);
    }

    /// Share `name` changed in the store: warn, and drop the clients it
    /// shuts out.
    fn shareChanged(s: *Serving, name: []const u8) usize {
        s.warnGuestSigning(name);
        return s.srv.reconcileShare(name, .none) catch |e| {
            std.log.warn("share {s} changed, but its clients weren't checked: {s}", .{ name, @errorName(e) });
            return 0;
        };
    }

    /// Warns about each guest share (only `name`, if given) while signing
    /// is required: anonymous sessions can't sign, so they reach only IPC$.
    fn warnGuestSigning(s: *Serving, name: ?[]const u8) void {
        if (!s.srv.signingRequired()) return;
        const shares = s.c.db.listShares(s.c.gpa) catch return;
        defer db_mod.freeShares(s.c.gpa, shares);
        for (shares) |sh| {
            if (!sh.guest_ok) continue;
            if (name) |n| if (!std.ascii.eqlIgnoreCase(sh.name, n)) continue;
            std.log.warn("share {s} allows guests, but signing is required and anonymous sessions can't sign, so guests are refused; set signing_required = no to admit them", .{sh.name});
        }
    }
};

fn serving(ctx: ?*anyopaque) *Serving {
    return @ptrCast(@alignCast(ctx.?));
}

fn ctlShare(ctx: ?*anyopaque, name: []const u8) usize {
    return serving(ctx).shareChanged(name);
}

fn ctlUser(ctx: ?*anyopaque, name: []const u8) usize {
    return userChanged(serving(ctx), name);
}

fn ctlSettings(ctx: ?*anyopaque) void {
    serving(ctx).reload();
}

fn ctlUsers(ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
    const users = try serving(ctx).c.db.listUsers(gpa);
    defer db_mod.freeUsers(gpa, users);
    var out: Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    try writeUsers(&out.writer, users);
    return out.toOwnedSlice();
}

fn ctlShares(ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
    const shares = try serving(ctx).c.db.listShares(gpa);
    defer db_mod.freeShares(gpa, shares);
    var out: Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    try writeShares(&out.writer, shares);
    return out.toOwnedSlice();
}

fn ctlWebStop(ctx: ?*anyopaque, _: []u8) control.Reply {
    return .{ .text = if (serving(ctx).admin.stop()) "web console stopped" else "web console was not running" };
}

/// `web start [[ADDR:]PORT]`: starts the console and replies with its
/// sign-in link; a running console just replies with its link.
fn ctlWebStart(ctx: ?*anyopaque, arg: ?[]const u8, buf: []u8) control.Reply {
    const s = serving(ctx);
    var link: [128]u8 = undefined;
    if (s.admin.signInLink(&link)) |l| return .{ .text = std.fmt.bufPrint(buf, "the web console is running; sign in at {s}", .{l}) catch "the web console is running" };
    const addr = if (arg) |a|
        parseAddr(a, "127.0.0.1") catch return .{ .err = "expected [ADDR:]PORT" }
    else
        s.admin.last_addr orelse return .{ .err = "give a PORT: the web console has no default port" };
    s.admin.start(addr) catch |e| return .{ .err = @errorName(e) };
    const l = s.admin.signInLink(&link) orelse return .{ .text = "web console started" };
    return .{ .text = std.fmt.bufPrint(buf, "web console started; sign in at {s}", .{l}) catch "web console started" };
}

// The admin web server reaches the SMB server only through these hooks
// (web.Live), because `web/` may not import `smb/`.

fn liveActivity(ctx: ?*anyopaque, gpa: Allocator, w: *Io.Writer) anyerror!void {
    return serving(ctx).srv.writeActivity(gpa, w);
}

fn liveKick(ctx: ?*anyopaque, conn_id: u64) bool {
    return serving(ctx).srv.kick(conn_id);
}

fn liveShareChanged(ctx: ?*anyopaque, share: []const u8) usize {
    return serving(ctx).shareChanged(share);
}

fn liveUserChanged(ctx: ?*anyopaque, name: []const u8) usize {
    return userChanged(serving(ctx), name);
}

fn userChanged(s: *Serving, name: []const u8) usize {
    return s.srv.reconcileUser(name) catch |e| {
        std.log.warn("user {s} changed, but their clients weren't checked: {s}", .{ name, @errorName(e) });
        return 0;
    };
}

/// Settings changed in the store.
fn liveReload(ctx: ?*anyopaque) void {
    serving(ctx).reload();
}

// libsmbd's host: shares and SMB users come from the store, and its log goes
// to std.log.

fn storeHost(db: *Db) smbd.Host {
    return .{ .ctx = db, .vtable = &.{ .listShares = hostShares, .ntHash = hostNtHash, .log = hostLog } };
}

fn hostDb(ctx: ?*anyopaque) *Db {
    return @ptrCast(@alignCast(ctx.?));
}

fn hostError(e: db_mod.Error) smbd.Error {
    return if (e == error.OutOfMemory) error.OutOfMemory else error.HostFailed;
}

fn hostShares(ctx: ?*anyopaque, gpa: Allocator) smbd.Error![]smbd.Share {
    const stored = hostDb(ctx).listShares(gpa) catch |e| return hostError(e);
    defer gpa.free(stored);
    // The strings move to the new list.
    const shares = gpa.alloc(smbd.Share, stored.len) catch {
        for (stored) |sh| sh.free(gpa);
        return error.OutOfMemory;
    };
    for (stored, shares) |sh, *out| out.* = .{ .name = sh.name, .path = sh.path, .comment = sh.comment, .read_only = sh.read_only, .guest_ok = sh.guest_ok };
    return shares;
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

/// Only root can listen on 445, so everyone else gets a high port.
fn defaultSmbPort(euid: std.c.uid_t) []const u8 {
    return if (euid == 0) "445" else "4450";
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

const max_stdin = 1024 * 1024;

/// All of stdin (the users file of `--users -`); the caller frees it.
fn readStdin(c: *Cli) ![]u8 {
    if (c.stdin == null) c.stdin = Io.File.stdin().reader(c.io, &c.stdin_buf);
    return c.stdin.?.interface.allocRemaining(c.gpa, .limited(max_stdin)) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return error.Store,
    };
}

/// `[ADDR]:PORT` or `PORT`; a missing address is `default_host`.
fn parseAddr(s: []const u8, default_host: []const u8) !Io.net.IpAddress {
    const colon = std.mem.lastIndexOfScalar(u8, s, ':');
    const port = std.fmt.parseInt(u16, s[if (colon) |i| i + 1 else 0..], 10) catch return error.Usage;
    var host = if (colon) |i| s[0..i] else "";
    if (host.len == 0) host = default_host;
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    return Io.net.IpAddress.parse(host, port);
}

test "the SMB port defaults to 445 only for root" {
    try std.testing.expectEqualStrings("445", defaultSmbPort(0));
    try std.testing.expectEqualStrings("4450", defaultSmbPort(501));
}

test "listen addresses default their host" {
    const t = std.testing;
    try t.expectEqual(try Io.net.IpAddress.parse("0.0.0.0", 4450), try parseAddr("4450", "0.0.0.0"));
    try t.expectEqual(try Io.net.IpAddress.parse("127.0.0.1", 8099), try parseAddr(":8099", "127.0.0.1"));
    try t.expectEqual(try Io.net.IpAddress.parse("192.168.1.9", 445), try parseAddr("192.168.1.9:445", "0.0.0.0"));
    try t.expectEqual(try Io.net.IpAddress.parse("::1", 8445), try parseAddr("[::1]:8445", "127.0.0.1"));
    try t.expectError(error.Usage, parseAddr("10.0.0.1", "0.0.0.0"));
    try t.expectError(error.Usage, parseAddr("", "0.0.0.0"));
}

test "usage for one command" {
    var buf: [2048]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try printUsage(&w, "hash");
    const s = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, s, "a users-file line") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "hash [LOGIN]") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "share") == null);
    try std.testing.expect(isCommand("share") and !isCommand("shares"));
}

test "extra arguments are usage errors" {
    const testing = std.testing;
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    // Each command's function, not `run`: a test that reaches `serve`
    // pulls libsmbd's tests, fuzz targets included, into this binary too.
    const Cmd = *const fn (*Cli) anyerror!void;
    for ([_]struct { Cmd, []const [:0]const u8 }{
        .{ setCmd, &.{ "workgroup", "HOME", "extra" } },
        .{ userCmd, &.{ "list", "extra" } },
        .{ shareCmd, &.{ "list", "x" } },
        .{ getCmd, &.{ "workgroup", "x" } },
    }) |t| {
        var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .args = t[1] };
        try testing.expectError(error.Usage, t[0](&c));
    }
    // Nothing was set.
    try testing.expectEqual(null, try db.getSetting(testing.allocator, "workgroup"));
}

test "share add refuses an existing share" {
    const testing = std.testing;
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    // `shareCmd`, not `run` (see "extra arguments are usage errors").
    const run_ = struct {
        fn f(d: *Db, out: *Io.Writer, args: []const [:0]const u8) !void {
            var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = d, .out = out, .args = args[1..] };
            return shareCmd(&c);
        }
    }.f;
    try run_(&db, &w, &.{ "share", "add", "docs", "/tmp" });
    try run_(&db, &w, &.{ "share", "readonly", "docs" });
    try testing.expectError(error.ShareExists, run_(&db, &w, &.{ "share", "add", "DOCS", "/" }));
    const shares = try db.listShares(testing.allocator);
    defer db_mod.freeShares(testing.allocator, shares);
    try testing.expectEqual(@as(usize, 1), shares.len);
    try testing.expectEqualStrings("/tmp", shares[0].path);
    try testing.expect(shares[0].read_only);
}
