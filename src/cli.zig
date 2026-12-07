//! zsmbd commands: parse them, manage users, shares, and settings, and run
//! the web console; `serve` is in serve.zig.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Db = @import("store/store.zig").Db;
const db_mod = @import("store/store.zig");
const auth = @import("policy/auth.zig");
const web = @import("web/server.zig");
const shutdown = @import("shutdown.zig");
const control = @import("control/control.zig");
const crypto = @import("shared/crypto.zig");

pub const usage =
    \\usage: zsmbd [--config FILE] [--users FILE|-] [--socket PATH] <command>
    \\       zsmbd --version
    \\
    \\  serve [--smb [ADDR:]PORT]    default: 0.0.0.0:445 (0.0.0.0:4450 as user)
    \\        [--share NAME:PATH[:OPTIONS[:TEXT]]]    ephemeral
    \\        [--user NAME]          as root: run as NAME once its ports are bound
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
    \\  web [ADDR:]PORT                run the admin web console (ADDR: 127.0.0.1)
    \\                                 until stopped; prints its sign-in link
    \\  get [KEY]                      show settings
    \\  set KEY VALUE
    \\  hash [LOGIN]                   hash an SMB password; with LOGIN, print
    \\                                 a users-file line
    \\  help
    \\
    \\--config FILE keeps settings and shares in a plain-text file, and --users FILE
    \\keeps users in another; both may be edited by hand. user commands need
    \\--users, share, get, and set need --config, and web needs both. serve keeps
    \\a part it has no file for in memory, so it ends with the run.
    \\--users - (serve only) reads users-file lines (name:nt_hash) from stdin:
    \\the only users, in memory, unchangeable until serve exits.
    \\Ephemeral shares (--share, repeatable; OPTIONS are ro, rw, guest, and
    \\noguest) live in memory, can't change, and can't take a stored share's name.
    \\serve --user NAME, started as root, binds its ports, then runs as NAME (with
    \\NAME's groups) before handling any request, so NAME must be able to read the
    \\--config and --users files; without --user, a root serve warns at start.
    \\Passwords are read from stdin, one per line, without echo at a terminal.
    \\A running serve is told of share, user, and setting changes, by the CLI and
    \\the web console, through a control socket beside its first file (FILE.sock);
    \\--socket PATH moves it, none disables it. The web console signs in with a
    \\token, new each run, printed in a link when it starts.
    \\
;

/// The commands, parsed once from the command line.
pub const Command = enum {
    serve,
    user,
    share,
    web,
    get,
    set,
    hash,
    help,

    pub fn parse(s: []const u8) ?Command {
        return std.meta.stringToEnum(Command, s);
    }
};

/// The usage header and the synopsis lines of `cmd` (with their continuation
/// lines); all of the usage for `help`.
pub fn printUsage(w: *Io.Writer, cmd: Command) Io.Writer.Error!void {
    if (cmd == .help) return w.writeAll(usage);
    const name = @tagName(cmd);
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
    /// The command's arguments, after its name.
    args: []const [:0]const u8,
    /// The control socket of a running `serve` on this store, if any.
    control: ?[]const u8 = null,
    pos: usize = 0,
    stdin_buf: [1024]u8 = undefined,
    stdin: ?Io.File.Reader = null,

    pub fn next(c: *Cli) ?[]const u8 {
        if (c.pos >= c.args.len) return null;
        defer c.pos += 1;
        return c.args[c.pos];
    }

    pub fn need(c: *Cli) ![]const u8 {
        return c.next() orelse error.Usage;
    }

    /// One reader for the whole command, so consecutive lines aren't lost.
    pub fn stdinReader(c: *Cli) *Io.Reader {
        if (c.stdin == null) c.stdin = Io.File.stdin().reader(c.io, &c.stdin_buf);
        return &c.stdin.?.interface;
    }

    /// Wipes stdin's buffer, which held passwords or NT hashes.
    pub fn wipeStdin(c: *Cli) void {
        std.crypto.secureZero(u8, &c.stdin_buf);
    }
};

pub fn run(c: *Cli, cmd: Command) !void {
    return switch (cmd) {
        .serve => @import("serve.zig").run(c),
        .user => userCmd(c),
        .share => shareCmd(c),
        .web => webCmd(c),
        .get => getCmd(c),
        .set => setCmd(c),
        .hash => hashCmd(c),
        .help => c.out.writeAll(usage),
    };
}

fn setCmd(c: *Cli) !void {
    const key = try c.need();
    const raw = try c.need();
    if (c.next() != null) return error.Usage;
    const value = try auth.normalizeSetting(key, raw);
    try reaches(c, .config);
    try c.db.setSetting(key, value);
    tell(c, "settings", "");
}

/// Prompts for an SMB password.
fn readPassword(c: *Cli) ![]u8 {
    std.debug.print("SMB password: ", .{});
    const stdin = Io.File.stdin();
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
    // A line too long for the buffer fills it with the password: wipe it.
    const line = (c.stdinReader().takeDelimiter('\n') catch |e| {
        c.wipeStdin();
        return e;
    }) orelse return error.EmptyPassword;
    // The line is in the reader's buffer; wipe it once copied.
    defer std.crypto.secureZero(u8, line);
    const pw = std.mem.trimEnd(u8, line, "\r");
    std.debug.print("\n", .{});
    return c.gpa.dupe(u8, pw);
}

/// Turns echo back on if a signal ends the process at a password prompt
/// (Control-C, Control-\, a closed terminal, or a kill), then lets the
/// signal do what it would have.
const EchoGuard = struct {
    /// The signals whose default action ends the process and that a
    /// person at a prompt can send or cause.
    const signals = [_]std.posix.SIG{ .INT, .TERM, .QUIT, .HUP };

    var fd: std.posix.fd_t = -1;
    var mode: std.posix.termios = undefined;
    var old: [signals.len]std.posix.Sigaction = undefined;

    fn arm(tty: std.posix.fd_t, t: std.posix.termios) void {
        fd = tty;
        mode = t;
        const act: std.posix.Sigaction = .{ .handler = .{ .handler = handler }, .mask = std.posix.sigemptyset(), .flags = std.posix.SA.RESETHAND };
        for (signals, &old) |sig, *o| std.posix.sigaction(sig, &act, o);
    }

    fn disarm() void {
        for (signals, &old) |sig, *o| std.posix.sigaction(sig, o, null);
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

pub fn freeSecret(c: *Cli, p: []const u8) void {
    std.crypto.secureZero(u8, @constCast(p));
    c.gpa.free(p);
}

fn userCmd(c: *Cli) !void {
    const sub = try parseVerb(UserVerb, c);
    if (sub == .list) {
        if (c.next() != null) return error.Usage;
        if (try listFromServe(c, .users)) return;
        const users = try c.db.listUsers(c.gpa);
        defer db_mod.freeUsers(c.gpa, users);
        for (users) |u| try control.userLine(c.out, u);
        return;
    }
    const login = try c.need();
    if (c.next() != null) return error.Usage;
    try reaches(c, .users);
    switch (sub) {
        .list => unreachable,
        .add => {
            if (try c.db.findUser(c.gpa, login)) |u| {
                c.gpa.free(u.name);
                return error.UserExists;
            }
            try auth.addUser(c.db, login);
        },
        .nopasswd => try auth.clearPassword(c.gpa, c.db, login),
        .passwd => {
            c.gpa.free((try c.db.findUser(c.gpa, login) orelse return error.NotFound).name);
            const pw = try readPassword(c);
            defer freeSecret(c, pw);
            try auth.setPassword(c.gpa, c.db, login, pw);
        },
        .del => try auth.deleteUser(c.db, login),
    }
    // Every change, a new password included: `serve` drops the user's
    // connections that the change shuts out.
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

/// `share`'s subcommands, parsed before anything is looked up, so an
/// unknown one is a usage error whatever its arguments.
const ShareVerb = enum { list, add, comment, readonly, readwrite, guest, noguest, del };

/// `user`'s subcommands, likewise.
const UserVerb = enum { list, add, passwd, nopasswd, del };

fn parseVerb(comptime V: type, c: *Cli) !V {
    return std.meta.stringToEnum(V, try c.need()) orelse error.Usage;
}

fn shareCmd(c: *Cli) !void {
    const sub = try parseVerb(ShareVerb, c);
    if (sub == .list) {
        if (c.next() != null) return error.Usage;
        if (try listFromServe(c, .shares)) return;
        const shares = try c.db.listShares(c.gpa);
        defer db_mod.freeShares(c.gpa, shares);
        for (shares) |x| try control.shareLine(c.out, x);
        return;
    }
    const name = try c.need();
    switch (sub) {
        .list => unreachable,
        .add => {
            const path = try c.need();
            if (c.next() != null) return error.Usage;
            try auth.validateShareName(name);
            try auth.validateSharePath(c.gpa, path);
            // Adding over an existing share would quietly reset its options.
            const shares = try c.db.listShares(c.gpa);
            defer db_mod.freeShares(c.gpa, shares);
            for (shares) |s| if (std.ascii.eqlIgnoreCase(s.name, name)) return error.ShareExists;
            try reaches(c, .config);
            try c.db.putShare(.{ .name = name, .path = path });
        },
        .del => {
            if (c.next() != null) return error.Usage;
            try reaches(c, .config);
            if (!try c.db.deleteShare(name)) return error.NotFound;
        },
        .comment, .readonly, .readwrite, .guest, .noguest => {
            // Changes to one option of an existing share.
            const comment = if (sub == .comment) try c.need() else null;
            if (c.next() != null) return error.Usage;
            if (comment) |t| try auth.validateComment(t);
            const shares = try c.db.listShares(c.gpa);
            defer db_mod.freeShares(c.gpa, shares);
            var share = for (shares) |s| {
                if (std.ascii.eqlIgnoreCase(s.name, name)) break s;
            } else return error.NotFound;
            switch (sub) {
                .comment => share.comment = comment.?,
                .readonly => share.read_only = true,
                .readwrite => share.read_only = false,
                .guest => share.guest_ok = true,
                .noguest => share.guest_ok = false,
                .list, .add, .del => unreachable,
            }
            try reaches(c, .config);
            try c.db.putShare(share);
        },
    }
    tell(c, "share", name);
}

/// Prints the list of a running `serve` on this store, which includes its
/// ephemeral entries, and returns true; false when none answers, and the
/// store's own list will do.
fn listFromServe(c: *Cli, what: control.List) !bool {
    const path = c.control orelse return false;
    var buf: [control.reply_max]u8 = undefined;
    switch (try control.fetchList(c.io, c.gpa, path, what, &buf)) {
        .lines => |l| {
            defer c.gpa.free(l);
            const printed = switch (what) {
                .shares => try printShares(c.gpa, c.out, l),
                .users => try printUsers(c.gpa, c.out, l),
                .activity, .sources => unreachable,
            };
            if (printed) return true;
            std.debug.print("zsmbd: warning: the running serve sent a list that can't be read; its ephemeral entries aren't shown\n", .{});
        },
        .no_server => return false,
        .denied => std.debug.print("zsmbd: warning: a running serve couldn't be asked (permission denied on {s}); its ephemeral entries aren't shown\n", .{path}),
        .refused => |why| std.debug.print("zsmbd: warning: the running serve couldn't list its {t}: {s}; its ephemeral entries aren't shown\n", .{ what, why }),
        .failed => |why| std.debug.print("zsmbd: warning: a running serve couldn't be asked ({s}); its ephemeral entries aren't shown\n", .{why}),
    }
    return false;
}

/// Prints `serve`'s `list shares` reply `lines` as `share list` prints the
/// store's, each field escaped, since whoever answers on the socket chose
/// them; false, printing nothing, when a line isn't one.
pub fn printShares(gpa: Allocator, out: *Io.Writer, lines: []const u8) !bool {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var shares: std.ArrayList(db_mod.Share) = .empty;
    var it = std.mem.splitScalar(u8, lines, '\n');
    while (it.next()) |l| {
        if (l.len == 0) continue;
        var s = control.parseShareLine(l) orelse return false;
        s.name = try db_mod.names.escapeAlloc(a, s.name);
        s.path = try db_mod.names.escapeAlloc(a, s.path);
        s.comment = try db_mod.names.escapeAlloc(a, s.comment);
        try shares.append(a, s);
    }
    for (shares.items) |s| try control.shareLine(out, s);
    return true;
}

/// As `printShares`, for `list users`.
pub fn printUsers(gpa: Allocator, out: *Io.Writer, lines: []const u8) !bool {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var users: std.ArrayList(db_mod.User) = .empty;
    var it = std.mem.splitScalar(u8, lines, '\n');
    while (it.next()) |l| {
        if (l.len == 0) continue;
        var u = control.parseUserLine(l) orelse return false;
        u.name = try db_mod.names.escapeAlloc(a, u.name);
        try users.append(a, u);
    }
    for (users.items) |u| try control.userLine(out, u);
    return true;
}

test "serve's lists print as the store's, escaped, or not at all" {
    const gpa = std.testing.allocator;
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try std.testing.expect(try printShares(gpa, &w, "docs\t/srv/d\xc2\x9b2J\tread-only\t# team\nhome\t/srv/h\tephemeral\n"));
    try std.testing.expectEqualStrings("docs\t/srv/d\\x9b2J\tread-only\t# team\nhome\t/srv/h\tephemeral\n", w.buffered());
    w = .fixed(&buf);
    try std.testing.expect(try printUsers(gpa, &w, "hal\tpassword\nart\tno password\tephemeral\n"));
    try std.testing.expectEqualStrings("hal\tpassword\nart\tno password\tephemeral\n", w.buffered());
    // A terminal escape, or anything else that isn't a list line: nothing.
    w = .fixed(&buf);
    try std.testing.expect(!try printUsers(gpa, &w, "hal\tpassword\n\x1b]52;c;b3duZWQ=\x07\tpassword\n"));
    try std.testing.expect(!try printShares(gpa, &w, "docs\n"));
    try std.testing.expectEqualStrings("", w.buffered());
}

/// Refuses (exit 1) a change to `part` that a running `serve` on this
/// socket wouldn't see: it reads that part from another file, stdin, or
/// memory, while this command writes its own file. Without a `serve`, the
/// change goes to the file, for the next one to read.
fn reaches(c: *Cli, part: db_mod.Part) !void {
    const path = c.control orelse return;
    const mine = try c.db.source(c.gpa, part);
    defer db_mod.freeSource(c.gpa, mine);
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    switch (try control.reach(c.io, c.gpa, path, part, mine, &buf)) {
        .same, .no_server, .denied => {},
        .elsewhere => |theirs| {
            var msg: [2 * std.fs.max_path_bytes + 256]u8 = undefined;
            std.debug.print("zsmbd: {s}\n", .{control.elsewhereMessage(&msg, part, theirs, mine)});
            return error.Reported;
        },
        .refused => |why| {
            std.debug.print("zsmbd: nothing was changed: the running serve couldn't say which files it reads: {s}; --socket none skips asking\n", .{why});
            return error.Reported;
        },
        .failed => |why| {
            std.debug.print("zsmbd: nothing was changed: the running serve couldn't be asked which files it reads ({s}); --socket none skips asking\n", .{why});
            return error.Reported;
        },
    }
}

/// Tells a running `serve` on this store (through its control socket) about
/// the change just written, so it can drop connections whose access the
/// change tightens. Silent when no server is running.
fn tell(c: *Cli, verb: []const u8, name: []const u8) void {
    const path = c.control orelse return;
    var line: [control.max_line]u8 = undefined;
    const text = if (name.len == 0) verb else std.fmt.bufPrint(&line, "{s} {s}", .{ verb, name }) catch return;
    var reply: [control.reply_max]u8 = undefined;
    switch (control.notify(c.io, path, text, &reply) catch return) {
        // `settings` has no name: the subject is the verb.
        .done => |n| if (n > 0) std.debug.print("zsmbd: {s}: {d} connection{s} dropped; each reconnects under the new rules\n", .{ if (name.len == 0) verb else name, n, if (n == 1) "" else "s" }),
        .no_server => {},
        .refused => |why| std.debug.print("zsmbd: warning: the change is saved, but the running server didn't apply it: {s}\n", .{why}),
        .denied => std.debug.print("zsmbd: warning: a running server was not told (permission denied on {s}); the change reaches clients on their next connection\n", .{path}),
        .failed => |why| std.debug.print("zsmbd: warning: a running server was not told: {s}\n", .{why}),
    }
}

/// `web [ADDR:]PORT`: runs the admin web console in this process until
/// SIGTERM or SIGINT. It edits the files and tells `serve`, as the CLI does.
fn webCmd(c: *Cli) !void {
    const addr = try parseAddr(try c.need(), "127.0.0.1");
    if (c.next() != null) return error.Usage;
    if (c.control == null) std.log.warn("no control socket: the console's changes reach clients at their next connection, and it shows no activity", .{});
    var admin: web.Admin = .{ .gpa = c.gpa, .io = c.io, .db = c.db, .control = c.control };
    defer admin.deinit();
    admin.start(addr) catch |e| {
        std.log.err("cannot listen for the web console on {f}: {s}", .{ addr, @errorName(e) });
        return error.Reported;
    };
    // The terminal, not the log: the link signs in.
    var link: [128]u8 = undefined;
    std.debug.print("\n  Web console: sign in at {s}\n\n", .{admin.signInLink(&link) orelse "?"});
    try shutdown.install();
    shutdown.wait(c.io);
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

/// Only root can listen on 445, so everyone else gets a high port.
pub fn defaultSmbPort(euid: std.c.uid_t) []const u8 {
    return if (euid == 0) "445" else "4450";
}

/// What to try after a failed SMB listen, if the error says.
pub fn listenHint(e: anyerror, port: u16) []const u8 {
    return switch (e) {
        error.AccessDenied => if (port < 1024) " (ports below 1024 need root; try --smb 4450)" else "",
        error.AddressUnavailable => " (no network interface has that address)",
        error.AddressInUse => " (another server is using that port)",
        else => "",
    };
}

test "a failed listen's hint fits its error" {
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AccessDenied, 445), "root") != null);
    try std.testing.expectEqualStrings("", listenHint(error.AccessDenied, 4450));
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AddressUnavailable, 4450), "interface") != null);
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AddressInUse, 445), "root") == null);
}

/// `[ADDR]:PORT` or `PORT`; a missing address is `default_host`.
pub fn parseAddr(s: []const u8, default_host: []const u8) !Io.net.IpAddress {
    const colon = std.mem.lastIndexOfScalar(u8, s, ':');
    const port = std.fmt.parseInt(u16, s[if (colon) |i| i + 1 else 0..], 10) catch return error.Usage;
    var host = if (colon) |i| s[0..i] else "";
    if (host.len == 0) host = default_host;
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    // A host that isn't an IP address is mistyped: a usage error.
    return Io.net.IpAddress.parse(host, port) catch error.Usage;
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
    try t.expectError(error.Usage, parseAddr("hal9000:445", "0.0.0.0"));
    try t.expectError(error.Usage, parseAddr("[::1:8445", "0.0.0.0"));
}

test "an unknown share or user verb is a usage error before any lookup" {
    const testing = std.testing;
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var s: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .args = &.{ "bogus", "nosuch" } };
    try testing.expectError(error.Usage, shareCmd(&s));
    var u: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .args = &.{ "bogus", "nosuch" } };
    try testing.expectError(error.Usage, userCmd(&u));
    // A known verb on a missing share is still "not found".
    var r: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .args = &.{ "readonly", "nosuch" } };
    try testing.expectError(error.NotFound, shareCmd(&r));
}

test "the password prompt restores echo on every signal that ends it" {
    var t: std.posix.termios = undefined;
    @memset(std.mem.asBytes(&t), 0);
    EchoGuard.arm(-1, t);
    for (EchoGuard.signals) |sig| {
        var cur: std.posix.Sigaction = undefined;
        std.posix.sigaction(sig, null, &cur);
        try std.testing.expect(cur.handler.handler == EchoGuard.handler);
    }
    EchoGuard.disarm();
    for ([_]std.posix.SIG{ .QUIT, .HUP }) |sig| {
        try std.testing.expect(std.mem.indexOfScalar(std.posix.SIG, &EchoGuard.signals, sig) != null);
        var cur: std.posix.Sigaction = undefined;
        std.posix.sigaction(sig, null, &cur);
        try std.testing.expect(cur.handler.handler != EchoGuard.handler);
    }
}

test "usage for one command" {
    var buf: [2048]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try printUsage(&w, .hash);
    const s = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, s, "a users-file line") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "hash [LOGIN]") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "share") == null);
    try std.testing.expect(Command.parse("share") == .share and Command.parse("shares") == null);
    // serve's continuation lines, --user among them, stay with serve.
    var sbuf: [2048]u8 = undefined;
    var sw: Io.Writer = .fixed(&sbuf);
    try printUsage(&sw, .serve);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "[--user NAME]") != null);
    var ubuf: [2048]u8 = undefined;
    var uw: Io.Writer = .fixed(&ubuf);
    try printUsage(&uw, .user);
    try std.testing.expect(std.mem.indexOf(u8, uw.buffered(), "--user NAME") == null);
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

test "a change a running serve wouldn't read is refused; one it reads goes through" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dbuf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dbuf[0..try tmp.dir.realPath(io, &dbuf)];
    var ubuf: [std.fs.max_path_bytes]u8 = undefined;
    const users = try std.fmt.bufPrint(&ubuf, "{s}/users", .{dir});
    var sbuf: [std.fs.max_path_bytes]u8 = undefined;
    const sock = try std.fmt.bufPrint(&sbuf, "{s}/users.sock", .{dir});
    if (sock.len > control.max_path) return error.SkipZigTest;
    // The users file, named the long way round, as a CLI given `./users`
    // in another directory would.
    var rbuf: [std.fs.max_path_bytes]u8 = undefined;
    var db = try Db.openAt(gpa, io, .{ .users = .{ .file = try std.fmt.bufPrint(&rbuf, "{s}/./users", .{dir}) } });
    defer db.close();

    // A stand-in serve reading users from `Serve.users`.
    const Serve = struct {
        var from: db_mod.Source = .stdin;
        fn n(_: ?*anyopaque, _: []const u8) anyerror!usize {
            return 0;
        }
        fn settings(_: ?*anyopaque) anyerror!usize {
            return 0;
        }
        fn kick(_: ?*anyopaque, _: u64) bool {
            return false;
        }
        fn listUsers(_: ?*anyopaque, g: Allocator) anyerror![]db_mod.User {
            return g.alloc(db_mod.User, 0);
        }
        fn listShares(_: ?*anyopaque, g: Allocator) anyerror![]db_mod.Share {
            return g.alloc(db_mod.Share, 0);
        }
        fn activity(_: ?*anyopaque, g: Allocator) anyerror![]u8 {
            return g.dupe(u8, "{}\n");
        }
        fn source(_: ?*anyopaque, g: Allocator, part: db_mod.Part) anyerror!db_mod.Source {
            if (part == .config) return .memory;
            return if (from == .file) .{ .file = try g.dupe(u8, from.file) } else from;
        }
    };
    const l = try control.Listener.start(gpa, io, sock, .{ .share = Serve.n, .user = Serve.n, .settings = Serve.settings, .kick = Serve.kick, .users = Serve.listUsers, .shares = Serve.listShares, .activity = Serve.activity, .source = Serve.source }, null);
    defer l.stop();

    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var c: Cli = .{ .gpa = gpa, .io = io, .db = &db, .out = &w, .args = &.{ "add", "hal" }, .control = sock };
    try testing.expectError(error.Reported, userCmd(&c));
    try testing.expectEqual(null, try db.findUser(gpa, "hal"));

    Serve.from = .{ .file = users };
    c.pos = 0;
    try userCmd(&c);
    const hal = (try db.findUser(gpa, "hal")).?;
    gpa.free(hal.name);
}
