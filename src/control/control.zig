//! The control socket: how another process, usually the CLI, tells a running
//! `serve` that something changed in the store, so it can act at once (drop
//! connections whose access was tightened, reload settings) instead of at
//! the next connection. A Unix domain socket beside the store, mode 0600,
//! one request line per connection and one reply line:
//!
//!     share NAME   a share changed or was deleted
//!     share-kick writable|guests NAME   the same, and after a change that
//!                  relaxed it, drop the clients still acting on the old
//!                  rules (read-only trees, or anonymous sessions)
//!     user NAME    a user changed or was deleted
//!     settings     reload the settings
//!     web start [[ADDR:]PORT]   start the web console
//!     web stop     stop the web console
//!     list users   the users `serve` sees, ephemeral ones included
//!     list shares  the shares likewise
//!
//!     ok N         done; N connections were dropped
//!     msg TEXT     done; TEXT is for the person at the CLI
//!     err TEXT     refused
//!     list N       then N lines, as `user list` or `share list` prints them
//!
//! The server never trusts the line for what changed: it re-reads the store.
//! This component imports nothing from `smb/`; `Hooks` are how `serve` wires
//! it to the SMB server, as with web.Live.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const Kick = @import("../store/store.zig").Kick;

pub const max_line = 256;
pub const suffix = ".sock";
/// Longest socket path accepted (the OS limit is 104 on macOS, 108 on Linux).
pub const max_path = 100;

pub const Request = union(enum) {
    share: struct { name: []const u8, kick: Kick = .none },
    user: []const u8,
    settings,
    /// The address argument, if any.
    web_start: ?[]const u8,
    web_stop,
    list: List,
};

/// What `list` asks for.
pub const List = enum { users, shares };

/// Longest `list` reply accepted, lines included.
pub const max_list = 1024 * 1024;

/// One request line, without its newline; null when it isn't a command.
pub fn parse(line: []const u8) ?Request {
    const l = std.mem.trimEnd(u8, line, "\r");
    if (std.mem.eql(u8, l, "settings")) return .settings;
    if (std.mem.eql(u8, l, "web stop")) return .web_stop;
    if (std.mem.eql(u8, l, "list users")) return .{ .list = .users };
    if (std.mem.eql(u8, l, "list shares")) return .{ .list = .shares };
    if (std.mem.eql(u8, l, "web start")) return .{ .web_start = null };
    if (std.mem.startsWith(u8, l, "web start ")) {
        const arg = l[10..];
        if (arg.len == 0 or arg.len > 64) return null;
        for (arg) |ch| if (ch <= 0x20 or ch == 0x7f) return null;
        return .{ .web_start = arg };
    }
    const space = std.mem.indexOfScalar(u8, l, ' ') orelse return null;
    const arg = l[space + 1 ..];
    if (arg.len == 0 or arg.len > 128) return null;
    for (arg) |ch| if (ch < 0x20 or ch == 0x7f) return null;
    if (std.mem.eql(u8, l[0..space], "share")) return .{ .share = .{ .name = arg } };
    if (std.mem.eql(u8, l[0..space], "share-kick")) {
        const sp = std.mem.indexOfScalar(u8, arg, ' ') orelse return null;
        const name = arg[sp + 1 ..];
        if (name.len == 0) return null;
        const kick: Kick = if (std.mem.eql(u8, arg[0..sp], "writable")) .writable //
            else if (std.mem.eql(u8, arg[0..sp], "guests")) .guests //
            else return null;
        return .{ .share = .{ .name = name, .kick = kick } };
    }
    if (std.mem.eql(u8, l[0..space], "user")) return .{ .user = arg };
    return null;
}

pub const Reply = union(enum) {
    ok: usize,
    /// Done, with a message for the person at the CLI.
    text: []const u8,
    err: []const u8,
    /// Lines, each ending in a newline, owned by the caller of `handle`.
    lines: []u8,
};

/// `ok N\n`, `msg TEXT\n`, or `err TEXT\n` in `buf`; for `lines`, the
/// `list N\n` line that comes before them.
pub fn formatReply(buf: []u8, r: Reply) []const u8 {
    return switch (r) {
        .ok => |n| std.fmt.bufPrint(buf, "ok {d}\n", .{n}) catch "err reply\n",
        .text => |t| std.fmt.bufPrint(buf, "msg {s}\n", .{oneLine(t)}) catch "err reply\n",
        .err => |t| std.fmt.bufPrint(buf, "err {s}\n", .{t}) catch "err reply\n",
        .lines => |l| std.fmt.bufPrint(buf, "list {d}\n", .{std.mem.count(u8, l, "\n")}) catch "err reply\n",
    };
}

/// Replies are one line: a message stops at its first newline.
fn oneLine(t: []const u8) []const u8 {
    return t[0 .. std.mem.indexOfScalar(u8, t, '\n') orelse t.len];
}

pub fn parseReply(line: []const u8) ?Reply {
    const l = std.mem.trimEnd(u8, line, "\r\n");
    if (std.mem.startsWith(u8, l, "ok ")) return .{ .ok = std.fmt.parseInt(usize, l[3..], 10) catch return null };
    if (std.mem.startsWith(u8, l, "msg ")) return .{ .text = l[4..] };
    if (std.mem.startsWith(u8, l, "err ")) return .{ .err = l[4..] };
    return null;
}

/// The count of a `list N` reply line.
fn parseListHead(line: []const u8) ?usize {
    const l = std.mem.trimEnd(u8, line, "\r\n");
    if (!std.mem.startsWith(u8, l, "list ")) return null;
    return std.fmt.parseInt(usize, l[5..], 10) catch null;
}

/// What `serve` does for each request; `ctx` is passed back. Each action
/// returns how many connections it dropped.
pub const Hooks = struct {
    ctx: ?*anyopaque = null,
    share: *const fn (ctx: ?*anyopaque, name: []const u8, kick: Kick) usize,
    user: *const fn (ctx: ?*anyopaque, name: []const u8) usize,
    settings: *const fn (ctx: ?*anyopaque) void,
    /// Starts the web console (at an optional address); the reply text, if
    /// any, is written to `buf`.
    web_start: *const fn (ctx: ?*anyopaque, addr: ?[]const u8, buf: []u8) Reply,
    web_stop: *const fn (ctx: ?*anyopaque, buf: []u8) Reply,
    /// The users and the shares `serve` sees, as lines (allocated with
    /// `gpa`).
    users: *const fn (ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8,
    shares: *const fn (ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8,
};

/// Room for the longest reply line.
pub const reply_max = 320;

/// Runs one request line against the hooks. `lines` replies are allocated
/// with `gpa`, which the caller frees them with.
pub fn handle(h: Hooks, gpa: Allocator, line: []const u8, buf: []u8) Reply {
    const req = parse(line) orelse return .{ .err = "unknown command" };
    return switch (req) {
        .share => |s| .{ .ok = h.share(h.ctx, s.name, s.kick) },
        .user => |name| .{ .ok = h.user(h.ctx, name) },
        .settings => blk: {
            h.settings(h.ctx);
            break :blk .{ .ok = 0 };
        },
        .web_start => |addr| h.web_start(h.ctx, addr, buf),
        .web_stop => h.web_stop(h.ctx, buf),
        .list => |what| .{ .lines = (switch (what) {
            .users => h.users(h.ctx, gpa),
            .shares => h.shares(h.ctx, gpa),
        }) catch |e| return .{ .err = @errorName(e) } },
    };
}

// ---------------------------------------------------------------- location

/// Where the store lives, as the command line gave it.
pub const Where = struct {
    /// `--socket`: a path, or "none".
    arg: ?[]const u8 = null,
    /// The SQLite database, when a part uses one.
    db: ?[]const u8 = null,
    config: ?[]const u8 = null,
    users: ?[]const u8 = null,
};

/// The socket path, or null for none: `--socket` wins ("none" disables);
/// otherwise beside the first persistent store (database, then `--config`,
/// then `--users`); an in-memory store has nothing to notify about. The
/// caller frees the result.
pub fn pathFor(gpa: Allocator, w: Where) error{ NameTooLong, OutOfMemory }!?[]u8 {
    if (w.arg) |a| {
        if (std.mem.eql(u8, a, "none")) return null;
        if (a.len > max_path) return error.NameTooLong;
        return try gpa.dupe(u8, a);
    }
    const base = blk: {
        if (w.db) |d| if (!std.mem.eql(u8, d, ":memory:")) break :blk d;
        if (w.config) |c| break :blk c;
        if (w.users) |u| break :blk u;
        return null;
    };
    if (base.len + suffix.len > max_path) return error.NameTooLong;
    return try std.fmt.allocPrint(gpa, "{s}{s}", .{ base, suffix });
}

// ---------------------------------------------------------------- server

const Ucred = extern struct { pid: i32, uid: u32, gid: u32 };
extern "c" fn getpeereid(fd: c_int, uid: *c_uint, gid: *c_uint) c_int;

/// The user ID of the process at the other end of a Unix socket.
fn peerUid(fd: std.posix.fd_t) ?u32 {
    switch (builtin.os.tag) {
        .linux => {
            var cred: Ucred = undefined;
            var len: std.c.socklen_t = @sizeOf(Ucred);
            if (std.c.getsockopt(fd, std.c.SOL.SOCKET, std.c.SO.PEERCRED, &cred, &len) != 0) return null;
            return cred.uid;
        },
        else => {
            var uid: c_uint = undefined;
            var gid: c_uint = undefined;
            if (getpeereid(fd, &uid, &gid) != 0) return null;
            return uid;
        },
    }
}

/// A silent peer can't hold the server or the CLI for long.
fn setTimeouts(fd: std.posix.fd_t) void {
    const tv: std.c.timeval = .{ .sec = 2, .usec = 0 };
    _ = std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.RCVTIMEO, &tv, @sizeOf(std.c.timeval));
    _ = std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.SNDTIMEO, &tv, @sizeOf(std.c.timeval));
}

pub const Listener = struct {
    gpa: Allocator,
    io: Io,
    path: [:0]u8,
    server: net.Server,
    hooks: Hooks,
    accepting: Io.Future(void) = undefined,

    /// Binds `path` (mode 0600) and serves requests on a thread. A socket
    /// left by a dead server is replaced; one that answers is
    /// `error.AddressInUse`; any other kind of file is left alone and an
    /// error.
    pub fn start(gpa: Allocator, io: Io, path: []const u8, hooks: Hooks) !*Listener {
        const ua = try net.UnixAddress.init(path);
        const z = try gpa.dupeSentinel(u8, path, 0);
        errdefer gpa.free(z);
        if (Io.Dir.cwd().statFile(io, path, .{})) |st| {
            if (st.kind != .unix_domain_socket) return error.NotASocket;
            if (ua.connect(io)) |live| {
                live.close(io);
                return error.AddressInUse;
            } else |_| {}
            _ = std.c.unlink(z);
        } else |_| {}
        // The socket file is created with the umask's permissions. The umask
        // is the process's, so this runs at `serve`'s start, before the SMB
        // server or web console can create files that would get it too.
        const old = std.c.umask(0o177);
        defer _ = std.c.umask(old);
        var server = try ua.listen(io, .{});
        errdefer server.deinit(io);
        const l = try gpa.create(Listener);
        errdefer gpa.destroy(l);
        l.* = .{ .gpa = gpa, .io = io, .path = z, .server = server, .hooks = hooks };
        l.accepting = try io.concurrent(acceptLoop, .{l});
        return l;
    }

    /// Stops serving (after the request in progress), removes the socket
    /// file, and frees `l`.
    pub fn stop(l: *Listener) void {
        l.accepting.cancel(l.io);
        _ = std.c.unlink(l.path);
        l.server.deinit(l.io);
        l.gpa.free(l.path);
        l.gpa.destroy(l);
    }
};

fn acceptLoop(l: *Listener) void {
    while (true) {
        const stream = l.server.accept(l.io) catch |e| {
            if (e != error.Canceled) std.log.warn("control accept: {s}", .{@errorName(e)});
            return;
        };
        // Only `accept` may see `stop`'s cancel: one landing in serveOne
        // would be swallowed there, and the next accept would block for good.
        const old = l.io.swapCancelProtection(.blocked);
        serveOne(l, stream);
        _ = l.io.swapCancelProtection(old);
    }
}

/// One request: same user (or root) only, one line in, one line out.
fn serveOne(l: *Listener, stream: net.Stream) void {
    defer stream.close(l.io);
    const fd = stream.socket.handle;
    const uid = peerUid(fd) orelse return;
    if (uid != 0 and uid != std.c.geteuid()) return;
    setTimeouts(fd);
    var rbuf: [max_line + 1]u8 = undefined;
    var text: [reply_max]u8 = undefined;
    var r = stream.reader(l.io, &rbuf);
    const reply: Reply = if (r.interface.takeDelimiter('\n')) |maybe|
        (if (maybe) |line| handle(l.hooks, l.gpa, line, &text) else Reply{ .err = "empty request" })
    else |_|
        Reply{ .err = "bad request" };
    defer if (reply == .lines) l.gpa.free(reply.lines);
    var out: [reply_max + 8]u8 = undefined;
    var wbuf: [reply_max + 8]u8 = undefined;
    var w = stream.writer(l.io, &wbuf);
    w.interface.writeAll(formatReply(&out, reply)) catch return;
    if (reply == .lines) w.interface.writeAll(reply.lines) catch return;
    w.interface.flush() catch {};
}

// ---------------------------------------------------------------- client

pub const Result = union(enum) {
    /// The server did it, dropping this many connections.
    done: usize,
    /// Nothing is listening: no server is running. Not a problem.
    no_server,
    /// The server did it and has this to say (in the caller's buffer).
    text: []const u8,
    /// The server refused, with this reason (in the caller's buffer).
    refused: []const u8,
    /// The socket exists but this user may not use it.
    denied,
    /// Anything else, as text.
    failed: []const u8,
};

/// Sends `line` to the server at `path` and waits (briefly) for its reply.
/// Text in the result lives in `buf`, which should hold `reply_max` bytes.
pub fn notify(io: Io, path: []const u8, line: []const u8, buf: []u8) Result {
    const ua = net.UnixAddress.init(path) catch return .{ .failed = "the control path is too long" };
    const stream = ua.connect(io) catch |e| return switch (e) {
        error.FileNotFound, error.ConnectionRefused, error.NotDir => .no_server,
        error.AccessDenied, error.PermissionDenied => .denied,
        else => .{ .failed = @errorName(e) },
    };
    defer stream.close(io);
    // As the server checks the CLI: a socket another user bound first (in a
    // directory others can write) would hear the CLI's changes and could
    // forge its replies.
    const uid = peerUid(stream.socket.handle) orelse return .{ .failed = "could not tell who owns the control socket" };
    if (uid != std.c.geteuid() and uid != 0) return .{ .failed = "the control socket belongs to another user; not telling it" };
    setTimeouts(stream.socket.handle);
    var wbuf: [max_line + 2]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    w.interface.print("{s}\n", .{line}) catch return .{ .failed = "could not send" };
    w.interface.flush() catch return .{ .failed = "could not send" };
    var rbuf: [reply_max + 8]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    const got = r.interface.takeDelimiter('\n') catch return .{ .failed = "no reply (timed out?)" };
    const reply = parseReply(got orelse return .{ .failed = "no reply" }) orelse return .{ .failed = "unreadable reply" };
    return switch (reply) {
        .ok => |n| .{ .done = n },
        .text => |t| .{ .text = keep(buf, t) },
        .err => |t| .{ .refused = keep(buf, t) },
        .lines => .{ .failed = "unreadable reply" },
    };
}

pub const ListResult = union(enum) {
    /// The lines, each ending in a newline; the caller frees them.
    lines: []u8,
    /// No server is running (so nothing is ephemeral).
    no_server,
    denied,
    /// Anything else, as text (static, or in the caller's buffer).
    failed: []const u8,
};

/// Asks the server at `path` for its users or shares.
pub fn fetchList(io: Io, gpa: Allocator, path: []const u8, what: List, buf: []u8) ListResult {
    const ua = net.UnixAddress.init(path) catch return .{ .failed = "the control path is too long" };
    const stream = ua.connect(io) catch |e| return switch (e) {
        error.FileNotFound, error.ConnectionRefused, error.NotDir => .no_server,
        error.AccessDenied, error.PermissionDenied => .denied,
        else => .{ .failed = @errorName(e) },
    };
    defer stream.close(io);
    const uid = peerUid(stream.socket.handle) orelse return .{ .failed = "could not tell who owns the control socket" };
    if (uid != std.c.geteuid() and uid != 0) return .{ .failed = "the control socket belongs to another user; not asking it" };
    setTimeouts(stream.socket.handle);
    var wbuf: [32]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    w.interface.print("list {s}\n", .{@tagName(what)}) catch return .{ .failed = "could not send" };
    w.interface.flush() catch return .{ .failed = "could not send" };
    var rbuf: [reply_max + 8]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    const head = (r.interface.takeDelimiter('\n') catch return .{ .failed = "no reply (timed out?)" }) orelse return .{ .failed = "no reply" };
    const count = parseListHead(head) orelse {
        if (parseReply(head)) |reply| if (reply == .err) return .{ .failed = keep(buf, reply.err) };
        return .{ .failed = "unreadable reply" };
    };
    var lines: std.ArrayList(u8) = .empty;
    // Every return below but the last is a failure that drops the lines.
    defer lines.deinit(gpa);
    for (0..count) |_| {
        const line = (r.interface.takeDelimiter('\n') catch return .{ .failed = "reply cut short" }) orelse return .{ .failed = "reply cut short" };
        if (lines.items.len + line.len + 1 > max_list) return .{ .failed = "reply too long" };
        lines.appendSlice(gpa, line) catch return .{ .failed = "out of memory" };
        lines.append(gpa, '\n') catch return .{ .failed = "out of memory" };
    }
    return .{ .lines = lines.toOwnedSlice(gpa) catch return .{ .failed = "out of memory" } };
}

fn keep(buf: []u8, t: []const u8) []const u8 {
    const n = @min(buf.len, t.len);
    @memcpy(buf[0..n], t[0..n]);
    return buf[0..n];
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const long: [200]u8 = @splat('x');

test "requests parse, and everything else is refused" {
    try testing.expectEqualStrings("docs", parse("share docs").?.share.name);
    try testing.expectEqual(Kick.none, parse("share docs").?.share.kick);
    try testing.expectEqual(Kick.writable, parse("share-kick writable Team files").?.share.kick);
    try testing.expectEqualStrings("Team files", parse("share-kick guests Team files").?.share.name);
    try testing.expect(parse("share-kick") == null);
    try testing.expect(parse("share-kick writable") == null);
    try testing.expect(parse("share-kick writable ") == null);
    try testing.expect(parse("share-kick everyone docs") == null);
    try testing.expectEqualStrings("hal 9000", parse("user hal 9000\r").?.user);
    try testing.expect(parse("settings").? == .settings);
    try testing.expect(parse("settings now") == null);
    try testing.expect(parse("web stop").? == .web_stop);
    try testing.expect(parse("web start").?.web_start == null);
    try testing.expectEqualStrings("[::1]:8445", parse("web start [::1]:8445").?.web_start.?);
    try testing.expect(parse("web start a b") == null);
    try testing.expect(parse("web restart") == null);
    try testing.expect(parse("share") == null);
    try testing.expect(parse("share ") == null);
    try testing.expect(parse("shutdown now") == null);
    try testing.expect(parse("share a\x00b") == null);
    try testing.expect(parse("") == null);
    try testing.expect(parse("share " ++ &long) == null);
}

test "replies round trip" {
    var buf: [96]u8 = undefined;
    try testing.expectEqualStrings("ok 3\n", formatReply(&buf, .{ .ok = 3 }));
    try testing.expectEqual(@as(usize, 3), parseReply("ok 3\n").?.ok);
    try testing.expectEqualStrings("no", parseReply("err no\n").?.err);
    try testing.expectEqualStrings("hi", formatReply(&buf, .{ .text = "hi\nthere" })[4..6]);
    try testing.expectEqualStrings("hi", parseReply("msg hi\n").?.text);
    try testing.expect(parseReply("ok x") == null);
    try testing.expect(parseReply("what") == null);
}

const Count = struct {
    shares: usize = 0,
    users: usize = 0,
    reloads: usize = 0,
    kick: Kick = .none,
    last: [32]u8 = undefined,
    last_len: usize = 0,

    fn from(ctx: ?*anyopaque) *Count {
        return @ptrCast(@alignCast(ctx.?));
    }
    fn note(c: *Count, name: []const u8) void {
        c.last_len = @min(name.len, c.last.len);
        @memcpy(c.last[0..c.last_len], name[0..c.last_len]);
    }
    fn share(ctx: ?*anyopaque, name: []const u8, kick: Kick) usize {
        const c = from(ctx);
        c.shares += 1;
        c.kick = kick;
        c.note(name);
        return 2;
    }
    fn user(ctx: ?*anyopaque, name: []const u8) usize {
        const c = from(ctx);
        c.users += 1;
        c.note(name);
        return 1;
    }
    fn settings(ctx: ?*anyopaque) void {
        from(ctx).reloads += 1;
    }
    fn webStart(_: ?*anyopaque, addr: ?[]const u8, buf: []u8) Reply {
        return .{ .text = std.fmt.bufPrint(buf, "up on {s}", .{addr orelse "?"}) catch "?" };
    }
    fn webStop(_: ?*anyopaque, _: []u8) Reply {
        return .{ .text = "stopped" };
    }
    fn listUsers(_: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
        return gpa.dupe(u8, "hal\tsmb\nart\tweb\tephemeral\n");
    }
    fn listShares(_: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
        return gpa.dupe(u8, "");
    }
    fn hooks(c: *Count) Hooks {
        return .{ .ctx = c, .share = share, .user = user, .settings = settings, .web_start = webStart, .web_stop = webStop, .users = listUsers, .shares = listShares };
    }
};

test "requests run the hooks" {
    var c: Count = .{};
    const h = c.hooks();
    var hb: [reply_max]u8 = undefined;
    try testing.expectEqual(@as(usize, 2), handle(h, testing.allocator, "share docs", &hb).ok);
    try testing.expectEqualStrings("docs", c.last[0..c.last_len]);
    try testing.expectEqual(Kick.none, c.kick);
    try testing.expectEqual(@as(usize, 2), handle(h, testing.allocator, "share-kick guests docs", &hb).ok);
    try testing.expectEqual(Kick.guests, c.kick);
    try testing.expectEqual(@as(usize, 1), handle(h, testing.allocator, "user art", &hb).ok);
    try testing.expectEqual(@as(usize, 0), handle(h, testing.allocator, "settings", &hb).ok);
    try testing.expectEqualStrings("unknown command", handle(h, testing.allocator, "reboot", &hb).err);
    try testing.expectEqualStrings("up on 127.0.0.1:9", handle(h, testing.allocator, "web start 127.0.0.1:9", &hb).text);
    try testing.expectEqualStrings("up on ?", handle(h, testing.allocator, "web start", &hb).text);
    try testing.expectEqualStrings("stopped", handle(h, testing.allocator, "web stop", &hb).text);
    try testing.expectEqual(@as(usize, 2), c.shares);
    try testing.expectEqual(@as(usize, 1), c.users);
    try testing.expectEqual(@as(usize, 1), c.reloads);
}

test "the socket sits beside the first persistent store" {
    const g = testing.allocator;
    const a = (try pathFor(g, .{ .db = "var/z.db", .config = "c.conf" })).?;
    defer g.free(a);
    try testing.expectEqualStrings("var/z.db.sock", a);
    const b = (try pathFor(g, .{ .db = ":memory:", .users = "etc/users" })).?;
    defer g.free(b);
    try testing.expectEqualStrings("etc/users.sock", b);
    const c = (try pathFor(g, .{ .arg = "/run/zsmbd.sock", .db = "z.db" })).?;
    defer g.free(c);
    try testing.expectEqualStrings("/run/zsmbd.sock", c);
    try testing.expectEqual(null, try pathFor(g, .{ .arg = "none", .db = "z.db" }));
    try testing.expectEqual(null, try pathFor(g, .{ .db = ":memory:" }));
    try testing.expectEqual(null, try pathFor(g, .{}));
    try testing.expectError(error.NameTooLong, pathFor(g, .{ .db = long[0..99] }));
}

fn tmpSocket(tmp: *testing.TmpDir, buf: []u8) ![]const u8 {
    var dir: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(testing.io, &dir);
    return std.fmt.bufPrint(buf, "{s}/c.sock", .{dir[0..n]});
}

test "a client reaches a listening server; stale sockets are replaced" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;

    var nb: [reply_max]u8 = undefined;
    // Nobody listening.
    try testing.expect(notify(testing.io, path, "settings", &nb) == .no_server);

    var c: Count = .{};
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks());
    defer l.stop();
    const st = try tmp.dir.statFile(testing.io, "c.sock", .{});
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);

    try testing.expectEqual(@as(usize, 2), notify(testing.io, path, "share docs", &nb).done);
    try testing.expectEqualStrings("docs", c.last[0..c.last_len]);
    try testing.expectEqual(@as(usize, 1), notify(testing.io, path, "user art", &nb).done);
    try testing.expectEqual(@as(usize, 0), notify(testing.io, path, "settings", &nb).done);
    try testing.expect(notify(testing.io, path, "reboot", &nb) == .refused);
    try testing.expectEqualStrings("up on 8445", notify(testing.io, path, "web start 8445", &nb).text);
    const users = fetchList(testing.io, testing.allocator, path, .users, &nb).lines;
    defer testing.allocator.free(users);
    try testing.expectEqualStrings("hal\tsmb\nart\tweb\tephemeral\n", users);
    const shares = fetchList(testing.io, testing.allocator, path, .shares, &nb).lines;
    defer testing.allocator.free(shares);
    try testing.expectEqualStrings("", shares);
    try testing.expectEqualStrings("stopped", notify(testing.io, path, "web stop", &nb).text);
    try testing.expectEqual(@as(usize, 1), c.reloads);

    // A second server on a live socket refuses to start.
    try testing.expectError(error.AddressInUse, Listener.start(testing.allocator, testing.io, path, c.hooks()));
}

test "a regular file is never replaced" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "c.sock", .data = "precious" });
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    var c: Count = .{};
    try testing.expectError(error.NotASocket, Listener.start(testing.allocator, testing.io, path, c.hooks()));
    const kept = try tmp.dir.readFileAlloc(testing.io, "c.sock", testing.allocator, .limited(64));
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("precious", kept);
}

test "fuzz: control requests and replies" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            if (parse(in)) |req| switch (req) {
                .share => |s| try testing.expect(s.name.len > 0 and s.name.len <= 128),
                .user => |name| try testing.expect(name.len > 0 and name.len <= 128),
                .settings, .web_stop, .list => {},
                .web_start => |a| if (a) |x| try testing.expect(x.len > 0 and x.len <= 64),
            };
            _ = parseReply(in);
            _ = parseListHead(in);
        }
    }.one, &.{ "share docs", "share-kick writable Team files", "user hal\r", "settings", "list users", "ok 12\n", "err nope", "list 3\n" });
}
