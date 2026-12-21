//! The control socket: how other processes (the CLI, and the web console,
//! `zsmbd web`) reach a running `serve`. They tell it that something
//! changed in the store, so it can act at once (drop connections whose
//! access was tightened, reload settings) instead of at the next
//! connection, and ask it for what only it knows. A Unix domain socket
//! beside the store, mode 0600, one request line per connection:
//!
//!     share NAME     a share changed or was deleted
//!     user NAME      a user changed or was deleted
//!     settings       reload the settings
//!     kick ID        drop connection ID
//!     list users     the users `serve` sees
//!     list shares    the shares, ephemeral ones included
//!     list activity  one line of JSON: connections, events, counters
//!     list sources   where `serve` reads its store: one line
//!                    (`sourceLine`)
//!
//!     ok N           done; N connections were dropped
//!     err TEXT       refused
//!     list N         then N lines (`shareLine`, `userLine`, or JSON)
//!
//! The server never trusts the line for what changed: it re-reads the store.
//! This component imports nothing from `smb/`; `Hooks` are how `serve` wires
//! it to the SMB server.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const store = @import("../store/store.zig");
const textfile = @import("../store/textfile.zig");
const timed = @import("../shared/timed.zig");
const accept = @import("../shared/accept.zig");
const Share = store.Share;
const User = store.User;
const Source = store.Source;

pub const max_line = 256;
/// Longest NAME a `share NAME` or `user NAME` request may give, in bytes.
pub const max_name = 128;
pub const suffix = ".sock";
/// Longest socket path accepted (the OS limit is 104 on macOS, 108 on Linux).
pub const max_path = 100;

pub const Request = union(enum) {
    share: []const u8,
    user: []const u8,
    settings,
    kick: u64,
    list: List,
};

/// What `list` asks for.
pub const List = enum { users, shares, activity, sources };

/// Longest `list` reply accepted, lines included.
pub const max_list = 1024 * 1024;

/// `req` as its request line, without the newline, in `buf`: what
/// `parse` reads back. A NAME too long for a line doesn't fit.
pub fn requestLine(buf: []u8, req: Request) error{NoSpaceLeft}![]const u8 {
    return switch (req) {
        .share => |n| std.fmt.bufPrint(buf, "share {s}", .{n}),
        .user => |n| std.fmt.bufPrint(buf, "user {s}", .{n}),
        .settings => std.fmt.bufPrint(buf, "settings", .{}),
        .kick => |id| std.fmt.bufPrint(buf, "kick {d}", .{id}),
        .list => |what| std.fmt.bufPrint(buf, "list {t}", .{what}),
    };
}

/// One request line, without its newline; null when it isn't a command.
pub fn parse(line: []const u8) ?Request {
    const l = std.mem.trimEnd(u8, line, "\r");
    if (std.mem.eql(u8, l, "settings")) return .settings;
    if (std.mem.startsWith(u8, l, "list ")) return .{ .list = std.meta.stringToEnum(List, l[5..]) orelse return null };
    if (std.mem.startsWith(u8, l, "kick ")) return .{ .kick = std.fmt.parseInt(u64, l[5..], 10) catch return null };
    const space = std.mem.indexOfScalar(u8, l, ' ') orelse return null;
    const arg = l[space + 1 ..];
    if (arg.len == 0 or arg.len > max_name) return null;
    if (store.names.hasControl(arg)) return null;
    if (std.mem.eql(u8, l[0..space], "share")) return .{ .share = arg };
    if (std.mem.eql(u8, l[0..space], "user")) return .{ .user = arg };
    return null;
}

pub const Reply = union(enum) {
    ok: usize,
    err: []const u8,
    /// Lines, each ending in a newline, owned by the caller of `handle`.
    lines: []u8,
};

/// `ok N\n` or `err TEXT\n` in `buf`; for `lines`, the `list N\n` line
/// that comes before them.
pub fn formatReply(buf: []u8, r: Reply) []const u8 {
    return switch (r) {
        .ok => |n| std.fmt.bufPrint(buf, "ok {d}\n", .{n}) catch "err reply\n",
        .err => |t| std.fmt.bufPrint(buf, "err {s}\n", .{oneLine(t)}) catch "err reply\n",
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
    if (std.mem.startsWith(u8, l, "err ")) return .{ .err = l[4..] };
    return null;
}

/// The count of a `list N` reply line.
fn parseListHead(line: []const u8) ?usize {
    const l = std.mem.trimEnd(u8, line, "\r\n");
    if (!std.mem.startsWith(u8, l, "list ")) return null;
    return std.fmt.parseInt(usize, l[5..], 10) catch null;
}

/// What `serve` does for each request; `ctx` is passed back. Each change
/// returns how many connections it dropped.
pub const Hooks = struct {
    ctx: ?*anyopaque = null,
    /// Share or user `name` changed in the store; each returns the
    /// connections it dropped, or fails when the change couldn't be
    /// applied (`serve` can't read its config file, say).
    share: *const fn (ctx: ?*anyopaque, name: []const u8) anyerror!usize,
    user: *const fn (ctx: ?*anyopaque, name: []const u8) anyerror!usize,
    /// Reloads the settings.
    settings: *const fn (ctx: ?*anyopaque) anyerror!usize,
    /// Drops one connection; false if there is none with that ID.
    kick: *const fn (ctx: ?*anyopaque, id: u64) bool,
    /// The users and the shares `serve` sees (freed with `store.freeUsers`
    /// and `store.freeShares`), and its activity as one line of JSON, all
    /// allocated with `gpa`.
    users: *const fn (ctx: ?*anyopaque, gpa: Allocator) anyerror![]User,
    shares: *const fn (ctx: ?*anyopaque, gpa: Allocator) anyerror![]Share,
    activity: *const fn (ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8,
    /// Where `serve` reads its store, freed with `store.freeSource`.
    source: *const fn (ctx: ?*anyopaque, gpa: Allocator) anyerror!Source,
    /// Why the store last failed (`Db.problem`), in `buf`; empty if it
    /// can't say.
    problem: ?*const fn (ctx: ?*anyopaque, buf: []u8) []const u8 = null,
};

/// Room for the longest reply line.
pub const reply_max = 320;

/// Room for a reply's text: what's left of the line after `err ` and the
/// newline.
pub const Text = [reply_max - 8]u8;

/// Why a request failed, as its `err` reply says it (in `buf`): for a
/// store that can't be read, the store's own message, escaped.
fn failure(h: Hooks, e: anyerror, buf: *Text) []const u8 {
    return switch (e) {
        error.Store, error.HostFailed => {
            var pb: [store.Problem.max]u8 = undefined;
            const why = if (h.problem) |p| p(h.ctx, &pb) else "";
            if (why.len == 0) return "it can't read its config file; its log says why";
            const lead = "it can't read its config file: ";
            @memcpy(buf[0..lead.len], lead);
            return buf[0 .. lead.len + store.names.escapeInto(buf[lead.len..], why).len];
        },
        error.OutOfMemory => "out of memory",
        error.UnreportablePath => "the config file's path has control characters",
        else => @errorName(e),
    };
}

/// The reply to a change: the connections it dropped, or why it wasn't
/// applied.
fn applied(h: Hooks, dropped: anyerror!usize, buf: *Text) Reply {
    const n = dropped catch |e| return .{ .err = failure(h, e, buf) };
    return .{ .ok = n };
}

/// Runs one request line against the hooks. `lines` replies are allocated
/// with `gpa`, which the caller frees them with; `err` text may be in
/// `buf`.
pub fn handle(h: Hooks, gpa: Allocator, line: []const u8, buf: *Text) Reply {
    const req = parse(line) orelse return .{ .err = "unknown command" };
    return switch (req) {
        .share => |name| applied(h, h.share(h.ctx, name), buf),
        .user => |name| applied(h, h.user(h.ctx, name), buf),
        .settings => applied(h, h.settings(h.ctx), buf),
        .kick => |id| if (h.kick(h.ctx, id)) .{ .ok = 1 } else .{ .err = "no such connection" },
        .list => |what| .{ .lines = listLines(h, gpa, what) catch |e| return .{ .err = failure(h, e, buf) } },
    };
}

/// The reply lines of `list WHAT`, allocated with `gpa`.
fn listLines(h: Hooks, gpa: Allocator, what: List) ![]u8 {
    var out: Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    switch (what) {
        .users => {
            const users = try h.users(h.ctx, gpa);
            defer store.freeUsers(gpa, users);
            for (users) |u| try userLine(&out.writer, u);
        },
        .shares => {
            const shares = try h.shares(h.ctx, gpa);
            defer store.freeShares(gpa, shares);
            for (shares) |s| try shareLine(&out.writer, s);
        },
        .activity => return h.activity(h.ctx, gpa),
        .sources => {
            const s = try h.source(h.ctx, gpa);
            defer store.freeSource(gpa, s);
            try sourceLine(&out.writer, s);
        },
    }
    return out.toOwnedSlice();
}

// ---------------------------------------------------------------- list lines

/// One share as `list shares` sends it (the CLI prints it as a config-file
/// line, `cli.printShareRecords`): name,
/// path, `read-only`, `guest`, and `ephemeral` when they hold, then
/// `# COMMENT` if any, separated by tabs. Names, paths, and comments hold
/// no control characters (policy validates them), so a tab separates.
pub fn shareLine(w: *Io.Writer, s: Share) Io.Writer.Error!void {
    try w.print("{s}\t{s}{s}{s}{s}", .{ s.name, s.path, if (s.read_only) "\tread-only" else "", if (s.guest_ok) "\tguest" else "", if (s.ephemeral) "\tephemeral" else "" });
    if (s.comment.len > 0) try w.print("\t# {s}", .{s.comment});
    try w.writeAll("\n");
}

/// One user as `list users` sends it (the CLI prints `user NAME passwd`
/// or `nopasswd`): name, then
/// `password` or `no password`.
pub fn userLine(w: *Io.Writer, u: User) Io.Writer.Error!void {
    try w.print("{s}\t{s}\n", .{ u.name, if (u.has_password) "password" else "no password" });
}

/// A `shareLine` (without its newline) read back; its strings point into
/// `line`. Null when it isn't one, or holds a control character, which no
/// stored name, path, or comment has.
pub fn parseShareLine(line: []const u8) ?Share {
    if (!onlyTabs(line)) return null;
    var it = std.mem.splitScalar(u8, line, '\t');
    var s: Share = .{ .name = it.first(), .path = it.next() orelse return null };
    if (s.name.len == 0 or s.path.len == 0) return null;
    while (it.next()) |f| {
        if (std.mem.eql(u8, f, "read-only")) s.read_only = true //
        else if (std.mem.eql(u8, f, "guest")) s.guest_ok = true //
        else if (std.mem.eql(u8, f, "ephemeral")) s.ephemeral = true //
        else if (std.mem.startsWith(u8, f, "# ") and it.peek() == null) s.comment = f[2..] //
        else return null;
    }
    return s;
}

/// Whether `line`'s only control characters (C0, DEL, or C1, as
/// `names.hasControl` has them) are the tabs between fields.
fn onlyTabs(line: []const u8) bool {
    var it = std.mem.splitScalar(u8, line, '\t');
    while (it.next()) |f| if (store.names.hasControl(f)) return false;
    return true;
}

/// A `userLine` (without its newline) read back; its name points into
/// `line`. Null when it isn't one, or holds a control character.
pub fn parseUserLine(line: []const u8) ?User {
    if (!onlyTabs(line)) return null;
    var it = std.mem.splitScalar(u8, line, '\t');
    const name = it.first();
    const pw = it.next() orelse return null;
    const u: User = .{ .name = name, .has_password = std.mem.eql(u8, pw, "password") };
    if (name.len == 0 or !(u.has_password or std.mem.eql(u8, pw, "no password"))) return null;
    if (it.next() != null) return null;
    return u;
}

/// The store's source as `list sources` sends it: `memory`, `stdin`, or
/// the config file's canonical absolute path. A path with a control
/// character (which would split the reply) is refused, and the request
/// with it.
pub fn sourceLine(w: *Io.Writer, s: Source) (Io.Writer.Error || error{UnreportablePath})!void {
    switch (s) {
        .memory, .stdin => try w.print("{t}\n", .{s}),
        .file => |path| {
            if (store.names.hasControl(path)) return error.UnreportablePath;
            try w.print("{s}\n", .{path});
        },
    }
}

/// A `sourceLine` (without its newline) read back; a path points into
/// `line`. Null when it isn't one: a path is absolute, without control
/// characters.
pub fn parseSourceLine(line: []const u8) ?Source {
    if (std.mem.eql(u8, line, "memory")) return .memory;
    if (std.mem.eql(u8, line, "stdin")) return .stdin;
    if (line.len > 0 and line[0] == '/' and !store.names.hasControl(line)) return .{ .file = line };
    return null;
}

// ---------------------------------------------------------------- location

/// Where the store lives, as the command line gave it.
pub const Where = struct {
    /// `--socket`: a path, or "none".
    arg: ?[]const u8 = null,
    /// `--config FILE`'s file.
    config: ?[]const u8 = null,
};

/// The socket path, or null for none: `--socket` wins ("none" disables);
/// otherwise beside the config file; an in-memory store has nothing to
/// notify about. The caller frees the result.
pub fn pathFor(gpa: Allocator, w: Where) error{ NameTooLong, OutOfMemory }!?[]u8 {
    if (w.arg) |a| {
        if (std.mem.eql(u8, a, "none")) return null;
        if (a.len > max_path) return error.NameTooLong;
        return try gpa.dupe(u8, a);
    }
    const base = w.config orelse return null;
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

/// Every read and write on a control connection, at both ends, gives up
/// after this: the server answers one connection at a time, so a silent
/// peer mustn't hold it (or the CLI, or the console) for long, and a
/// request takes milliseconds.
pub const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } };

pub const Listener = struct {
    gpa: Allocator,
    io: Io,
    path: [:0]u8,
    server: net.Server,
    hooks: Hooks,
    accepting: Io.Future(void) = undefined,

    /// Who a socket made by root goes to: `serve --run-as NAME`'s NAME,
    /// whose CLI and console then reach it.
    pub const Owner = struct { uid: std.posix.uid_t, gid: std.posix.gid_t };

    /// Binds `path` (mode 0600, given to `owner` if set) and serves
    /// requests on a thread. A socket left by a dead server (one that
    /// refuses connections) is replaced; one that answers is
    /// `error.AddressInUse`; one that can't be tried (another user's, say)
    /// and any other kind of file are left alone and an error.
    pub fn start(gpa: Allocator, io: Io, path: []const u8, hooks: Hooks, owner: ?Owner) !*Listener {
        // Within every platform's `sun_path` (Zig's own check allows
        // Linux's 108 bytes, and its listen panics past macOS's 104).
        if (path.len > max_path) return error.NameTooLong;
        const ua = try net.UnixAddress.init(path);
        const z = try gpa.dupeSentinel(u8, path, 0);
        errdefer gpa.free(z);
        if (Io.Dir.cwd().statFile(io, path, .{})) |st| {
            if (st.kind != .unix_domain_socket) return error.NotASocket;
            if (ua.connect(io)) |live| {
                live.close(io);
                return error.AddressInUse;
            } else |e| switch (e) {
                error.ConnectionRefused => _ = std.c.unlink(z),
                // Gone since the stat: nothing to replace.
                error.FileNotFound => {},
                else => return e,
            }
        } else |_| {}
        // The socket file is created with the umask's permissions. The umask
        // is the process's, so this runs at `serve`'s start, before the SMB
        // server can create files that would get it too.
        var server = if (owner) |o| try listenOwned(gpa, io, z, o) else listen: {
            const old = std.c.umask(0o177);
            defer _ = std.c.umask(old);
            break :listen try ua.listen(io, .{});
        };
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

/// `listen` on `path` for a socket given to `o`, made by root in a
/// directory `o` may write: bound in a directory of root's own beside it
/// (mode 0700, which `o` can't enter), given to `o` there through that
/// directory's descriptor, then renamed into place. A chown by path could
/// be sent to another file by `o` renaming a hard link over the name.
fn listenOwned(gpa: Allocator, io: Io, path: [:0]const u8, o: Listener.Owner) !net.Server {
    const dir_path = std.fs.path.dirname(path) orelse ".";
    const dir_z = try gpa.dupeSentinel(u8, dir_path, 0);
    defer gpa.free(dir_z);
    const base = try gpa.dupeSentinel(u8, std.fs.path.basename(path), 0);
    defer gpa.free(base);
    const dfd = std.c.open(dir_z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true });
    if (dfd < 0) return error.SocketDirectory;
    defer _ = std.c.close(dfd);
    // A name nobody else is using, two bytes long, so the path bound
    // (`DIR/.N/s`) is at most 3 bytes longer than the socket's own
    // (`DIR/B`, B at least 1 byte), and a socket path within `max_path`
    // fits every platform's `sun_path` (macOS's 104 bytes, NUL included).
    const names = "0123456789abcdefghijklmnopqrstuvwxyz";
    var r: [1]u8 = undefined;
    io.random(&r);
    var name_buf: [3]u8 = .{ '.', 0, 0 };
    const tmp: [:0]const u8 = name_buf[0..2 :0];
    for (0..names.len) |k| {
        name_buf[1] = names[(r[0] + k) % names.len];
        if (std.c.mkdirat(dfd, tmp, 0o700) == 0) break;
        if (std.c.errno(@as(c_int, -1)) != .EXIST) return error.SocketDirectory;
    } else return error.SocketDirectory;
    defer _ = std.c.unlinkat(dfd, tmp, std.c.AT.REMOVEDIR);
    const tfd = std.c.openat(dfd, tmp, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true });
    if (tfd < 0) return error.SocketDirectory;
    defer _ = std.c.close(tfd);
    // Still the directory just made, not one `o` swapped in.
    const st = textfile.File.statOwner(tfd, ".") catch return error.SocketDirectory;
    if (st.uid != std.c.geteuid() or st.mode & 0o077 != 0) return error.SocketDirectory;
    var server = try bindIn(tfd);
    errdefer server.deinit(io);
    errdefer _ = std.c.unlinkat(tfd, "s", 0);
    // Through the descriptor: had `o` swapped the directory before the
    // bind, the socket isn't in this one, and this fails.
    if (std.c.fchownat(tfd, "s", o.uid, o.gid, std.c.AT.SYMLINK_NOFOLLOW) != 0) return error.SocketOwner;
    if (std.c.renameat(tfd, "s", dfd, base) != 0) return error.SocketDirectory;
    return server;
}

/// A listening socket bound as `s` in directory `dir`, mode 0600: bound
/// by a child process that changes to the directory through its
/// descriptor, so no name is looked up on the way (a path to it would
/// follow whatever link its owner swapped in for a directory, and root
/// would make the socket there), while this process's directory, which
/// its other threads may rely on, stays. The child calls only
/// async-signal-safe functions. Neither Linux's `/proc/self/fd` (absent
/// in some containers) nor macOS (no public `bindat`) offers another way.
fn bindIn(dir: std.c.fd_t) !net.Server {
    // Close-on-exec from the start where the OS can (Linux); macOS sets it
    // just after. zsmbd runs no other program, so the gap leaks nothing.
    const cloexec: c_uint = if (builtin.os.tag == .linux) std.c.SOCK.CLOEXEC else 0;
    const sock = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM | cloexec, 0);
    if (sock < 0) return error.SocketDirectory;
    errdefer _ = std.c.close(sock);
    if (std.c.fcntl(sock, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) < 0) return error.SocketDirectory;
    var sa: std.c.sockaddr.un = std.mem.zeroes(std.c.sockaddr.un);
    sa.family = std.c.AF.UNIX;
    sa.path[0] = 's';
    const len: std.c.socklen_t = @intCast(@offsetOf(std.c.sockaddr.un, "path") + 2);
    const pid = std.c.fork();
    if (pid < 0) return error.SocketDirectory;
    if (pid == 0) {
        _ = std.c.umask(0o177);
        if (std.c.fchdir(dir) != 0) std.c._exit(1);
        if (std.c.bind(sock, @ptrCast(&sa), len) != 0) std.c._exit(2);
        std.c._exit(0);
    }
    var status: c_int = 0;
    while (std.c.waitpid(pid, &status, 0) < 0) {
        if (std.c.errno(@as(c_int, -1)) != .INTR) return error.SocketDirectory;
    }
    if (!std.c.W.IFEXITED(@bitCast(status)) or std.c.W.EXITSTATUS(@bitCast(status)) != 0) return error.SocketDirectory;
    if (std.c.listen(sock, net.default_kernel_backlog) != 0) return error.SocketDirectory;
    return .{
        .socket = .{ .handle = sock, .address = .{ .ip4 = .loopback(0) } },
        .options = {},
    };
}

fn acceptLoop(l: *Listener) void {
    while (true) {
        const stream = l.server.accept(l.io) catch |e| {
            if (accept.handle(l.io, "control", e)) continue;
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
    var rbuf: [max_line + 1]u8 = undefined;
    var r: timed.Reader = .init(stream, l.io, &rbuf);
    r.timeout = timeout;
    var text: Text = undefined;
    const reply: Reply = if (r.interface.takeDelimiter('\n')) |maybe|
        (if (maybe) |line| handle(l.hooks, l.gpa, line, &text) else Reply{ .err = "empty request" })
    else |_|
        Reply{ .err = "bad request" };
    defer if (reply == .lines) l.gpa.free(reply.lines);
    var out: [reply_max + 8]u8 = undefined;
    var wbuf: [reply_max + 8]u8 = undefined;
    var w: timed.Writer = .init(stream, l.io, &wbuf, timeout);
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
    /// The server refused, with this reason (in the caller's buffer).
    refused: []const u8,
    /// The socket exists but this user may not use it.
    denied,
    /// Anything else, as text.
    failed: []const u8,
};

/// A connection to the server at `path`, or why there is none.
const Dial = union(enum) {
    stream: net.Stream,
    no_server,
    denied,
    /// The socket belongs to another user, so it isn't used.
    foreign,
    failed: []const u8,
};

/// Who owns a file or directory, and its mode (type bits included).
pub const Owned = struct { uid: u32, mode: u32 };

/// Where a control socket sits: its file, and each directory above it,
/// from the socket's own up to `/`.
pub const Place = struct { socket: Owned, dirs: []const Owned };

/// Directories `placeOf` reads above a socket at most; a deeper one isn't
/// trusted.
const max_depth = 64;

/// Whether a client running as user `me` trusts a control socket whose
/// server is `peer`, at `place`: its own user's or root's, as `serve`
/// checks its clients. `peer` is the user who called `listen`, which
/// `serve --run-as NAME` does as root before it becomes NAME, so its socket
/// is root's to every client. For root, also a socket bound by the user
/// who owns its file (a `serve` started as that user, as systemd's
/// `AmbientCapabilities` runs it), provided no third user could have put
/// it there: it is a socket of `peer`'s, and each directory from its own
/// to `/` is root's or `peer`'s, writable by no group or others (sticky or
/// not).
pub fn trusts(me: u32, peer: u32, place: ?Place) bool {
    if (peer == me or peer == 0) return true;
    if (me != 0) return false;
    const p = place orelse return false;
    if (p.socket.uid != peer or p.socket.mode & std.c.S.IFMT != std.c.S.IFSOCK) return false;
    for (p.dirs) |d| {
        if (d.uid != 0 and d.uid != peer) return false;
        if (d.mode & 0o022 != 0) return false;
    }
    return p.dirs.len > 0;
}

/// The owner and mode of `path`, not following a last symlink.
fn statOwned(path: [*:0]const u8) ?Owned {
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        var st: linux.Statx = undefined;
        if (linux.errno(linux.statx(linux.AT.FDCWD, path, linux.AT.SYMLINK_NOFOLLOW, .{ .UID = true, .MODE = true, .TYPE = true }, &st)) != .SUCCESS) return null;
        return .{ .uid = st.uid, .mode = st.mode };
    }
    var st: std.c.Stat = undefined;
    if (std.c.fstatat(std.c.AT.FDCWD, path, &st, std.c.AT.SYMLINK_NOFOLLOW) != 0) return null;
    return .{ .uid = st.uid, .mode = @intCast(st.mode) };
}

/// Where the socket at `path` sits, with its directories in `dirs`; null
/// when any of it can't be read, or it is deeper than `dirs` holds.
fn placeOf(io: Io, path: []const u8, dirs: []Owned) ?Place {
    var buf: [std.fs.max_path_bytes + 1]u8 = undefined;
    if (path.len >= buf.len) return null;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const socket = statOwned(buf[0..path.len :0]) orelse return null;
    // The directory's real path, so each one above it is a directory, not
    // a link.
    var d = Io.Dir.cwd().openDir(io, std.fs.path.dirname(path) orelse ".", .{}) catch return null;
    defer d.close(io);
    var n = d.realPath(io, buf[0 .. buf.len - 1]) catch return null;
    var count: usize = 0;
    while (true) {
        if (count == dirs.len) return null;
        buf[n] = 0;
        dirs[count] = statOwned(buf[0..n :0]) orelse return null;
        count += 1;
        if (n <= 1) break;
        n = if (std.mem.lastIndexOfScalar(u8, buf[0..n], '/')) |i| @max(i, 1) else break;
    }
    return .{ .socket = socket, .dirs = dirs[0..count] };
}

/// Connects to the server at `path`, if this user trusts it (`trusts`).
fn dial(io: Io, path: []const u8) error{Canceled}!Dial {
    const ua = net.UnixAddress.init(path) catch return .{ .failed = "the control path is too long" };
    const stream = ua.connect(io) catch |e| return switch (e) {
        error.Canceled => error.Canceled,
        error.FileNotFound, error.ConnectionRefused, error.NotDir => .no_server,
        error.AccessDenied, error.PermissionDenied => .denied,
        else => .{ .failed = @errorName(e) },
    };
    // As the server checks the CLI: a socket another user bound first (in a
    // directory others can write) would hear the CLI's changes and could
    // forge its replies.
    const uid = peerUid(stream.socket.handle) orelse {
        stream.close(io);
        return .{ .failed = "could not tell who owns the control socket" };
    };
    const me = std.c.geteuid();
    var dirs: [max_depth]Owned = undefined;
    const place = if (me == 0 and uid != 0) placeOf(io, path, &dirs) else null;
    if (!trusts(me, uid, place)) {
        stream.close(io);
        return .foreign;
    }
    return .{ .stream = stream };
}

/// Sends one request line.
fn send(io: Io, stream: net.Stream, line: []const u8) error{ WriteFailed, Canceled }!void {
    var wbuf: [max_line + 2]u8 = undefined;
    var w: timed.Writer = .init(stream, io, &wbuf, timeout);
    w.interface.print("{s}\n", .{line}) catch return if (isCancel(w.err)) error.Canceled else error.WriteFailed;
    w.interface.flush() catch return if (isCancel(w.err)) error.Canceled else error.WriteFailed;
}

/// `error.Canceled` when that is why a timed read failed (so the caller's
/// task stops, as asked), else `other`.
fn canceledOr(cause: ?anyerror, other: anytype) error{Canceled}!@TypeOf(other) {
    return if (isCancel(cause)) error.Canceled else other;
}

fn isCancel(cause: ?anyerror) bool {
    const e = cause orelse return false;
    return e == error.Canceled;
}

/// Sends `line` to the server at `path` and waits (briefly) for its reply.
/// Text in the result lives in `buf`, which should hold `reply_max` bytes.
/// Only a cancel of the calling task is an error.
pub fn notify(io: Io, path: []const u8, req: Request, buf: []u8) error{Canceled}!Result {
    var lb: [max_line]u8 = undefined;
    const line = requestLine(&lb, req) catch return .{ .failed = "the request is too long" };
    return notifyLine(io, path, line, buf);
}

/// `notify` with a request line as written (tests send ones no `Request`
/// makes).
fn notifyLine(io: Io, path: []const u8, line: []const u8, buf: []u8) error{Canceled}!Result {
    const stream = switch (try dial(io, path)) {
        .stream => |s| s,
        .no_server => return .no_server,
        .denied => return .denied,
        .foreign => return .{ .failed = "the control socket belongs to another user; not telling it" },
        .failed => |why| return .{ .failed = why },
    };
    defer stream.close(io);
    send(io, stream, line) catch |e| return if (e == error.Canceled) error.Canceled else .{ .failed = "could not send" };
    var rbuf: [reply_max + 8]u8 = undefined;
    var r: timed.Reader = .init(stream, io, &rbuf);
    r.timeout = timeout;
    const got = r.interface.takeDelimiter('\n') catch return canceledOr(r.err, Result{ .failed = "no reply (timed out?)" });
    const reply = parseReply(got orelse return .{ .failed = "no reply" }) orelse return .{ .failed = "unreadable reply" };
    return switch (reply) {
        .ok => |n| .{ .done = n },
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
    /// The server answered with an error, this one (in the caller's
    /// buffer, escaped).
    refused: []const u8,
    /// It couldn't be asked, as text (static, or in the caller's buffer).
    failed: []const u8,
};

/// Asks the server at `path` for its users, shares, or activity. Only a
/// cancel of the calling task is an error.
pub fn fetchList(io: Io, gpa: Allocator, path: []const u8, what: List, buf: []u8) error{Canceled}!ListResult {
    const stream = switch (try dial(io, path)) {
        .stream => |s| s,
        .no_server => return .no_server,
        .denied => return .denied,
        .foreign => return .{ .failed = "the control socket belongs to another user; not asking it" },
        .failed => |why| return .{ .failed = why },
    };
    defer stream.close(io);
    var req: [32]u8 = undefined;
    send(io, stream, std.fmt.bufPrint(&req, "list {t}", .{what}) catch unreachable) catch |e|
        return if (e == error.Canceled) error.Canceled else .{ .failed = "could not send" };
    var rbuf: [reply_max + 8]u8 = undefined;
    var r: timed.Reader = .init(stream, io, &rbuf);
    r.timeout = timeout;
    const head = (r.interface.takeDelimiter('\n') catch return canceledOr(r.err, ListResult{ .failed = "no reply (timed out?)" })) orelse return .{ .failed = "no reply" };
    const count = parseListHead(head) orelse {
        if (parseReply(head)) |reply| if (reply == .err) return .{ .refused = keep(buf, reply.err) };
        return .{ .failed = "unreadable reply" };
    };
    // The rest is the lines, whatever their length (activity is one long
    // line), up to `max_list` bytes; the server closes after them.
    const lines = r.interface.allocRemaining(gpa, .limited(max_list)) catch |e| return canceledOr(r.err, ListResult{ .failed = switch (e) {
        error.StreamTooLong => "reply too long",
        error.OutOfMemory => "out of memory",
        else => "reply cut short",
    } });
    if (std.mem.count(u8, lines, "\n") != count or (lines.len > 0 and lines[lines.len - 1] != '\n')) {
        gpa.free(lines);
        return .{ .failed = "reply cut short" };
    }
    return .{ .lines = lines };
}

/// Whether a change written to `mine` reaches the `serve` at `path`.
pub const Reach = union(enum) {
    /// That `serve` reads the same file.
    same,
    /// No `serve` answers, so the change waits in the file for one.
    no_server,
    /// This user may not ask; the change goes to the file, as it would
    /// without a socket.
    denied,
    /// That `serve` reads its store elsewhere (a path in the caller's
    /// buffer, escaped for display), so the change wouldn't reach it.
    elsewhere: Source,
    /// It answered with an error, this one (in the caller's buffer).
    refused: []const u8,
    /// It couldn't be asked, as text (static, or in the caller's buffer).
    failed: []const u8,
};

/// Asks the `serve` at `path` where it reads its store, and compares that
/// with `mine`, this process's own (canonical, as `Db.source` gives it).
/// Text in the result lives in `buf`, which should hold a path
/// (`std.fs.max_path_bytes`). Only a cancel of the calling task is an
/// error.
pub fn reach(io: Io, gpa: Allocator, path: []const u8, mine: Source, buf: []u8) error{Canceled}!Reach {
    const lines = switch (try fetchList(io, gpa, path, .sources, buf)) {
        .lines => |l| l,
        .no_server => return .no_server,
        .denied => return .denied,
        .refused => |why| return .{ .refused = why },
        .failed => |why| return .{ .failed = why },
    };
    defer gpa.free(lines);
    // One line.
    if (std.mem.count(u8, lines, "\n") != 1) return .{ .failed = "unreadable reply" };
    const theirs = parseSourceLine(lines[0 .. lines.len - 1]) orelse return .{ .failed = "unreadable reply" };
    if (theirs.eql(mine)) return .same;
    return .{ .elsewhere = switch (theirs) {
        .file => |p| .{ .file = keep(buf, p) },
        else => theirs,
    } };
}

/// Why a change wouldn't reach a `serve` that reads its store from
/// `theirs` while this process writes `mine`, in `buf`.
pub fn elsewhereMessage(buf: []u8, theirs: Source, mine: Source) []const u8 {
    var w: Io.Writer = .fixed(buf);
    switch (theirs) {
        .memory => w.writeAll("the running serve keeps its settings, users, and shares in memory (it was given no --config)") catch {},
        .stdin => w.writeAll("the running serve took its settings, users, and shares from stdin (--config -)") catch {},
        .file => |p| w.print("the running serve reads its config from {s}", .{p}) catch {},
    }
    switch (mine) {
        .file => |p| w.print(", not {s}, so this change wouldn't reach it; use the --config file it was given, or stop it first", .{p}) catch {},
        else => w.writeAll(", so this change wouldn't reach it") catch {},
    }
    return w.buffered();
}

/// Text from the server, kept in `buf` for the caller to show: escaped,
/// since whoever answers on the socket chose it.
fn keep(buf: []u8, t: []const u8) []const u8 {
    return store.names.escapeInto(buf, t);
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const long: [200]u8 = @splat('x');

test "the socket is bound in the directory held, not where its name now leads" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "made", .default_dir);
    try tmp.dir.createDir(io, "elsewhere", .default_dir);
    var held = try tmp.dir.openDir(io, "made", .{});
    defer held.close(io);
    // Its owner moves the directory and puts a link to another in its
    // place, before the bind.
    try tmp.dir.rename("made", tmp.dir, "moved", io);
    try tmp.dir.symLink(io, "elsewhere", "made", .{ .is_directory = true });
    var server = try bindIn(held.handle);
    defer server.deinit(io);
    const st = try tmp.dir.statFile(io, "moved/s", .{ .follow_symlinks = false });
    try std.testing.expectEqual(Io.File.Kind.unix_domain_socket, st.kind);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "elsewhere/s", .{}));
    if (@hasDecl(Io.File.Permissions, "toMode")) try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);
}

test "requests parse, and everything else is refused" {
    try testing.expectEqualStrings("docs", parse("share docs").?.share);
    try testing.expectEqualStrings("Team files", parse("share Team files").?.share);
    try testing.expect(parse("share-kick writable docs") == null);
    try testing.expectEqualStrings("hal 9000", parse("user hal 9000\r").?.user);
    try testing.expect(parse("settings").? == .settings);
    try testing.expect(parse("settings now") == null);
    try testing.expectEqual(@as(u64, 42), parse("kick 42").?.kick);
    try testing.expect(parse("kick") == null);
    try testing.expect(parse("kick -1") == null);
    try testing.expect(parse("kick 4 2") == null);
    try testing.expectEqual(List.activity, parse("list activity").?.list);
    try testing.expect(parse("list everything") == null);
    try testing.expect(parse("web start 8445") == null);
    try testing.expect(parse("share") == null);
    try testing.expect(parse("share ") == null);
    try testing.expect(parse("shutdown now") == null);
    try testing.expect(parse("share a\x00b") == null);
    try testing.expect(parse("share a\xc2\x85b") == null);
    try testing.expect(parse("") == null);
    try testing.expect(parse("share " ++ &long) == null);
}

test "replies round trip" {
    var buf: [96]u8 = undefined;
    try testing.expectEqualStrings("ok 3\n", formatReply(&buf, .{ .ok = 3 }));
    try testing.expectEqual(@as(usize, 3), parseReply("ok 3\n").?.ok);
    try testing.expectEqualStrings("no", parseReply("err no\n").?.err);
    try testing.expectEqualStrings("err hi\n", formatReply(&buf, .{ .err = "hi\nthere" }));
    try testing.expect(parseReply("msg hi\n") == null);
    try testing.expect(parseReply("ok x") == null);
    try testing.expect(parseReply("what") == null);
}

const Count = struct {
    shares: usize = 0,
    users: usize = 0,
    reloads: usize = 0,
    last: [32]u8 = undefined,
    last_len: usize = 0,
    /// Its activity is 16 MiB, past any socket buffer.
    big_activity: bool = false,
    /// Its store can't be read, so user changes aren't applied.
    store_fails: bool = false,

    fn from(ctx: ?*anyopaque) *Count {
        return @ptrCast(@alignCast(ctx.?));
    }
    fn note(c: *Count, name: []const u8) void {
        c.last_len = @min(name.len, c.last.len);
        @memcpy(c.last[0..c.last_len], name[0..c.last_len]);
    }
    fn share(ctx: ?*anyopaque, name: []const u8) anyerror!usize {
        const c = from(ctx);
        c.shares += 1;
        c.note(name);
        return 2;
    }
    fn user(ctx: ?*anyopaque, name: []const u8) anyerror!usize {
        const c = from(ctx);
        c.users += 1;
        c.note(name);
        if (c.store_fails) return error.Store;
        return 1;
    }
    fn settings(ctx: ?*anyopaque) anyerror!usize {
        from(ctx).reloads += 1;
        return 3;
    }
    fn kick(_: ?*anyopaque, id: u64) bool {
        return id == 7;
    }
    fn activity(ctx: ?*anyopaque, gpa: Allocator) anyerror![]u8 {
        if (from(ctx).big_activity) {
            const out = try gpa.alloc(u8, 16 << 20);
            @memset(out, 'x');
            out[out.len - 1] = '\n';
            return out;
        }
        // Longer than any reply buffer, as real activity is.
        return std.fmt.allocPrint(gpa, "{{\"connections\":[],\"pad\":\"{s}\"}}\n", .{@as([4000]u8, @splat('x'))});
    }
    fn listUsers(ctx: ?*anyopaque, gpa: Allocator) anyerror![]User {
        if (from(ctx).store_fails) return error.Store;
        const users = try gpa.alloc(User, 2);
        errdefer gpa.free(users);
        const hal = try gpa.dupe(u8, "hal");
        errdefer gpa.free(hal);
        users[0] = .{ .name = hal, .has_password = true };
        users[1] = .{ .name = try gpa.dupe(u8, "art"), .has_password = false };
        return users;
    }
    fn listShares(_: ?*anyopaque, gpa: Allocator) anyerror![]Share {
        return gpa.alloc(Share, 0);
    }
    /// Its store is /etc/zsmbd.conf.
    fn source(_: ?*anyopaque, gpa: Allocator) anyerror!Source {
        return .{ .file = try gpa.dupe(u8, "/etc/zsmbd.conf") };
    }
    /// Its store's last problem names a file with an escape sequence.
    fn problem(_: ?*anyopaque, buf: []u8) []const u8 {
        const t = "cannot read /var/lib/\x1b[2Jzsmbd/zsmbd.conf: AccessDenied";
        @memcpy(buf[0..t.len], t);
        return buf[0..t.len];
    }
    fn hooks(c: *Count) Hooks {
        return .{ .ctx = c, .share = share, .user = user, .settings = settings, .kick = kick, .users = listUsers, .shares = listShares, .activity = activity, .source = source, .problem = problem };
    }
};

test "requests run the hooks" {
    var c: Count = .{};
    const h = c.hooks();
    var t: Text = undefined;
    try testing.expectEqual(@as(usize, 2), handle(h, testing.allocator, "share docs", &t).ok);
    try testing.expectEqualStrings("docs", c.last[0..c.last_len]);
    try testing.expectEqual(@as(usize, 2), handle(h, testing.allocator, "share Team files", &t).ok);
    try testing.expectEqual(@as(usize, 1), handle(h, testing.allocator, "user art", &t).ok);
    try testing.expectEqual(@as(usize, 3), handle(h, testing.allocator, "settings", &t).ok);
    try testing.expectEqualStrings("unknown command", handle(h, testing.allocator, "reboot", &t).err);
    try testing.expectEqual(@as(usize, 1), handle(h, testing.allocator, "kick 7", &t).ok);
    try testing.expectEqualStrings("no such connection", handle(h, testing.allocator, "kick 8", &t).err);
    try testing.expectEqual(@as(usize, 2), c.shares);
    try testing.expectEqual(@as(usize, 1), c.users);
    try testing.expectEqual(@as(usize, 1), c.reloads);
}

test "root trusts a socket's owner only where no third user could put it" {
    const sock: u32 = std.c.S.IFSOCK | 0o600;
    const root_dir: Owned = .{ .uid = 0, .mode = std.c.S.IFDIR | 0o755 };
    const smb_dir: Owned = .{ .uid = 70, .mode = std.c.S.IFDIR | 0o700 };
    const good: Place = .{ .socket = .{ .uid = 70, .mode = sock }, .dirs = &.{ smb_dir, root_dir, root_dir } };
    // Its own user's and root's, anywhere.
    try testing.expect(trusts(501, 501, null));
    try testing.expect(trusts(501, 0, null));
    try testing.expect(trusts(0, 0, null));
    // Another user's: a client that isn't root never trusts it.
    try testing.expect(!trusts(501, 70, good));
    // Root trusts the socket's owner, in root's or the owner's directories.
    try testing.expect(trusts(0, 70, good));
    try testing.expect(!trusts(0, 70, null));
    try testing.expect(!trusts(0, 70, .{ .socket = good.socket, .dirs = &.{} }));
    // Not when the server isn't the socket's owner, or it isn't a socket.
    try testing.expect(!trusts(0, 71, good));
    try testing.expect(!trusts(0, 70, .{ .socket = .{ .uid = 70, .mode = std.c.S.IFREG | 0o600 }, .dirs = good.dirs }));
    // Nor when a third user could have put it there: a directory of
    // theirs, or one others or a group can write, sticky (/tmp) or not.
    const cases = [_]Owned{
        .{ .uid = 71, .mode = std.c.S.IFDIR | 0o755 },
        .{ .uid = 0, .mode = std.c.S.IFDIR | 0o1777 },
        .{ .uid = 0, .mode = std.c.S.IFDIR | 0o775 },
        .{ .uid = 70, .mode = std.c.S.IFDIR | 0o757 },
    };
    for (cases) |bad| {
        try testing.expect(!trusts(0, 70, .{ .socket = good.socket, .dirs = &.{ smb_dir, bad, root_dir } }));
        try testing.expect(!trusts(0, 70, .{ .socket = good.socket, .dirs = &.{ bad, root_dir } }));
    }
}

test "a socket's place: its owner, and each directory up to the root" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    var dirs: [max_depth]Owned = undefined;
    try testing.expect(placeOf(testing.io, path, &dirs) == null); // no socket yet
    var c: Count = .{};
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks(), null);
    defer l.stop();
    const p = placeOf(testing.io, path, &dirs).?;
    try testing.expectEqual(@as(u32, std.c.geteuid()), p.socket.uid);
    try testing.expect(p.socket.mode & std.c.S.IFMT == std.c.S.IFSOCK);
    try testing.expect(p.dirs.len >= 2);
    try testing.expectEqual(@as(u32, 0), p.dirs[p.dirs.len - 1].uid); // `/`
    for (p.dirs) |d| try testing.expect(d.mode & std.c.S.IFMT == std.c.S.IFDIR);
    // Too deep for the room given.
    try testing.expect(placeOf(testing.io, path, dirs[0..1]) == null);
}

test "the socket sits beside the config file" {
    const g = testing.allocator;
    const a = (try pathFor(g, .{ .config = "var/zsmbd.conf" })).?;
    defer g.free(a);
    try testing.expectEqualStrings("var/zsmbd.conf.sock", a);
    const c = (try pathFor(g, .{ .arg = "/run/zsmbd.sock", .config = "z.conf" })).?;
    defer g.free(c);
    try testing.expectEqualStrings("/run/zsmbd.sock", c);
    try testing.expectEqual(null, try pathFor(g, .{ .arg = "none", .config = "z.conf" }));
    try testing.expectEqual(null, try pathFor(g, .{}));
    try testing.expectError(error.NameTooLong, pathFor(g, .{ .config = long[0..99] }));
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
    try testing.expect((try notifyLine(testing.io, path, "settings", &nb)) == .no_server);

    var c: Count = .{};
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks(), null);
    defer l.stop();
    const st = try tmp.dir.statFile(testing.io, "c.sock", .{});
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);

    try testing.expectEqual(@as(usize, 2), (try notifyLine(testing.io, path, "share docs", &nb)).done);
    try testing.expectEqualStrings("docs", c.last[0..c.last_len]);
    try testing.expectEqual(@as(usize, 1), (try notifyLine(testing.io, path, "user art", &nb)).done);
    try testing.expectEqual(@as(usize, 3), (try notifyLine(testing.io, path, "settings", &nb)).done);
    try testing.expect((try notifyLine(testing.io, path, "reboot", &nb)) == .refused);
    try testing.expectEqual(@as(usize, 1), (try notifyLine(testing.io, path, "kick 7", &nb)).done);
    const users = (try fetchList(testing.io, testing.allocator, path, .users, &nb)).lines;
    defer testing.allocator.free(users);
    try testing.expectEqualStrings("hal\tpassword\nart\tno password\n", users);
    const shares = (try fetchList(testing.io, testing.allocator, path, .shares, &nb)).lines;
    defer testing.allocator.free(shares);
    try testing.expectEqualStrings("", shares);
    const activity = (try fetchList(testing.io, testing.allocator, path, .activity, &nb)).lines;
    defer testing.allocator.free(activity);
    try testing.expect(activity.len > 4000 and std.mem.startsWith(u8, activity, "{\"connections\""));
    try testing.expectEqual(@as(usize, 1), c.reloads);

    // Where it reads its store, compared with this process's own.
    const sources = (try fetchList(testing.io, testing.allocator, path, .sources, &nb)).lines;
    defer testing.allocator.free(sources);
    try testing.expectEqualStrings("/etc/zsmbd.conf\n", sources);
    var pb: [std.fs.max_path_bytes]u8 = undefined;
    try testing.expect((try reach(testing.io, testing.allocator, path, .{ .file = "/etc/zsmbd.conf" }, &pb)) == .same);
    const theirs = (try reach(testing.io, testing.allocator, path, .{ .file = "/home/hal/zsmbd.conf" }, &pb)).elsewhere;
    try testing.expectEqualStrings("/etc/zsmbd.conf", theirs.file);
    var mb: [512]u8 = undefined;
    try testing.expectEqualStrings("the running serve reads its config from /etc/zsmbd.conf, not /home/hal/zsmbd.conf, so this change wouldn't reach it; use the --config file it was given, or stop it first", elsewhereMessage(&mb, theirs, .{ .file = "/home/hal/zsmbd.conf" }));
    try testing.expectEqualStrings("the running serve took its settings, users, and shares from stdin (--config -), not /home/hal/zsmbd.conf, so this change wouldn't reach it; use the --config file it was given, or stop it first", elsewhereMessage(&mb, .stdin, .{ .file = "/home/hal/zsmbd.conf" }));

    // A second server on a live socket refuses to start.
    try testing.expectError(error.AddressInUse, Listener.start(testing.allocator, testing.io, path, c.hooks(), null));
}

test "a socket made for another user is theirs, made where they can't redirect it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    // The private directory's name is longer than most sockets'.
    if (path.len > max_path) return error.SkipZigTest;
    // As root, nobody's; otherwise the only owner a chown can give.
    const root = std.c.geteuid() == 0;
    const owner: Listener.Owner = if (root) .{ .uid = 65534, .gid = 65534 } else .{ .uid = std.c.geteuid(), .gid = std.c.getegid() };
    var c: Count = .{};
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks(), owner);
    defer l.stop();
    var zbuf: [std.fs.max_path_bytes]u8 = undefined;
    const st = try textfile.File.statOwner(std.c.AT.FDCWD, try std.fmt.bufPrintSentinel(&zbuf, "{s}", .{path}, 0));
    try testing.expectEqual(owner.uid, st.uid);
    try testing.expectEqual(owner.gid, st.gid);
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), st.mode);
    // Served at its name, and nothing left beside it.
    var nb: [reply_max]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), (try notifyLine(testing.io, path, "settings", &nb)).done);
    var listed = try tmp.dir.openDir(testing.io, ".", .{ .iterate = true });
    defer listed.close(testing.io);
    var it = listed.iterate();
    var n: usize = 0;
    while (try it.next(testing.io)) |_| n += 1;
    try testing.expectEqual(@as(usize, 1), n);
}

test "a change serve can't apply is reported, not counted as applied" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    var c: Count = .{ .store_fails = true };
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks(), null);
    defer l.stop();
    var nb: [reply_max]u8 = undefined;
    // Why, from the store, escaped: it names a file, which may hold anything.
    const why = "it can't read its config file: cannot read /var/lib/\\x1b[2Jzsmbd/zsmbd.conf: AccessDenied";
    const r = try notifyLine(testing.io, path, "user hal", &nb);
    try testing.expectEqualStrings(why, r.refused);
    // A list it can't make is an answer too, not a failure to ask.
    try testing.expectEqualStrings(why, (try fetchList(testing.io, testing.allocator, path, .users, &nb)).refused);
    // Without the store's word for it, the log has it.
    var h = c.hooks();
    h.problem = null;
    var t: Text = undefined;
    try testing.expectEqualStrings("it can't read its config file; its log says why", handle(h, testing.allocator, "user hal", &t).err);
}

test "a reply's text is shown escaped, and list lines with control characters are refused" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    // Whoever binds the socket says what they like.
    var server = try (try net.UnixAddress.init(path)).listen(testing.io, .{});
    defer server.deinit(testing.io);
    var nb: [reply_max]u8 = undefined;
    var told = try testing.io.concurrent(notify, .{ testing.io, path, Request.settings, &nb });
    const held = try server.accept(testing.io);
    defer held.close(testing.io);
    var wbuf: [64]u8 = undefined;
    var w = held.writer(testing.io, &wbuf);
    try w.interface.writeAll("err no\x1b]0;owned\x07\xc2\x9b2J\n");
    try w.interface.flush();
    try testing.expectEqualStrings("no\\x1b]0;owned\\x07\\x9b2J", (try told.await(testing.io)).refused);

    try testing.expect(parseShareLine("docs\t/srv\x1b[2J") == null);
    try testing.expect(parseShareLine("docs\t/srv\t# hi\x07") == null);
    try testing.expect(parseUserLine("hal\x1b[1m\tpassword") == null);
    try testing.expect(parseUserLine("hal\tpassword\r") == null);
    try testing.expectEqualStrings("hi", parseShareLine("docs\t/srv\tread-only\t# hi").?.comment);
}

test "a socket made for another user binds at the longest path allowed" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dbuf: [std.fs.max_path_bytes]u8 = undefined;
    const base = dbuf[0..try tmp.dir.realPath(testing.io, &dbuf)];
    // A directory whose path, with "/x", is exactly `max_path` bytes.
    if (base.len + 3 > max_path - 2) return error.SkipZigTest;
    var pad: [max_path]u8 = @splat('d');
    const sub = pad[0 .. max_path - 2 - base.len - 1];
    try tmp.dir.createDir(testing.io, sub, .default_dir);
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try std.fmt.bufPrint(&pbuf, "{s}/{s}/x", .{ base, sub });
    try testing.expectEqual(@as(usize, max_path), path.len);
    const owner: Listener.Owner = .{ .uid = std.c.geteuid(), .gid = std.c.getegid() };
    var c: Count = .{};
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks(), owner);
    defer l.stop();
    var nb: [reply_max]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), (try notifyLine(testing.io, path, "settings", &nb)).done);
}

test "a silent client times out, and the server goes on serving" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    var c: Count = .{};
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks(), null);
    defer l.stop();

    // Connects, sends nothing, and waits for the server to give up.
    const silent = try (try net.UnixAddress.init(path)).connect(testing.io);
    defer silent.close(testing.io);
    var buf: [64]u8 = undefined;
    var r = silent.reader(testing.io, &buf);
    const got = try r.interface.allocRemaining(testing.allocator, .limited(64));
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("err bad request\n", got);

    var nb: [reply_max]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), (try notifyLine(testing.io, path, "settings", &nb)).done);
    try testing.expectEqual(@as(usize, 1), c.reloads);
}

test "a client that stops reading a long reply is cut off at the timeout" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    var c: Count = .{ .big_activity = true };
    const l = try Listener.start(testing.allocator, testing.io, path, c.hooks(), null);
    defer l.stop();

    // Asks for the activity, and never reads it.
    const stuck = try (try net.UnixAddress.init(path)).connect(testing.io);
    defer stuck.close(testing.io);
    var wbuf: [32]u8 = undefined;
    var w = stuck.writer(testing.io, &wbuf);
    try w.interface.writeAll("list activity\n");
    try w.interface.flush();

    // The server, which answers one at a time, is free again once its
    // write's 2 s are up; without that, it would never answer.
    const start: Io.Clock.Timestamp = .now(testing.io, .awake);
    var nb: [reply_max]u8 = undefined;
    while (start.untilNow(testing.io).raw.toSeconds() < 8) {
        switch (try notifyLine(testing.io, path, "settings", &nb)) {
            .done => |n| {
                try testing.expectEqual(@as(usize, 3), n);
                return;
            },
            else => {},
        }
    }
    return error.TestUnexpectedResult;
}

test "a client gives up on a server that never answers" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    // A server of this user's that accepts and stays silent.
    var server = try (try net.UnixAddress.init(path)).listen(testing.io, .{});
    defer server.deinit(testing.io);

    var nb: [reply_max]u8 = undefined;
    var told = try testing.io.concurrent(notify, .{ testing.io, path, Request.settings, &nb });
    const held = try server.accept(testing.io);
    defer held.close(testing.io);
    try testing.expectEqualStrings("no reply (timed out?)", (try told.await(testing.io)).failed);

    var asked = try testing.io.concurrent(fetchList, .{ testing.io, testing.allocator, path, List.users, &nb });
    const held2 = try server.accept(testing.io);
    defer held2.close(testing.io);
    try testing.expectEqualStrings("no reply (timed out?)", (try asked.await(testing.io)).failed);
}

test "a canceled client stops at once rather than report a failure" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    // A server of this user's that accepts and stays silent, so each client
    // waits in its read when the cancel comes.
    var server = try (try net.UnixAddress.init(path)).listen(testing.io, .{});
    defer server.deinit(testing.io);

    var nb: [reply_max]u8 = undefined;
    var told = try testing.io.concurrent(notify, .{ testing.io, path, Request.settings, &nb });
    const held = try server.accept(testing.io);
    defer held.close(testing.io);
    try testing.expectError(error.Canceled, told.cancel(testing.io));

    var asked = try testing.io.concurrent(fetchList, .{ testing.io, testing.allocator, path, List.users, &nb });
    const held2 = try server.accept(testing.io);
    defer held2.close(testing.io);
    try testing.expectError(error.Canceled, asked.cancel(testing.io));

    var pb: [std.fs.max_path_bytes]u8 = undefined;
    var reached = try testing.io.concurrent(reach, .{ testing.io, testing.allocator, path, Source.stdin, &pb });
    const held3 = try server.accept(testing.io);
    defer held3.close(testing.io);
    try testing.expectError(error.Canceled, reached.cancel(testing.io));
}

test "a socket that can't be tried is left alone" {
    if (std.c.geteuid() == 0) return error.SkipZigTest; // root connects anyway
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    // A live server whose socket this user may not connect to, as another
    // user's would be.
    var server = try (try net.UnixAddress.init(path)).listen(testing.io, .{});
    defer server.deinit(testing.io);
    var zbuf: [std.fs.max_path_bytes:0]u8 = undefined;
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    try testing.expectEqual(@as(c_int, 0), std.c.chmod(zbuf[0..path.len :0], 0));
    var c: Count = .{};
    if (Listener.start(testing.allocator, testing.io, path, c.hooks(), null)) |l| {
        l.stop();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(error.AccessDenied, e);
    // Still there, and still the live server's.
    const st = try tmp.dir.statFile(testing.io, "c.sock", .{});
    try testing.expectEqual(Io.File.Kind.unix_domain_socket, st.kind);
    _ = std.c.chmod(zbuf[0..path.len :0], 0o600);
}

test {
    _ = accept;
}

test "share and user lines round trip" {
    var buf: [256]u8 = undefined;
    for ([_]Share{
        .{ .name = "docs", .path = "/srv/docs", .comment = "Team # files", .read_only = true, .guest_ok = true, .ephemeral = true },
        .{ .name = "My Share", .path = "/srv/a b" },
    }) |want| {
        var w: Io.Writer = .fixed(&buf);
        try shareLine(&w, want);
        const line = w.buffered();
        const got = parseShareLine(line[0 .. line.len - 1]).?;
        try testing.expectEqualStrings(want.name, got.name);
        try testing.expectEqualStrings(want.path, got.path);
        try testing.expectEqualStrings(want.comment, got.comment);
        try testing.expect(got.read_only == want.read_only and got.guest_ok == want.guest_ok and got.ephemeral == want.ephemeral);
    }
    for ([_]User{ .{ .name = "hal", .has_password = true }, .{ .name = "art", .has_password = false } }) |want| {
        var w: Io.Writer = .fixed(&buf);
        try userLine(&w, want);
        const line = w.buffered();
        const got = parseUserLine(line[0 .. line.len - 1]).?;
        try testing.expectEqualStrings(want.name, got.name);
        try testing.expect(got.has_password == want.has_password);
    }
    try testing.expect(parseShareLine("docs") == null);
    try testing.expect(parseShareLine("docs\t/srv\twritable") == null);
    try testing.expect(parseShareLine("docs\t/srv\t# c\tguest") == null);
    try testing.expect(parseUserLine("hal\tmaybe") == null);
    try testing.expect(parseUserLine("hal\tpassword\tephemeral") == null);
    for ([_]Source{ .{ .file = "/etc/zsmbd.conf" }, .memory, .stdin, .{ .file = "/srv/a b/zsmbd.conf" } }) |want| {
        var w: Io.Writer = .fixed(&buf);
        try sourceLine(&w, want);
        const line = w.buffered();
        try testing.expect(parseSourceLine(line[0 .. line.len - 1]).?.eql(want));
    }
    var w: Io.Writer = .fixed(&buf);
    try testing.expectError(error.UnreportablePath, sourceLine(&w, .{ .file = "/srv/a\n/x" }));
    try testing.expect(parseSourceLine("etc/zsmbd.conf") == null);
    try testing.expect(parseSourceLine("/etc/\x1bzsmbd.conf") == null);
    try testing.expect(parseSourceLine("config\tmemory") == null);
    try testing.expect(parseSourceLine("") == null);
}

test "a regular file is never replaced" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "c.sock", .data = "precious" });
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpSocket(&tmp, &pbuf);
    if (path.len > max_path) return error.SkipZigTest;
    var c: Count = .{};
    try testing.expectError(error.NotASocket, Listener.start(testing.allocator, testing.io, path, c.hooks(), null));
    const kept = try tmp.dir.readFileAlloc(testing.io, "c.sock", testing.allocator, .limited(64));
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("precious", kept);
}

test "fuzz: control requests and replies" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            if (parse(in)) |req| switch (req) {
                .share => |name| try testing.expect(name.len > 0 and name.len <= max_name),
                .user => |name| try testing.expect(name.len > 0 and name.len <= max_name),
                .settings, .kick, .list => {},
            };
            _ = parseReply(in);
            _ = parseListHead(in);
            if (parseShareLine(in)) |sh| try testing.expect(sh.name.len > 0 and sh.path.len > 0 and !store.names.hasControl(sh.path) and !store.names.hasControl(sh.comment));
            if (parseUserLine(in)) |u| try testing.expect(u.name.len > 0 and !store.names.hasControl(u.name));
            // Reply text as clients show it: no control character, valid
            // UTF-8, within the room given.
            var eb: [reply_max]u8 = undefined;
            const shown = keep(&eb, in);
            try testing.expect(!store.names.hasControl(shown) and std.unicode.utf8ValidateSlice(shown));
            if (parseSourceLine(in)) |s| if (s == .file) {
                try testing.expect(s.file[0] == '/' and !store.names.hasControl(s.file));
            };
        }
    }.one, &.{ "share docs", "share Team files", "user hal\r", "settings", "list users", "list sources", "kick 12", "ok 12\n", "err nope", "list 3\n", "docs\t/srv\tread-only\t# Team", "hal\tno password", "/etc/zsmbd.conf", "stdin" });
}

test "a list line with a C1 control character isn't one" {
    // The fuzz job's crash: U+0094 in a share's path.
    try testing.expectEqual(null, parseShareLine("ead-only\t# Team\xc2\x94a\xf8\xfc\xffJb"));
    try testing.expectEqual(null, parseShareLine("docs\t/srv\t# Team\xc2\x85"));
    try testing.expectEqual(null, parseUserLine("h\xc2\x9fal\tpassword"));
    try testing.expect(parseShareLine("docs\t/srv/caf\xc3\xa9\t# Team") != null);
}

test "a request line reads back as the request" {
    var buf: [max_line]u8 = undefined;
    for ([_]Request{ .{ .share = "Team Docs" }, .{ .user = "hal" }, .settings, .{ .kick = 42 }, .{ .list = .sources } }) |req| {
        const back = parse(try requestLine(&buf, req)).?;
        try testing.expectEqualDeep(req, back);
    }
}
