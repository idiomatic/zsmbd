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
const textconf = @import("store/textconf.zig");
const bench = @import("bench/root.zig");

/// `help`'s text, also docs/reference.md's Usage block, which
/// test/layering/ holds identical to it.
pub const usage = @embedFile("usage.txt");

/// The commands, parsed once from the command line.
pub const Command = enum {
    serve,
    user,
    share,
    web,
    set,
    hash,
    bench,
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
    var blanks: usize = 0;
    while (it.next()) |l| {
        // The command list ends at the second blank line; the examples
        // after it aren't synopses.
        if (l.len == 0) {
            blanks += 1;
            if (blanks == 2) break;
            continue;
        }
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

/// Writes a message to `err`, flushed at once, as a prompt needs; one
/// that can't be written is dropped.
pub fn sayTo(err: *Io.Writer, comptime fmt: []const u8, args: anytype) void {
    err.print(fmt, args) catch {};
    err.flush() catch {};
}

/// The longest SMB password the CLI takes, in bytes.
pub const max_password = 1023;

pub const Cli = struct {
    gpa: Allocator,
    io: Io,
    db: *Db,
    out: *Io.Writer,
    /// Messages for the person at the terminal: stderr, or a test's
    /// buffer, for it to check.
    err: *Io.Writer,
    /// The command's arguments, after its name.
    args: []const [:0]const u8,
    /// The control socket of a running `serve` on this store, if any.
    control: ?[]const u8 = null,
    pos: usize = 0,
    /// A password line and its newline, CRLF included.
    stdin_buf: [max_password + 2]u8 = undefined,
    stdin: ?Io.File.Reader = null,
    /// Where passwords come from: the process's stdin unless a test gives
    /// a file, whose terminal check then is its own.
    stdin_file: ?Io.File = null,

    pub fn say(c: *Cli, comptime fmt: []const u8, args: anytype) void {
        sayTo(c.err, fmt, args);
    }

    pub fn next(c: *Cli) ?[]const u8 {
        if (c.pos >= c.args.len) return null;
        defer c.pos += 1;
        return c.args[c.pos];
    }

    fn input(c: *const Cli) Io.File {
        return c.stdin_file orelse Io.File.stdin();
    }

    pub fn need(c: *Cli) ![]const u8 {
        return c.next() orelse error.Usage;
    }

    /// One reader for the whole command, so consecutive lines aren't lost.
    pub fn stdinReader(c: *Cli) *Io.Reader {
        if (c.stdin == null) c.stdin = c.input().reader(c.io, &c.stdin_buf);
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
        .set => setCmd(c),
        .hash => hashCmd(c),
        .bench => benchCmd(c),
        .help => c.out.writeAll(usage),
    };
}

/// `set [KEY [VALUE]]`: lists the settings, shows one, or sets one.
fn setCmd(c: *Cli) !void {
    const key = c.next() orelse return printSettings(c);
    // An unknown KEY is a mistyped command; a bad VALUE, a refusal.
    const setting = auth.findSetting(key) orelse {
        c.say("zsmbd: unknown setting {s}\n", .{key});
        return error.Usage;
    };
    const raw = c.next() orelse return printSetting(c, setting);
    if (c.next() != null) return error.Usage;
    const value = auth.normalizeSetting(key, raw) catch |e| {
        c.say("zsmbd: set {s}: {s}\n", .{ key, auth.describe(e) });
        return error.Reported;
    };
    try reaches(c);
    try c.db.setSetting(key, value);
    tell(c, .settings);
}

/// Every setting as a config-file line, its value in effect (a default
/// when none is stored).
fn printSettings(c: *Cli) !void {
    for (auth.settings) |s| try printSetting(c, s);
}

fn printSetting(c: *Cli, s: auth.Setting) !void {
    const stored = try c.db.getSetting(c.gpa, s.key);
    defer if (stored) |v| c.gpa.free(v);
    const auto = if (stored == null or stored.?.len == 0) (if (std.mem.eql(u8, s.key, "server_name")) try auth.defaultServerName(c.gpa) else null) else null;
    defer if (auto) |v| c.gpa.free(v);
    const value = auto orelse if (stored != null and stored.?.len > 0) stored.? else s.default;
    try textconf.writeSet(c.out, s.key, value);
    try c.out.writeByte('\n');
}

/// Prompts for an SMB password.
fn readPassword(c: *Cli) ![]u8 {
    c.say("SMB password: ", .{});
    const stdin = c.input();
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
        if (e == error.StreamTooLong) return tooLong(c);
        return e;
    }) orelse {
        c.say("\n", .{});
        return error.EmptyPassword;
    };
    // The line is in the reader's buffer; wipe it once copied.
    defer std.crypto.secureZero(u8, line);
    const pw = std.mem.trimEnd(u8, line, "\r");
    if (pw.len > max_password) return tooLong(c);
    c.say("\n", .{});
    return c.gpa.dupe(u8, pw);
}

fn tooLong(c: *Cli) error{Reported} {
    c.say("\nzsmbd: a password is at most {d} bytes\n", .{max_password});
    return error.Reported;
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

/// What may follow `user NAME`.
const UserField = enum { passwd, nopasswd, del };

/// `user [NAME [passwd|nopasswd|del]]`.
fn userCmd(c: *Cli) !void {
    const name = c.next() orelse return listUsers(c);
    const field: ?UserField = if (c.next()) |w| std.meta.stringToEnum(UserField, w) orelse return error.Usage else null;
    if (c.next() != null) return error.Usage;
    const existing = try c.db.findUser(c.gpa, name);
    defer if (existing) |u| c.gpa.free(u.name);
    const added = switch (field orelse {
        // Show it, or add it with no password.
        if (existing) |u| return printUserRecords(c.out, &.{u});
        try reaches(c);
        try auth.addUser(c.db, name);
        noteAdded(c, "user", name);
        return tell(c, .{ .user = name });
    }) {
        .del => {
            if (existing == null) return error.NotFound;
            try reaches(c);
            try auth.deleteUser(c.db, name);
            return tell(c, .{ .user = name });
        },
        .passwd => blk: {
            if (existing == null) try auth.validateUserName(name);
            const pw = try readPassword(c);
            defer freeSecret(c, pw);
            try auth.validatePassword(pw);
            try reaches(c);
            break :blk try auth.putPassword(c.gpa, c.db, name, pw);
        },
        .nopasswd => blk: {
            try reaches(c);
            break :blk try auth.putNoPassword(c.gpa, c.db, name);
        },
    };
    if (added) noteAdded(c, "user", name);
    // Every change, a new password included: `serve` drops the user's
    // connections that the change shuts out.
    tell(c, .{ .user = name });
}

/// Says a name that may have been mistyped added a user or share.
fn noteAdded(c: *Cli, kind: []const u8, name: []const u8) void {
    c.say("zsmbd: added {s} {s}\n", .{ kind, name });
}

fn listUsers(c: *Cli) !void {
    if (try listFromServe(c, .users)) return;
    const users = try c.db.listUsers(c.gpa);
    defer db_mod.freeUsers(c.gpa, users);
    try printUserRecords(c.out, users);
}

fn listShares(c: *Cli) !void {
    if (try listFromServe(c, .shares)) return;
    const shares = try c.db.listShares(c.gpa);
    defer db_mod.freeShares(c.gpa, shares);
    try printShareRecords(c.out, shares);
}

/// Users as config-file lines, each with `passwd` or `nopasswd` for
/// whether it has a password; a hash is never shown.
pub fn printUserRecords(out: *Io.Writer, users: []const db_mod.User) !void {
    for (users) |u| {
        try out.writeAll("user ");
        try textconf.writeField(out, u.name);
        try out.writeAll(if (u.has_password) " passwd\n" else " nopasswd\n");
    }
}

/// Shares as config-file lines; ephemeral ones, which aren't in the
/// file, commented out after a note.
pub fn printShareRecords(out: *Io.Writer, shares: []const db_mod.Share) !void {
    for (shares) |s| if (!s.ephemeral) {
        try textconf.writeShare(out, s);
        try out.writeByte('\n');
    };
    var noted = false;
    for (shares) |s| if (s.ephemeral) {
        if (!noted) try out.writeAll("# ephemeral (serve --share), so not in the file:\n");
        noted = true;
        try out.writeAll("# ");
        try textconf.writeShare(out, s);
        try out.writeByte('\n');
    };
}

/// Prints a config-file user line, or the NT hash alone, for a config
/// file on another machine. Uses no store: `c.db` is unset.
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

/// `bench seed DIR ...` or `bench run ROOT ...`. Uses no store: `c.db`
/// is unset.
fn benchCmd(c: *Cli) !void {
    const tool: bench.Tool = .{ .name = "zsmbd", .version = @import("build_options").version };
    var refusal: bench.Refusal = .{};
    const o = bench.Options.parse(c.args[c.pos..], &refusal) catch |e| {
        c.say("zsmbd: bench: {s}\n", .{refusal.msg});
        return e;
    };
    c.pos = c.args.len;
    var why: bench.Failure = .{};
    (switch (o.mode) {
        .seed => bench.seed(c.gpa, c.io, o, tool, &why),
        .run => bench.run(c.gpa, c.io, o, tool, c.out, &why),
    }) catch |e| {
        c.out.flush() catch {};
        c.say("zsmbd: bench: {s}: {s}\n", .{ why.step, bench.describe(e) });
        return error.Reported;
    };
}

/// `share [NAME [PATH] [OPTION...]]`, or `share NAME del`.
fn shareCmd(c: *Cli) !void {
    const name = c.next() orelse return listShares(c);
    const rest = c.args[c.pos..];
    c.pos = c.args.len;
    const shares = try c.db.listShares(c.gpa);
    defer db_mod.freeShares(c.gpa, shares);
    const existing: ?db_mod.Share = for (shares) |s| {
        if (db_mod.names.sameShare(s.name, name)) break s;
    } else null;
    if (rest.len == 1 and std.mem.eql(u8, rest[0], "del")) {
        if (existing == null) {
            var arena: std.heap.ArenaAllocator = .init(c.gpa);
            defer arena.deinit();
            return if (try serveShare(c, arena.allocator(), name) != null) error.Ephemeral else error.NotFound;
        }
        try reaches(c);
        if (!try c.db.deleteShare(name)) return error.NotFound;
        return tell(c, .{ .share = name });
    }
    // PATH comes first, and is the one field starting with `/`.
    const path: ?[]const u8 = if (rest.len > 0 and std.mem.startsWith(u8, rest[0], "/")) rest[0] else null;
    const words = rest[@intFromBool(path != null)..];
    var bad: []const u8 = "";
    const opts = textconf.shareOptions(words, &bad) catch |e| switch (e) {
        error.UnknownOption, error.RepeatedOption => {
            c.say("zsmbd: `{s}`: {s}\n", .{ textconf.optionWord(bad), optionProblem(e, bad, rest) });
            return error.Usage;
        },
        else => |x| return x,
    };
    if (existing == null) {
        // Not in the file: perhaps one `serve` was given (`--share`).
        var arena: std.heap.ArenaAllocator = .init(c.gpa);
        defer arena.deinit();
        if (try serveShare(c, arena.allocator(), name)) |s| {
            if (path == null and words.len == 0) return printShareRecords(c.out, &.{s});
            return error.Ephemeral;
        }
    }
    if (path == null and words.len == 0) {
        // Show it.
        const s = existing orelse return error.NotFound;
        return printShareRecords(c.out, &.{s});
    }
    if (path) |p| try auth.validateSharePath(c.gpa, p);
    const share = if (existing) |s| opts.apply(.{
        .name = s.name,
        .path = path orelse s.path,
        .comment = s.comment,
        .read_only = s.read_only,
        .guest_ok = s.guest_ok,
        .ephemeral = s.ephemeral,
    }) else blk: {
        try auth.validateShareName(name);
        break :blk opts.apply(.{ .name = name, .path = path orelse return error.NoSuchShare });
    };
    try reaches(c);
    try c.db.putShare(share);
    if (existing == null) noteAdded(c, "share", name);
    tell(c, .{ .share = name });
}

/// Why a share command's option word `bad` was refused, `rest` being the
/// words after NAME: a path where PATH can't go, or not absolute, reads as
/// an unknown option.
fn optionProblem(e: textconf.OptionError, bad: []const u8, rest: []const []const u8) []const u8 {
    if (e == error.UnknownOption and std.mem.indexOfScalar(u8, bad, '/') != null) {
        if (bad[0] == '/') return "PATH comes right after NAME, once";
        if (bad.ptr == rest[0].ptr) return db_mod.names.describe(error.PathNotAbsolute);
    }
    return textconf.describeOption(e);
}

/// Share `name` as a running `serve` on this store lists it, when it is
/// one only `serve` has (`--share`), in `arena`; null otherwise.
fn serveShare(c: *Cli, arena: Allocator, name: []const u8) !?db_mod.Share {
    const path = c.control orelse return null;
    if (try sameStore(c) != .same) return null;
    var buf: [control.reply_max]u8 = undefined;
    const lines = switch (try control.fetchList(c.io, c.gpa, path, .shares, &buf)) {
        .lines => |l| l,
        else => return null,
    };
    defer c.gpa.free(lines);
    var it = std.mem.splitScalar(u8, lines, '\n');
    while (it.next()) |l| {
        const s = control.parseShareLine(l) orelse continue;
        if (!s.ephemeral or !db_mod.names.sameShare(s.name, name)) continue;
        return .{
            .name = try db_mod.names.escapeAlloc(arena, s.name),
            .path = try db_mod.names.escapeAlloc(arena, s.path),
            .comment = try db_mod.names.escapeAlloc(arena, s.comment),
            .read_only = s.read_only,
            .guest_ok = s.guest_ok,
            .ephemeral = true,
        };
    }
    return null;
}

/// Whether a running `serve` reads this command's store, by its answer to
/// `list sources`; a warning says why not, when it matters.
fn sameStore(c: *Cli) !control.Reach {
    const path = c.control orelse return .no_server;
    const mine = try c.db.source(c.gpa);
    defer db_mod.freeSource(c.gpa, mine);
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    return control.reach(c.io, c.gpa, path, mine, &buf);
}

/// Prints the list of a running `serve` on this store, which includes its
/// ephemeral shares, and returns true; false when none answers, or it
/// reads another store, and this store's own list will do.
fn listFromServe(c: *Cli, what: control.List) !bool {
    const path = c.control orelse return false;
    // What the file's own list, printed instead, lacks.
    const missing = if (what == .shares) "; its ephemeral shares aren't shown" else "";
    // A `serve` on this socket that reads another store (`--socket`)
    // would list that store's entries as this one's.
    switch (try sameStore(c)) {
        .same => {},
        .no_server => return false,
        .elsewhere => {
            c.say("zsmbd: warning: the serve answering on {s} reads another store, so this is the file's list{s}\n", .{ path, missing });
            return false;
        },
        .denied => {
            c.say("zsmbd: warning: a running serve couldn't be asked (permission denied on {s}){s}\n", .{ path, missing });
            return false;
        },
        .refused, .failed => |why| {
            c.say("zsmbd: warning: a running serve couldn't say which file it reads ({s}){s}\n", .{ why, missing });
            return false;
        },
    }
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
            c.say("zsmbd: warning: the running serve sent a list that can't be read{s}\n", .{missing});
        },
        .no_server => return false,
        .denied => c.say("zsmbd: warning: a running serve couldn't be asked (permission denied on {s}){s}\n", .{ path, missing }),
        .refused => |why| c.say("zsmbd: warning: the running serve couldn't list its {t}: {s}{s}\n", .{ what, why, missing }),
        .failed => |why| c.say("zsmbd: warning: a running serve couldn't be asked ({s}){s}\n", .{ why, missing }),
    }
    return false;
}

/// Prints `serve`'s `list shares` reply `lines` as `zsmbd share` prints
/// the store's, each field escaped, since whoever answers on the socket chose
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
    try printShareRecords(out, shares.items);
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
    try printUserRecords(out, users.items);
    return true;
}

test "serve's lists print as config-file lines, escaped, or not at all" {
    const gpa = std.testing.allocator;
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try std.testing.expect(try printShares(gpa, &w, "docs\t/srv/d 2\tread-only\t# my team\nhome\t/srv/h\tephemeral\n"));
    try std.testing.expectEqualStrings("share docs \"/srv/d 2\" ro comment=\"my team\"\n# ephemeral (serve --share), so not in the file:\n# share home /srv/h\n", w.buffered());
    w = .fixed(&buf);
    try std.testing.expect(try printUsers(gpa, &w, "hal\tpassword\nart 2\tno password\n"));
    try std.testing.expectEqualStrings("user hal passwd\nuser \"art 2\" nopasswd\n", w.buffered());
    // A terminal escape, or anything else that isn't a list line: nothing.
    w = .fixed(&buf);
    try std.testing.expect(!try printUsers(gpa, &w, "hal\tpassword\n\x1b]52;c;b3duZWQ=\x07\tpassword\n"));
    try std.testing.expect(!try printShares(gpa, &w, "docs\n"));
    try std.testing.expect(!try printShares(gpa, &w, "docs\t/srv/d\xc2\x9b2J\tread-only\n"));
    try std.testing.expectEqualStrings("", w.buffered());
}

/// Refuses (exit 1) a change that a running `serve` on this socket
/// wouldn't see: it reads another file, stdin, or memory, while this
/// command writes its own file. Without a `serve`, the change goes to the
/// file, for the next one to read.
fn reaches(c: *Cli) !void {
    const path = c.control orelse return;
    const mine = try c.db.source(c.gpa);
    defer db_mod.freeSource(c.gpa, mine);
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    switch (try control.reach(c.io, c.gpa, path, mine, &buf)) {
        .same, .no_server, .denied => {},
        .elsewhere => |theirs| {
            var msg: [2 * std.fs.max_path_bytes + 256]u8 = undefined;
            c.say("zsmbd: {s}\n", .{control.elsewhereMessage(&msg, theirs, mine)});
            return error.Reported;
        },
        .refused => |why| {
            c.say("zsmbd: nothing was changed: the running serve couldn't say which file it reads: {s}; --socket none skips asking\n", .{why});
            return error.Reported;
        },
        .failed => |why| {
            c.say("zsmbd: nothing was changed: the running serve couldn't be asked which file it reads ({s}); --socket none skips asking\n", .{why});
            return error.Reported;
        },
    }
}

/// Tells a running `serve` on this store (through its control socket) about
/// the change just written, so it can drop connections whose access the
/// change tightens. Silent when no server is running.
fn tell(c: *Cli, req: control.Request) void {
    const path = c.control orelse return;
    var reply: [control.reply_max]u8 = undefined;
    switch (control.notify(c.io, path, req, &reply) catch return) {
        .done => |n| if (n > 0) c.say("zsmbd: {s}: {d} connection{s} dropped; each reconnects under the new rules\n", .{ subject(req), n, if (n == 1) "" else "s" }),
        .no_server => {},
        .refused => |why| c.say("zsmbd: warning: the change is saved, but the running server didn't apply it: {s}\n", .{why}),
        .denied => c.say("zsmbd: warning: a running server was not told (permission denied on {s}); the change reaches clients on their next connection\n", .{path}),
        .failed => |why| c.say("zsmbd: warning: a running server was not told: {s}\n", .{why}),
    }
}

/// What a change told to `serve` was about, for its message.
fn subject(req: control.Request) []const u8 {
    return switch (req) {
        .share, .user => |n| n,
        .settings => "settings",
        .kick, .list => unreachable,
    };
}

/// `web [ADDR:]PORT`: runs the admin web console in this process until
/// SIGTERM or SIGINT. It edits the config file and tells `serve`, as the CLI does.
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
    c.say("\n  Web console: sign in at {s}\n\n", .{admin.signInLink(&link) orelse "?"});
    try shutdown.install();
    shutdown.wait(c.io);
}

/// Only root can listen on 445, so everyone else gets a high port.
pub fn defaultSmbPort(euid: std.c.uid_t) []const u8 {
    return if (euid == 0) "445" else "4450";
}

/// What to try after a failed SMB listen on `os`, if the error says. On
/// macOS, launchd holds 445 while File Sharing is on, smbd running or not.
pub fn listenHint(e: anyerror, port: u16, os: std.Target.Os.Tag) []const u8 {
    return switch (e) {
        error.AccessDenied => if (port < 1024) " (ports below 1024 need root; try --smb 4450)" else "",
        error.AddressUnavailable => " (no network interface has that address)",
        error.AddressInUse => if (port == 445 and os == .macos) " (another server is using that port: on macOS, File Sharing holds it while on; turn it off in System Settings > General > Sharing)" else " (another server is using that port)",
        else => "",
    };
}

test "a failed listen's hint fits its error" {
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AccessDenied, 445, .linux), "root") != null);
    try std.testing.expectEqualStrings("", listenHint(error.AccessDenied, 4450, .linux));
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AddressUnavailable, 4450, .linux), "interface") != null);
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AddressInUse, 445, .linux), "root") == null);
    // docs/reference.md, serve, File Sharing.
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AddressInUse, 445, .macos), "File Sharing") != null);
    try std.testing.expect(std.mem.indexOf(u8, listenHint(error.AddressInUse, 4450, .macos), "File Sharing") == null);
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

test "unknown fields and extra arguments are usage errors" {
    const testing = std.testing;
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var ebuf: [1024]u8 = undefined;
    var e: Io.Writer = .fixed(&ebuf);
    // Each command's function, not `run`: a test that reaches `serve`
    // pulls libsmbd's tests, fuzz targets included, into this binary too.
    const Cmd = *const fn (*Cli) anyerror!void;
    for ([_]struct { Cmd, []const [:0]const u8 }{
        .{ userCmd, &.{ "add", "hal" } },
        .{ shareCmd, &.{ "readonly", "docs" } },
        .{ userCmd, &.{ "hal", "bogus" } },
        .{ userCmd, &.{ "hal", "passwd", "extra" } },
        .{ shareCmd, &.{ "docs", "/tmp", "readonly" } },
        .{ shareCmd, &.{ "docs", "/tmp", "ro", "rw" } },
        .{ shareCmd, &.{ "docs", "tmp" } },
        .{ shareCmd, &.{ "docs", "del", "x" } },
        .{ setCmd, &.{ "workgroup", "HOME", "extra" } },
    }) |t| {
        var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .err = &e, .args = t[1] };
        try testing.expectError(error.Usage, t[0](&c));
    }
    // Nothing was made or set.
    const users = try db.listUsers(testing.allocator);
    defer db_mod.freeUsers(testing.allocator, users);
    const shares = try db.listShares(testing.allocator);
    defer db_mod.freeShares(testing.allocator, shares);
    try testing.expect(users.len == 0 and shares.len == 0);
    try testing.expectEqual(null, try db.getSetting(testing.allocator, "workgroup"));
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
    try std.testing.expect(std.mem.indexOf(u8, s, "config-file user line") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "hash [LOGIN]") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "share") == null);
    try std.testing.expect(Command.parse("share") == .share and Command.parse("shares") == null);
    // serve's continuation lines, --run-as among them, stay with serve.
    var sbuf: [2048]u8 = undefined;
    var sw: Io.Writer = .fixed(&sbuf);
    try printUsage(&sw, .serve);
    try std.testing.expect(std.mem.indexOf(u8, sw.buffered(), "[--run-as NAME]") != null);
    var ubuf: [2048]u8 = undefined;
    var uw: Io.Writer = .fixed(&ubuf);
    try printUsage(&uw, .user);
    try std.testing.expect(std.mem.indexOf(u8, uw.buffered(), "--run-as NAME") == null);
    // docs/reference.md, Usage: the examples aren't synopses.
    try std.testing.expect(std.mem.indexOf(u8, uw.buffered(), "user hal") == null);
}

test "set lists, shows, and sets, as config-file lines" {
    const testing = std.testing;
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var ebuf: [1024]u8 = undefined;
    var e: Io.Writer = .fixed(&ebuf);
    var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .err = &e, .args = &.{ "workgroup", "MY GROUP" } };
    try setCmd(&c);
    c = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .err = &e, .args = &.{"workgroup"} };
    try setCmd(&c);
    try testing.expectEqualStrings("set workgroup \"MY GROUP\"\n", w.buffered());
    w = .fixed(&buf);
    c = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .err = &e, .args = &.{} };
    try setCmd(&c);
    // All four, defaults included (the server name is the host's).
    try testing.expectStringStartsWith(w.buffered(), "set server_name ");
    try testing.expect(std.mem.endsWith(u8, w.buffered(), "set workgroup \"MY GROUP\"\nset signing_required yes\nset encrypt no\n"));
    // docs/reference.md, CLI, set: an unknown key is a mistyped command;
    // a bad value, a refusal naming the key.
    try testing.expectEqualStrings("", e.buffered());
    c = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .err = &e, .args = &.{"bogus"} };
    try testing.expectError(error.Usage, setCmd(&c));
    try testing.expectEqualStrings("zsmbd: unknown setting bogus\n", e.buffered());
    e = .fixed(&ebuf);
    c = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .err = &e, .args = &.{ "encrypt", "maybe" } };
    try testing.expectError(error.Reported, setCmd(&c));
    var want: [256]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "zsmbd: set encrypt: {s}\n", .{auth.describe(error.InvalidSetting)}), e.buffered());
}

test "share adds with a path, changes only what's given, shows, and deletes" {
    const testing = std.testing;
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    // `shareCmd`, not `run` (see "unknown fields ... are usage errors").
    const run_ = struct {
        fn f(d: *Db, out: *Io.Writer, args: []const [:0]const u8) !void {
            var ebuf: [1024]u8 = undefined;
            var e: Io.Writer = .fixed(&ebuf);
            var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = d, .out = out, .err = &e, .args = args };
            return shareCmd(&c);
        }
    }.f;
    // Without a path, a missing share can't be added.
    try testing.expectError(error.NoSuchShare, run_(&db, &w, &.{ "docs", "ro" }));
    try testing.expectError(error.NotFound, run_(&db, &w, &.{"docs"}));
    try run_(&db, &w, &.{ "docs", "/tmp", "ro", "comment=Team files" });
    try run_(&db, &w, &.{ "DOCS", "guest" });
    // A new path keeps the rest, and the stored spelling.
    try run_(&db, &w, &.{ "Docs", "/" });
    try run_(&db, &w, &.{"docs"});
    try testing.expectEqualStrings("share docs / ro guest comment=\"Team files\"\n", w.buffered());
    try run_(&db, &w, &.{ "docs", "rw", "noguest", "comment=" });
    w = .fixed(&buf);
    try run_(&db, &w, &.{"docs"});
    try testing.expectEqualStrings("share docs /\n", w.buffered());
    try run_(&db, &w, &.{ "docs", "del" });
    try testing.expectError(error.NotFound, run_(&db, &w, &.{ "docs", "del" }));
}

test "user adds, shows, clears a password, and deletes" {
    const testing = std.testing;
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var ebuf: [1024]u8 = undefined;
    var e: Io.Writer = .fixed(&ebuf);
    const run_ = struct {
        fn f(d: *Db, out: *Io.Writer, err: *Io.Writer, args: []const [:0]const u8) !void {
            var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = d, .out = out, .err = err, .args = args };
            return userCmd(&c);
        }
    }.f;
    // docs/reference.md, CLI, Adding: a user added says so, as NAME may be
    // mistyped.
    try run_(&db, &w, &e, &.{"hal"});
    try testing.expectEqualStrings("zsmbd: added user hal\n", e.buffered());
    try db.putUser("hal", .{ .set = @splat(1) });
    e = .fixed(&ebuf);
    try run_(&db, &w, &e, &.{"HAL"});
    try testing.expectEqualStrings("user hal passwd\n", w.buffered());
    try run_(&db, &w, &e, &.{ "hal", "nopasswd" });
    try testing.expectEqualStrings("", e.buffered());
    // A missing user is added without a password.
    try run_(&db, &w, &e, &.{ "art", "nopasswd" });
    try testing.expectEqualStrings("zsmbd: added user art\n", e.buffered());
    w = .fixed(&buf);
    var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = &db, .out = &w, .err = &e, .args = &.{} };
    try userCmd(&c);
    try testing.expectEqualStrings("user art nopasswd\nuser hal nopasswd\n", w.buffered());
    try run_(&db, &w, &e, &.{ "hal", "del" });
    try testing.expectError(error.NotFound, run_(&db, &w, &e, &.{ "hal", "del" }));
    try testing.expectError(error.InvalidUserName, run_(&db, &w, &e, &.{"a/b"}));
}

/// A stand-in `serve` for tests, on a control socket: it reads its store
/// from `from`, and lists `shares`.
const TestServe = struct {
    from: db_mod.Source = .stdin,
    shares: []const db_mod.Share = &.{},

    fn start(t: *TestServe, gpa: Allocator, io: Io, sock: []const u8) !*control.Listener {
        return control.Listener.start(gpa, io, sock, .{ .ctx = t, .share = noneDropped, .user = noneDropped, .settings = settings, .kick = kick, .users = serveUsers, .shares = serveShares, .activity = activity, .source = source }, null);
    }
    /// A change told, which drops no connection.
    fn noneDropped(_: ?*anyopaque, _: []const u8) anyerror!usize {
        return 0;
    }
    fn settings(_: ?*anyopaque) anyerror!usize {
        return 0;
    }
    fn kick(_: ?*anyopaque, _: u64) bool {
        return false;
    }
    fn serveUsers(_: ?*anyopaque, g: Allocator) anyerror![]db_mod.User {
        return g.alloc(db_mod.User, 0);
    }
    fn serveShares(ctx: ?*anyopaque, g: Allocator) anyerror![]db_mod.Share {
        const t: *TestServe = @ptrCast(@alignCast(ctx.?));
        const out = try g.alloc(db_mod.Share, t.shares.len);
        var done: usize = 0;
        errdefer db_mod.freeShares(g, out[0..done]);
        for (t.shares, out) |sh, *o| {
            o.* = try sh.dupe(g);
            o.ephemeral = sh.ephemeral;
            done += 1;
        }
        return out;
    }
    fn activity(_: ?*anyopaque, g: Allocator) anyerror![]u8 {
        return g.dupe(u8, "{}\n");
    }
    fn source(ctx: ?*anyopaque, g: Allocator) anyerror!db_mod.Source {
        const t: *TestServe = @ptrCast(@alignCast(ctx.?));
        return if (t.from == .file) .{ .file = try g.dupe(u8, t.from.file) } else t.from;
    }
};

test "a change a running serve wouldn't read is refused; one it reads goes through" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dbuf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dbuf[0..try tmp.dir.realPath(io, &dbuf)];
    var ubuf: [std.fs.max_path_bytes]u8 = undefined;
    const conf = try std.fmt.bufPrint(&ubuf, "{s}/zsmbd.conf", .{dir});
    var sbuf: [std.fs.max_path_bytes]u8 = undefined;
    const sock = try std.fmt.bufPrint(&sbuf, "{s}/zsmbd.conf.sock", .{dir});
    if (sock.len > control.max_path) return error.SkipZigTest;
    // The config file, named the long way round, as a CLI given
    // `./zsmbd.conf` in another directory would.
    var rbuf: [std.fs.max_path_bytes]u8 = undefined;
    var db = try Db.openAt(gpa, io, .{ .file = try std.fmt.bufPrint(&rbuf, "{s}/./zsmbd.conf", .{dir}) });
    defer db.close();

    var serve: TestServe = .{};
    const l = try serve.start(gpa, io, sock);
    defer l.stop();

    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var ebuf: [1024]u8 = undefined;
    var e: Io.Writer = .fixed(&ebuf);
    var c: Cli = .{ .gpa = gpa, .io = io, .db = &db, .out = &w, .err = &e, .args = &.{"hal"}, .control = sock };
    try testing.expectError(error.Reported, userCmd(&c));
    try testing.expectEqual(null, try db.findUser(gpa, "hal"));
    // docs/reference.md, Control socket, Changes reach `serve`: the refusal
    // says which file to give instead.
    try testing.expectStringStartsWith(e.buffered(), "zsmbd: the running serve took its settings, users, and shares from stdin (--config -), not ");
    try testing.expectStringEndsWith(e.buffered(), ", so this change wouldn't reach it; use the --config file it was given, or stop it first\n");

    serve.from = .{ .file = conf };
    c.pos = 0;
    try userCmd(&c);
    const hal = (try db.findUser(gpa, "hal")).?;
    gpa.free(hal.name);
}

test "a share only serve has shows, refuses changes, and lists only from a serve on this store" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dbuf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dbuf[0..try tmp.dir.realPath(io, &dbuf)];
    var ubuf: [std.fs.max_path_bytes]u8 = undefined;
    const conf = try std.fmt.bufPrint(&ubuf, "{s}/zsmbd.conf", .{dir});
    var sbuf: [std.fs.max_path_bytes]u8 = undefined;
    const sock = try std.fmt.bufPrint(&sbuf, "{s}/zsmbd.conf.sock", .{dir});
    if (sock.len > control.max_path) return error.SkipZigTest;
    var db = try Db.openAt(gpa, io, .{ .file = conf });
    defer db.close();
    try db.putShare(.{ .name = "docs", .path = "/" });

    // `serve` has its stored share and one from `--share`.
    var serve: TestServe = .{ .from = .{ .file = conf }, .shares = &.{
        .{ .name = "docs", .path = "/" },
        .{ .name = "tmp", .path = "/tmp", .ephemeral = true },
    } };
    const l = try serve.start(gpa, io, sock);
    defer l.stop();
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    const run_ = struct {
        fn f(d: *Db, out: *Io.Writer, path: []const u8, args: []const [:0]const u8) !void {
            var ebuf: [1024]u8 = undefined;
            var e: Io.Writer = .fixed(&ebuf);
            var c: Cli = .{ .gpa = testing.allocator, .io = testing.io, .db = d, .out = out, .err = &e, .args = args, .control = path };
            return shareCmd(&c);
        }
    }.f;
    try run_(&db, &w, sock, &.{"TMP"});
    try testing.expectEqualStrings("# ephemeral (serve --share), so not in the file:\n# share tmp /tmp\n", w.buffered());
    try testing.expectError(error.Ephemeral, run_(&db, &w, sock, &.{ "tmp", "ro" }));
    try testing.expectError(error.Ephemeral, run_(&db, &w, sock, &.{ "tmp", "del" }));
    w = .fixed(&buf);
    try run_(&db, &w, sock, &.{});
    try testing.expectEqualStrings("share docs /\n# ephemeral (serve --share), so not in the file:\n# share tmp /tmp\n", w.buffered());

    // A `serve` reading another store: its shares aren't this one's.
    serve.from = .stdin;
    try testing.expectError(error.NotFound, run_(&db, &w, sock, &.{"tmp"}));
    w = .fixed(&buf);
    try run_(&db, &w, sock, &.{});
    try testing.expectEqualStrings("share docs /\n", w.buffered());
}

test "a password too long is refused, and nothing is set" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const long: [max_password + 1]u8 = @splat('x');
    try tmp.dir.writeFile(io, .{ .sub_path = "pw", .data = &long ++ "\n" });
    const file = try tmp.dir.openFile(io, "pw", .{});
    defer file.close(io);
    var db = try Db.memory(gpa, io);
    defer db.close();
    var buf: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var ebuf: [1024]u8 = undefined;
    var e: Io.Writer = .fixed(&ebuf);
    var c: Cli = .{ .gpa = gpa, .io = io, .db = &db, .out = &w, .err = &e, .args = &.{ "hal", "passwd" }, .stdin_file = file };
    try testing.expectError(error.Reported, userCmd(&c));
    // docs/reference.md, CLI, user: at most 1,023 bytes.
    try testing.expectEqualStrings("SMB password: \nzsmbd: a password is at most 1023 bytes\n", e.buffered());
    try testing.expectEqual(null, try db.findUser(gpa, "hal"));

    // docs/reference.md, CLI, user: the longest is taken, ended by CRLF too.
    const most: [max_password]u8 = @splat('x');
    try tmp.dir.writeFile(io, .{ .sub_path = "crlf", .data = &most ++ "\r\n" });
    const crlf = try tmp.dir.openFile(io, "crlf", .{});
    defer crlf.close(io);
    w = .fixed(&buf);
    var ok: Cli = .{ .gpa = gpa, .io = io, .db = &db, .out = &w, .err = &e, .args = &.{ "hal", "passwd" }, .stdin_file = crlf };
    try userCmd(&ok);
    const hal = (try db.findUser(gpa, "hal")).?;
    defer gpa.free(hal.name);
    try testing.expect(hal.has_password);
}

test "a share's misplaced or relative path, and a repeated option, say so" {
    const t = std.testing;
    const rel = [_][]const u8{"srv/docs"};
    try t.expectEqualStrings(db_mod.names.describe(error.PathNotAbsolute), optionProblem(error.UnknownOption, rel[0], &rel));
    const late = [_][]const u8{ "ro", "/tmp" };
    try t.expectEqualStrings("PATH comes right after NAME, once", optionProblem(error.UnknownOption, late[1], &late));
    const twice = [_][]const u8{ "/tmp", "/var" };
    try t.expectEqualStrings("PATH comes right after NAME, once", optionProblem(error.UnknownOption, twice[1], &twice));
    const again = [_][]const u8{ "comment=x", "comment=a/b" };
    try t.expectEqualStrings(textconf.describeOption(error.RepeatedOption), optionProblem(error.RepeatedOption, again[1], &again));
}
