//! Configuration store (settings, users, and shares), in one plain-text
//! file (textconf.zig), or in memory when no file is given, starting empty
//! or with records read from stdin (`--config -`). Ephemeral shares
//! (ephemeral.zig) sit beside them: given to `serve`, never changed, and
//! refused a name a stored share has. All access is serialized through a
//! mutex, which `serve`'s SMB connections and control socket share (the
//! web console is a process of its own).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const textconf = @import("textconf.zig");
pub const setting_keys = types.setting_keys;
const ephemeral = @import("ephemeral.zig");
const tf = @import("textfile.zig");
pub const names = @import("names.zig");
pub const Problem = tf.Problem;
pub const Source = types.Source;

pub const Error = types.Error;
pub const Change = types.Change;
pub const Share = types.Share;
pub const SettingValue = types.SettingValue;
pub const User = types.User;
pub const freeShares = types.freeShares;
pub const freeUsers = types.freeUsers;
pub const userLine = textconf.formatUserLine;

pub fn freeSource(gpa: Allocator, s: Source) void {
    if (s == .file) gpa.free(s.file);
}

/// yes, true, on, or 1; no, false, off, or 0 (case-insensitive). The one
/// reading of a boolean setting.
pub fn parseBool(v: []const u8) ?bool {
    for ([_][]const u8{ "yes", "true", "on", "1" }) |t| if (std.ascii.eqlIgnoreCase(v, t)) return true;
    for ([_][]const u8{ "no", "false", "off", "0" }) |f| if (std.ascii.eqlIgnoreCase(v, f)) return false;
    return null;
}

pub const Db = struct {
    gpa: Allocator,
    conf: *textconf.Conf,
    /// Whether the in-memory records came from stdin (`--config -`).
    from_stdin: bool = false,
    ephemeral: ephemeral.Ephemeral = .{},
    /// The last problem's message (guarded by `mutex`); on the heap, so the
    /// file's pointer to it survives the Db's moves.
    last_problem: *Problem,
    mutex: Io.Mutex = .init,
    io: Io,

    /// Where the store is: `--config FILE`, `--config -` (its text, read
    /// from stdin), or neither.
    pub const Location = union(enum) {
        memory,
        file: []const u8,
        /// The records `serve` read from stdin; the caller wipes them.
        stdin: []const u8,
    };

    pub fn openAt(gpa: Allocator, io: Io, loc: Location) Error!Db {
        const last = try gpa.create(Problem);
        errdefer gpa.destroy(last);
        last.* = .{};
        const conf = switch (loc) {
            .memory => try textconf.Conf.memory(gpa, last),
            .file => |p| try textconf.Conf.open(gpa, io, p, last),
            .stdin => |text| try textconf.Conf.fromText(gpa, "stdin", text, last),
        };
        return .{ .gpa = gpa, .conf = conf, .from_stdin = loc == .stdin, .io = io, .last_problem = last };
    }

    /// Everything in memory (tests, and `serve` given no file).
    pub fn memory(gpa: Allocator, io: Io) Error!Db {
        return openAt(gpa, io, .memory);
    }

    pub fn close(db: *Db) void {
        db.ephemeral.deinit(db.gpa);
        db.conf.close();
        db.gpa.destroy(db.last_problem);
    }

    /// The message of the last `error.Store` (file and line, for a file
    /// that doesn't parse), copied into `buf`; empty if none. Another
    /// caller's failure in between replaces it.
    pub fn problem(db: *Db, buf: []u8) []const u8 {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        const t = db.last_problem.text();
        const n = @min(buf.len, t.len);
        @memcpy(buf[0..n], t[0..n]);
        return buf[0..n];
    }

    /// Where the store comes from, a file by its canonical path (allocated
    /// with `gpa`, as `freeSource` frees it).
    pub fn source(db: *Db, gpa: Allocator) Error!Source {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        const f = if (db.conf.file) |*f| f else return if (db.from_stdin) .stdin else .memory;
        return .{ .file = try f.canonical(gpa) };
    }

    // ------------------------------------------------------------ ephemeral shares

    /// Adds a share that exists only in memory; call before serving. A name
    /// a stored share has is `error.NameTaken`.
    pub fn addEphemeralShare(db: *Db, share: Share) Error!void {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        const stored = try db.conf.listShares(db.gpa);
        defer types.freeShares(db.gpa, stored);
        for (stored) |s| if (names.sameShare(s.name, share.name)) return error.NameTaken;
        db.ephemeral.addShare(db.gpa, share) catch |e| return if (e == error.OutOfMemory) e else error.NameTaken;
    }

    // ------------------------------------------------------------ settings

    pub fn getSetting(db: *Db, gpa: Allocator, key: []const u8) Error!?[]u8 {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.getSetting(gpa, key);
    }

    pub fn setSetting(db: *Db, key: []const u8, value: []const u8) Error!void {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.setSetting(key, value);
    }

    /// Sets several settings in one rewrite of the file: all, or none.
    pub fn setSettings(db: *Db, values: []const SettingValue) Error!void {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.setSettings(values);
    }

    // ------------------------------------------------------------ users

    /// NT hash for SMB logins; null for unknown users and users without one.
    pub fn ntHash(db: *Db, name: []const u8) Error!?[16]u8 {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.ntHash(name);
    }

    /// User `name`, with the name as stored; the caller frees it.
    pub fn findUser(db: *Db, gpa: Allocator, name: []const u8) Error!?User {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.findUser(gpa, name);
    }

    /// Creates or updates a user, setting, keeping, or clearing the hash.
    pub fn putUser(db: *Db, name: []const u8, nt_hash: Change([16]u8)) Error!void {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.putUser(name, nt_hash);
    }

    pub fn deleteUser(db: *Db, name: []const u8) Error!bool {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.deleteUser(name);
    }

    /// The users, sorted by name.
    pub fn listUsers(db: *Db, gpa: Allocator) Error![]User {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return db.conf.listUsers(gpa);
    }

    // ------------------------------------------------------------ shares

    /// Stored shares and ephemeral ones, sorted by name. A stored share that
    /// a hand edit gave an ephemeral share's name is left out.
    pub fn listShares(db: *Db, gpa: Allocator) Error![]Share {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        const stored = try db.conf.listShares(gpa);
        var out: std.ArrayList(Share) = .fromOwnedSlice(stored);
        errdefer {
            for (out.items) |x| x.free(gpa);
            out.deinit(gpa);
        }
        var i: usize = 0;
        while (i < out.items.len) {
            if (db.ephemeral.findShare(out.items[i].name) != null) out.orderedRemove(i).free(gpa) else i += 1;
        }
        for (db.ephemeral.shares.items) |s| {
            const c = try s.dupe(gpa);
            errdefer c.free(gpa);
            try out.append(gpa, c);
        }
        types.sortByName(Share, out.items);
        return out.toOwnedSlice(gpa);
    }

    pub fn putShare(db: *Db, s: Share) Error!void {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        if (db.ephemeral.findShare(s.name) != null) return error.Ephemeral;
        return db.conf.putShare(s);
    }

    pub fn deleteShare(db: *Db, name: []const u8) Error!bool {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        if (db.ephemeral.findShare(name) != null) return error.Ephemeral;
        return db.conf.deleteShare(name);
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "ephemeral shares are listed, can't change, and can't take a stored name" {
    var db = try Db.memory(testing.allocator, testing.io);
    defer db.close();
    try db.putShare(.{ .name = "kept", .path = "/tmp" });
    try db.putUser("hal", .{ .set = @splat(1) });

    try testing.expectError(error.NameTaken, db.addEphemeralShare(.{ .name = "KEPT", .path = "/" }));
    // Names equal under Unicode case folding are one share's, as
    // TREE_CONNECT matches them.
    try db.putShare(.{ .name = "\u{c9}t\u{c9}", .path = "/tmp" });
    try testing.expectError(error.NameTaken, db.addEphemeralShare(.{ .name = "\u{e9}t\u{e9}", .path = "/" }));
    try testing.expect(try db.deleteShare("\u{e9}T\u{e9}"));
    try db.addEphemeralShare(.{ .name = "docs", .path = "/", .read_only = true });

    const shares = try db.listShares(testing.allocator);
    defer freeShares(testing.allocator, shares);
    try testing.expectEqual(@as(usize, 2), shares.len);
    try testing.expect(shares[0].ephemeral and shares[0].read_only and !shares[1].ephemeral);

    try testing.expectError(error.Ephemeral, db.putShare(.{ .name = "DOCS", .path = "/tmp" }));
    try testing.expectError(error.Ephemeral, db.deleteShare("docs"));
    // Stored entries still change.
    try testing.expect(try db.deleteShare("kept"));
    try testing.expect(try db.deleteUser("hal"));
}

test "the source names the file by its canonical path" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(testing.io, &buf)];
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    // A roundabout name for a file not yet written.
    const roundabout = try std.fmt.bufPrint(&pbuf, "{s}/sub/../c.conf", .{dir});
    try tmp.dir.createDirPath(testing.io, "sub");
    var db = try Db.openAt(testing.allocator, testing.io, .{ .file = roundabout });
    defer db.close();
    const c = try db.source(testing.allocator);
    defer freeSource(testing.allocator, c);
    var want: [std.fs.max_path_bytes]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "{s}/c.conf", .{dir}), c.file);
    var mem = try Db.memory(testing.allocator, testing.io);
    defer mem.close();
    try testing.expect((try mem.source(testing.allocator)) == .memory);
    var in = try Db.openAt(testing.allocator, testing.io, .{ .stdin = "user hal\n" });
    defer in.close();
    try testing.expect((try in.source(testing.allocator)) == .stdin);
    const hal = (try in.findUser(testing.allocator, "hal")).?;
    testing.allocator.free(hal.name);

    // A file that doesn't parse: its problem names file and line.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "c.conf", .data = "bogus\n" });
    try testing.expectError(error.Store, db.setSetting("workgroup", "X"));
    var pb: [Problem.max]u8 = undefined;
    try testing.expect(std.mem.indexOf(u8, db.problem(&pb), "c.conf:1: expected") != null);
}

test "several settings change in one rewrite, all or none" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var db = try Db.openAt(testing.allocator, testing.io, .{ .file = try tf.tmpPath(&tmp, &buf, "c.conf") });
    defer db.close();
    try db.setSettings(&.{ .{ .key = "workgroup", .value = "HOME" }, .{ .key = "encrypt", .value = "yes" } });
    const text = try tf.readBack(&tmp, "c.conf");
    defer testing.allocator.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "\nset workgroup HOME\nset encrypt yes\n") != null);
    // A key the file can't take refuses the whole change.
    try testing.expectError(error.Store, db.setSettings(&.{ .{ .key = "workgroup", .value = "AWAY" }, .{ .key = "bad key", .value = "x" } }));
    const after = try tf.readBack(&tmp, "c.conf");
    defer testing.allocator.free(after);
    try testing.expectEqualStrings(text, after);
}
