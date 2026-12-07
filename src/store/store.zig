//! Configuration store (users, shares, settings). Settings with shares live
//! in a plain-text file (textconf.zig) and users in another
//! (textusers.zig); either part lives in memory instead when no file is
//! given. Ephemeral shares and users (ephemeral.zig) sit beside them: given
//! to `serve`, never changed, and refused a name a stored entry has. All
//! access is serialized through a mutex, which `serve`'s SMB connections
//! and control socket share (the web console is a process of its own).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const textconf = @import("textconf.zig");
pub const parseBool = textconf.parseBool;
pub const setting_keys = types.setting_keys;
const textusers = @import("textusers.zig");
const ephemeral = @import("ephemeral.zig");
const tf = @import("textfile.zig");
pub const names = @import("names.zig");
pub const Problem = tf.Problem;
pub const Source = types.Source;
pub const Part = types.Part;

pub const Error = types.Error;
pub const Change = types.Change;
pub const Share = types.Share;
pub const SettingValue = types.SettingValue;
pub const User = types.User;
pub const freeShares = types.freeShares;
pub const freeUsers = types.freeUsers;

pub fn freeSource(gpa: Allocator, s: Source) void {
    if (s == .file) gpa.free(s.file);
}
pub const userLine = textusers.formatLine;
pub const parseUsers = textusers.parseUsers;
pub const UserRec = textusers.UserRec;
pub const freeUserRecs = textusers.freeUsers;
pub const appendUserRec = textusers.appendUser;

pub const Db = struct {
    gpa: Allocator,
    conf: *textconf.Conf,
    /// Null when users come from stdin (`--users -`): every user is ephemeral.
    users: ?*textusers.Users,
    ephemeral: ephemeral.Ephemeral = .{},
    /// The last problem's message (guarded by `mutex`); on the heap, so the
    /// files' pointers to it survive the Db's moves.
    last_problem: *Problem,
    mutex: Io.Mutex = .init,
    io: Io,

    pub const Location = struct {
        /// Text file for settings and shares; null keeps them in memory.
        config: ?[]const u8 = null,
        users: Users = .memory,
    };

    /// Where users come from: `--users FILE`, `--users -`, or neither.
    pub const Users = union(enum) {
        memory,
        file: []const u8,
        /// Users-file lines on stdin, all ephemeral (`serve` only).
        stdin,

        /// The file, if users live in one.
        pub fn path(u: Users) ?[]const u8 {
            return if (u == .file) u.file else null;
        }
    };

    pub fn openAt(gpa: Allocator, io: Io, loc: Location) Error!Db {
        const last = try gpa.create(Problem);
        errdefer gpa.destroy(last);
        last.* = .{};
        const conf = if (loc.config) |p| try textconf.Conf.open(gpa, io, p, last) else try textconf.Conf.memory(gpa, last);
        errdefer conf.close();
        const users: ?*textusers.Users = switch (loc.users) {
            .memory => try textusers.Users.memory(gpa),
            .file => |p| try textusers.Users.open(gpa, io, p, last),
            .stdin => null,
        };
        return .{ .gpa = gpa, .conf = conf, .users = users, .io = io, .last_problem = last };
    }

    /// Everything in memory (tests, and `serve` given no files).
    pub fn memory(gpa: Allocator, io: Io) Error!Db {
        return openAt(gpa, io, .{});
    }

    pub fn close(db: *Db) void {
        db.ephemeral.deinit(db.gpa);
        db.conf.close();
        if (db.users) |u| u.close();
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

    /// Where `part` comes from, a file by its canonical path (allocated
    /// with `gpa`, as `freeSource` frees it).
    pub fn source(db: *Db, gpa: Allocator, part: Part) Error!Source {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        const f = switch (part) {
            .config => if (db.conf.file) |*f| f else return .memory,
            .users => if (db.users) |u| (if (u.file) |*f| f else return .memory) else return .stdin,
        };
        return .{ .file = try f.canonical(gpa) };
    }

    // ------------------------------------------------------------ ephemeral entries

    /// Adds a user that exists only in memory; call before serving. A name
    /// a stored user has is `error.NameTaken`.
    pub fn addEphemeralUser(db: *Db, name: []const u8, nt_hash: ?[16]u8) Error!void {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        if (db.users) |u| if (try u.findUser(db.gpa, name)) |x| {
            db.gpa.free(x.name);
            return error.NameTaken;
        };
        db.ephemeral.addUser(db.gpa, name, nt_hash) catch |e| return if (e == error.OutOfMemory) e else error.NameTaken;
    }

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
        if (db.ephemeral.findUser(name)) |u| return u.nt_hash;
        const u = db.users orelse return null;
        return u.ntHash(name);
    }

    /// User `name`, with the name as stored; the caller frees it.
    pub fn findUser(db: *Db, gpa: Allocator, name: []const u8) Error!?User {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        if (db.ephemeral.findUser(name)) |u| return .{ .name = try gpa.dupe(u8, u.name), .has_password = u.nt_hash != null, .ephemeral = true };
        const u = db.users orelse return null;
        return u.findUser(gpa, name);
    }

    /// The user store, unless `name` is ephemeral or users come from stdin.
    fn changeableUsers(db: *Db, name: []const u8) Error!*textusers.Users {
        if (db.ephemeral.findUser(name) != null) return error.Ephemeral;
        return db.users orelse error.NoUserStore;
    }

    /// Creates or updates a user, setting, keeping, or clearing the hash.
    pub fn putUser(db: *Db, name: []const u8, nt_hash: Change([16]u8)) Error!void {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return (try db.changeableUsers(name)).putUser(name, nt_hash);
    }

    pub fn deleteUser(db: *Db, name: []const u8) Error!bool {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        return (try db.changeableUsers(name)).deleteUser(name);
    }

    /// Stored users and ephemeral ones, sorted by name. A stored user that
    /// a hand edit gave an ephemeral user's name is left out.
    pub fn listUsers(db: *Db, gpa: Allocator) Error![]User {
        db.mutex.lockUncancelable(db.io);
        defer db.mutex.unlock(db.io);
        const stored: []User = if (db.users) |u| try u.listUsers(gpa) else try gpa.alloc(User, 0);
        var out: std.ArrayList(User) = .fromOwnedSlice(stored);
        errdefer {
            for (out.items) |u| gpa.free(u.name);
            out.deinit(gpa);
        }
        var i: usize = 0;
        while (i < out.items.len) {
            if (db.ephemeral.findUser(out.items[i].name) != null) gpa.free(out.orderedRemove(i).name) else i += 1;
        }
        for (db.ephemeral.users.items) |u| {
            const n = try gpa.dupe(u8, u.name);
            errdefer gpa.free(n);
            try out.append(gpa, .{ .name = n, .has_password = u.nt_hash != null, .ephemeral = true });
        }
        types.sortByName(User, out.items);
        return out.toOwnedSlice(gpa);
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

test "ephemeral entries are listed, can't change, and can't take a stored name" {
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
    try testing.expectError(error.NameTaken, db.addEphemeralUser("HAL", null));
    try db.addEphemeralShare(.{ .name = "docs", .path = "/", .read_only = true });
    try db.addEphemeralUser("art", @splat(2));

    const shares = try db.listShares(testing.allocator);
    defer freeShares(testing.allocator, shares);
    try testing.expectEqual(@as(usize, 2), shares.len);
    try testing.expect(shares[0].ephemeral and shares[0].read_only and !shares[1].ephemeral);
    const users = try db.listUsers(testing.allocator);
    defer freeUsers(testing.allocator, users);
    try testing.expect(users.len == 2 and users[0].ephemeral and !users[1].ephemeral);
    try testing.expect((try db.ntHash("ART")) != null);

    try testing.expectError(error.Ephemeral, db.putShare(.{ .name = "DOCS", .path = "/tmp" }));
    try testing.expectError(error.Ephemeral, db.deleteShare("docs"));
    try testing.expectError(error.Ephemeral, db.putUser("art", .clear));
    try testing.expectError(error.Ephemeral, db.deleteUser("Art"));
    // Stored entries still change.
    try testing.expect(try db.deleteShare("kept"));
    try testing.expect(try db.deleteUser("hal"));
}

test "sources name each part's file by its canonical path" {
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
    var db = try Db.openAt(testing.allocator, testing.io, .{ .config = roundabout, .users = .stdin });
    defer db.close();
    const c = try db.source(testing.allocator, .config);
    defer freeSource(testing.allocator, c);
    var want: [std.fs.max_path_bytes]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "{s}/c.conf", .{dir}), c.file);
    try testing.expect((try db.source(testing.allocator, .users)) == .stdin);
    var mem = try Db.memory(testing.allocator, testing.io);
    defer mem.close();
    try testing.expect((try mem.source(testing.allocator, .config)) == .memory);
    try testing.expect((try mem.source(testing.allocator, .users)) == .memory);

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
    var db = try Db.openAt(testing.allocator, testing.io, .{ .config = try tf.tmpPath(&tmp, &buf, "c.conf") });
    defer db.close();
    try db.setSettings(&.{ .{ .key = "workgroup", .value = "HOME" }, .{ .key = "encrypt", .value = "yes" } });
    const text = try tf.readBack(&tmp, "c.conf");
    defer testing.allocator.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "\nworkgroup = HOME\nencrypt = yes\n") != null);
    // A key the file can't take refuses the whole change.
    try testing.expectError(error.Store, db.setSettings(&.{ .{ .key = "workgroup", .value = "AWAY" }, .{ .key = "bad key", .value = "x" } }));
    const after = try tf.readBack(&tmp, "c.conf");
    defer testing.allocator.free(after);
    try testing.expectEqualStrings(text, after);
}

test "users from stdin are the only users, and none can change" {
    var db = try Db.openAt(testing.allocator, testing.io, .{ .users = .stdin });
    defer db.close();
    try db.addEphemeralUser("art", @splat(1));
    try testing.expect((try db.ntHash("art")) != null);
    try testing.expectEqual(null, try db.ntHash("hal"));
    try testing.expectError(error.NoUserStore, db.putUser("hal", .{ .set = @splat(2) }));
    try testing.expectError(error.NoUserStore, db.deleteUser("hal"));
    try testing.expectEqual(null, try db.findUser(testing.allocator, "hal"));
}
