//! Users in a plain-text file (`--users FILE`), or in memory when `serve`
//! is given none. One user per line, `name:nt_hash`, where nt_hash is 32
//! hex digits, or blank for a user who can't sign in. A third field, the
//! web password hash of zsmbd 0.3 and earlier, is read and dropped. The
//! file may be edited by hand; a changed file is reloaded on the next
//! lookup. zsmbd rewrites it whole, with mode 0600, because NT hashes are
//! password-equivalent.
//!
//! Callers serialize access (Db.mutex).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const db = @import("types.zig");
const tf = @import("textfile.zig");
const File = tf.File;
const Error = tf.Error;
const fail = tf.fail;
const trim = tf.trim;
const Change = db.Change;
const User = db.User;
const names = @import("names.zig");
const Problem = tf.Problem;

pub const UserRec = struct {
    name: []u8,
    nt_hash: ?[16]u8,
};

/// Users in one file, or in memory.
pub const Users = struct {
    gpa: Allocator,
    /// Null: in memory only, so changes end with the process.
    file: ?File = null,
    users: std.ArrayList(UserRec) = .empty,
    /// The file as last read or written, so a rewrite keeps its comments,
    /// blank lines, and order. Holds hashes: wiped when replaced.
    text: []u8 = &.{},

    pub fn open(gpa: Allocator, io: Io, path: []const u8, report: ?*Problem) Error!*Users {
        const u = try gpa.create(Users);
        // Once `file` is open, `close` frees `u` too.
        u.* = .{ .gpa = gpa, .file = File.open(gpa, io, path, report) catch |e| {
            gpa.destroy(u);
            return e;
        } };
        errdefer u.close();
        try u.refresh();
        if (u.file.?.broken) return error.Store;
        return u;
    }

    /// Users that live only in memory, starting with none.
    pub fn memory(gpa: Allocator) Allocator.Error!*Users {
        const u = try gpa.create(Users);
        u.* = .{ .gpa = gpa };
        return u;
    }

    pub fn close(u: *Users) void {
        const gpa = u.gpa;
        u.clear();
        freeSecret(gpa, u.text);
        if (u.file) |*f| f.close();
        gpa.destroy(u);
    }

    fn clear(u: *Users) void {
        freeUsers(u.gpa, &u.users);
    }

    fn refresh(u: *Users) Error!void {
        const f = if (u.file) |*f| f else return;
        const text = try f.changed() orelse return;
        if (parseUsers(u.gpa, &f.parse_error, f.path, text)) |users| {
            u.clear();
            u.users = users;
            freeSecret(u.gpa, u.text);
            u.text = text;
            f.broken = false;
            if (f.stamp.exists) f.checkPrivate();
        } else |e| {
            freeSecret(u.gpa, text);
            if (e == error.OutOfMemory) return e;
            f.markBroken();
        }
    }

    fn commit(u: *Users) Error!void {
        const f = if (u.file) |*f| f else return;
        const text = try render(u.gpa, u.text, u.users.items);
        errdefer freeSecret(u.gpa, text);
        try f.write(text, file_mode);
        freeSecret(u.gpa, u.text);
        u.text = text;
    }

    const header =
        \\# zsmbd users, one per line: name:nt_hash
        \\# A blank nt_hash means the user can't sign in.
        \\# nt_hash is password-equivalent: keep this file private.
        \\# Use `zsmbd user passwd` to change passwords.
        \\
    ;

    /// The users file for `users`, from the file's last `text`: a new file
    /// gets a header; an existing one keeps its comments and blank lines,
    /// each user's line rewritten in place (or dropped if the user is
    /// gone), and new users at the end. It holds hashes, so it is built in
    /// one buffer allocated up front, the most it can take: one that grew
    /// would leave copies behind, unwiped.
    fn render(gpa: Allocator, text: []const u8, users: []const UserRec) Allocator.Error![]u8 {
        // Every line of `text` kept, with its newline, or replaced by a
        // user's line, which is counted below; and each user's line.
        var most: usize = if (text.len == 0) header.len else text.len + 1;
        for (users) |x| most += x.name.len + line_extra;
        var out: std.ArrayList(u8) = try .initCapacity(gpa, most);
        defer freeSecret(gpa, out.allocatedSlice());
        if (text.len == 0) out.appendSliceAssumeCapacity(header);
        const written = try gpa.alloc(bool, users.len);
        defer gpa.free(written);
        @memset(written, false);
        var it = std.mem.splitScalar(u8, text, '\n');
        while (it.next()) |raw| {
            if (it.index == null and raw.len == 0) break; // after the last newline
            const l = trim(raw);
            if (l.len == 0 or l[0] == '#' or l[0] == ';') {
                out.appendSliceAssumeCapacity(raw);
                out.appendAssumeCapacity('\n');
                continue;
            }
            const name = trim(l[0 .. std.mem.indexOfScalar(u8, l, ':') orelse l.len]);
            const i = findIn(users, name) orelse continue;
            if (written[i]) continue;
            written[i] = true;
            appendLine(&out, users[i]);
        }
        for (users, written) |x, w| if (!w) appendLine(&out, x);
        // Exactly its length (`freeSecret` frees it whole); the working
        // buffer is wiped.
        return gpa.dupe(u8, out.items);
    }

    /// NT hashes are password-equivalent: the owner's alone, and a rewrite
    /// may keep a tighter mode but never a looser one.
    const file_mode: tf.Mode = .{ .create = 0o600, .max = 0o600 };

    fn find(u: *Users, name: []const u8) ?usize {
        return findIn(u.users.items, name);
    }

    fn writable(u: *Users) Error!void {
        try u.refresh();
        if (u.file) |*f| try f.writable();
    }

    pub fn ntHash(u: *Users, name: []const u8) Error!?[16]u8 {
        try u.refresh();
        return u.users.items[u.find(name) orelse return null].nt_hash;
    }

    /// User `name`, with the name as stored; the caller frees it.
    pub fn findUser(u: *Users, gpa: Allocator, name: []const u8) Error!?User {
        try u.refresh();
        const x = u.users.items[u.find(name) orelse return null];
        return .{ .name = try gpa.dupe(u8, x.name), .has_password = x.nt_hash != null };
    }

    /// Creates or updates a user, setting, keeping, or clearing the hash; a
    /// kept hash of a new user is absent.
    pub fn putUser(u: *Users, name: []const u8, nt_hash: Change([16]u8)) Error!void {
        try u.writable();
        const i = u.find(name) orelse blk: {
            const n = try u.gpa.dupe(u8, name);
            errdefer u.gpa.free(n);
            try db.appendSecret(UserRec, u.gpa, &u.users, .{ .name = n, .nt_hash = null });
            break :blk u.users.items.len - 1;
        };
        const x = &u.users.items[i];
        switch (nt_hash) {
            .keep => {},
            .clear => x.nt_hash = null,
            .set => |h| x.nt_hash = h,
        }
        try u.commit();
    }

    pub fn deleteUser(u: *Users, name: []const u8) Error!bool {
        try u.writable();
        const i = u.find(name) orelse return false;
        u.gpa.free(u.users.orderedRemove(i).name);
        try u.commit();
        return true;
    }

    pub fn listUsers(u: *Users, gpa: Allocator) Error![]User {
        try u.refresh();
        var out: std.ArrayList(User) = .empty;
        errdefer {
            for (out.items) |x| gpa.free(x.name);
            out.deinit(gpa);
        }
        try out.ensureUnusedCapacity(gpa, u.users.items.len);
        for (u.users.items) |x| out.appendAssumeCapacity(.{ .name = try gpa.dupe(u8, x.name), .has_password = x.nt_hash != null });
        db.sortByName(User, out.items);
        return out.toOwnedSlice(gpa);
    }
};

/// What a users-file line holds besides its name, at most: `:`, 32 hex
/// digits, and the newline.
const line_extra = 34;

/// `formatLine`'s line, into room `out` already has.
fn appendLine(out: *std.ArrayList(u8), x: UserRec) void {
    out.appendSliceAssumeCapacity(x.name);
    out.appendAssumeCapacity(':');
    if (x.nt_hash) |h| {
        var hex = std.fmt.bytesToHex(h, .lower);
        defer std.crypto.secureZero(u8, &hex);
        out.appendSliceAssumeCapacity(&hex);
    }
    out.appendAssumeCapacity('\n');
}

fn findIn(users: []const UserRec, name: []const u8) ?usize {
    for (users, 0..) |x, i| if (std.ascii.eqlIgnoreCase(x.name, name)) return i;
    return null;
}

/// One users-file line, `name:nt_hash\n`; an absent hash is blank.
pub fn formatLine(gpa: Allocator, name: []const u8, nt_hash: ?[16]u8) Allocator.Error![]u8 {
    const hex = if (nt_hash) |h| std.fmt.bytesToHex(h, .lower) else undefined;
    const nt: []const u8 = if (nt_hash != null) &hex else "";
    return std.fmt.allocPrint(gpa, "{s}:{s}\n", .{ name, nt });
}

fn freeSecret(gpa: Allocator, b: []u8) void {
    std.crypto.secureZero(u8, b);
    gpa.free(b);
}

/// Frees parsed users, their hashes wiped.
pub fn freeUsers(gpa: Allocator, users: *std.ArrayList(UserRec)) void {
    for (users.items) |u| gpa.free(u.name);
    db.deinitSecret(UserRec, gpa, users);
}

/// Appends a user, wiping the list's old buffer if it grows.
pub fn appendUser(gpa: Allocator, users: *std.ArrayList(UserRec), x: UserRec) Allocator.Error!void {
    return db.appendSecret(UserRec, gpa, users, x);
}

/// Parses users-file text; `file` names it in error messages, which go to
/// `p` too. Names are checked by the store's rules (names.zig), as policy
/// checks every change, so a hand edit can't load what `user add` refuses.
pub fn parseUsers(gpa: Allocator, p: ?*Problem, file: []const u8, text: []const u8) Error!std.ArrayList(UserRec) {
    var users: std.ArrayList(UserRec) = .empty;
    errdefer freeUsers(gpa, &users);
    var it = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (it.next()) |raw| {
        n += 1;
        const l = trim(raw);
        if (l.len == 0 or l[0] == '#' or l[0] == ';') continue;
        // name:nt_hash, or name:nt_hash:web_hash as zsmbd 0.3 wrote it.
        var f: [3][]const u8 = .{ "", "", "" };
        var count: usize = 0;
        var fields = std.mem.splitScalar(u8, l, ':');
        while (fields.next()) |x| : (count += 1) {
            if (count == 3) return fail(p, "{s}:{d}: expected name:nt_hash", .{ file, n });
            f[count] = trim(x);
        }
        if (count < 2 or f[0].len == 0) return fail(p, "{s}:{d}: expected name:nt_hash", .{ file, n });
        names.userName(f[0]) catch |e| return fail(p, "{s}:{d}: {s}", .{ file, n, names.describe(e) });
        var nt: ?[16]u8 = null;
        if (f[1].len != 0) {
            var h: [16]u8 = undefined;
            if (f[1].len != 32) return fail(p, "{s}:{d}: nt_hash is 32 hex digits", .{ file, n });
            _ = std.fmt.hexToBytes(&h, f[1]) catch return fail(p, "{s}:{d}: nt_hash is 32 hex digits", .{ file, n });
            nt = h;
        }
        for (users.items) |u| if (std.ascii.eqlIgnoreCase(u.name, f[0])) return fail(p, "{s}:{d}: user {s} appears twice", .{ file, n, f[0] });
        const name = try gpa.dupe(u8, f[0]);
        errdefer gpa.free(name);
        try appendUser(gpa, &users, .{ .name = name, .nt_hash = nt });
    }
    return users;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const tmpPath = tf.tmpPath;
const readBack = tf.readBack;

test "users file round trip and outside edits" {
    // A broken file is logged as a warning, which here is expected.
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    // The directory is created when missing.
    const u = try Users.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "etc/users"), null);
    defer u.close();

    const h: [16]u8 = @splat(0xab);
    try u.putUser("hal", .{ .set = h });
    try u.putUser("admin", .keep);
    try testing.expectEqual(h, (try u.ntHash("HAL")).?);
    try testing.expectEqual(null, try u.ntHash("admin"));
    // Keeping a hash leaves it; clearing one removes it.
    try u.putUser("admin", .{ .set = h });
    try u.putUser("admin", .keep);
    try testing.expectEqual(h, (try u.ntHash("admin")).?);
    try u.putUser("admin", .clear);
    try testing.expectEqual(null, try u.ntHash("admin"));

    const st = try tmp.dir.statFile(testing.io, "etc/users", .{});
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);

    // A hand edit is picked up on the next lookup; 0.3's third field is
    // read and dropped.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "etc/users", .data = "art:00112233445566778899aabbccddeeff:$argon2id$x\n" });
    try testing.expectEqual(null, try u.ntHash("hal"));
    try testing.expect((try u.ntHash("art")) != null);
    const users = try u.listUsers(testing.allocator);
    defer db.freeUsers(testing.allocator, users);
    try testing.expectEqual(@as(usize, 1), users.len);
    try testing.expect(users[0].has_password);

    // A blank hash means no password.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "etc/users", .data = "hal:00112233445566778899aabbccddeeff\nart:\n" });
    try testing.expect((try u.ntHash("hal")) != null);
    try testing.expectEqual(null, try u.ntHash("art"));
    const art = (try u.findUser(testing.allocator, "ART")).?;
    defer testing.allocator.free(art.name);
    try testing.expect(!art.has_password and std.mem.eql(u8, art.name, "art"));

    // A broken edit keeps the last good users and blocks changes.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "etc/users", .data = "skynet:overlord\n" });
    try testing.expect((try u.ntHash("hal")) != null);
    try testing.expectError(error.Store, u.putUser("skynet", .{ .set = h }));
    const kept = try readBack(&tmp, "etc/users");
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("skynet:overlord\n", kept);
}

test "in memory, users change and nothing is written" {
    const u = try Users.memory(testing.allocator);
    defer u.close();
    try u.putUser("hal", .{ .set = @splat(1) });
    try testing.expect((try u.ntHash("HAL")) != null);
    try testing.expect(try u.deleteUser("hal"));
    try testing.expectEqual(null, try u.ntHash("hal"));
}

test "fuzz: users file parsing" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            var users = parseUsers(testing.allocator, null, "fuzz.users", in) catch return;
            defer freeUsers(testing.allocator, &users);
            // What loads passes the rules `user add` is checked by.
            for (users.items) |u| try names.userName(u.name);
        }
    }.one, &.{ "# h\nhal:00112233445566778899aabbccddeeff\nadmin:\n", "art:00112233445566778899AABBCCDDEEFF:$a\n" });
}

test "a file that doesn't parse fails to open" {
    // Its errors are logged as warnings, which here are expected.
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    for ([_][]const u8{ "hal:nothex\n", "hal\n", "hal:::\n", ":00112233445566778899aabbccddeeff\n", "h\tal:\n", "a@b:\n", "\x1b[2Jhal:\n" }) |text| {
        try tmp.dir.writeFile(testing.io, .{ .sub_path = "users", .data = text });
        try testing.expectError(error.Store, Users.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "users"), null));
    }
}

test "a hand-edited name is checked as user add checks it, naming the line" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var p: Problem = .{};
    try testing.expectError(error.Store, parseUsers(testing.allocator, &p, "u", "# team\nhal:\nh\tal:\n"));
    try testing.expectStringStartsWith(p.text(), "u:3: user names are");
}

test "rewrites keep comments, blank lines, and order" {
    // The test file is readable by others, which is logged as a warning.
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "users", .data =
        \\# the team
        \\hal:
        \\; old accounts
        \\art::
        \\
        \\perihelion:
        \\
    });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const u = try Users.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "users"), null);
    defer u.close();
    const h: [16]u8 = @splat(0xab);
    try u.putUser("art", .{ .set = h });
    try testing.expect(try u.deleteUser("perihelion"));
    try u.putUser("skynet", .keep);
    const text = try readBack(&tmp, "users");
    defer testing.allocator.free(text);
    try testing.expectEqualStrings(
        \\# the team
        \\hal:
        \\; old accounts
        \\art:abababababababababababababababab
        \\
        \\skynet:
        \\
    , text);
}

/// An allocator that counts the buffers of at least `big` bytes it hands
/// out, for the tests of code that keeps hashes from being copied: a
/// growing buffer is a new one each time, and the copy it leaves behind
/// can't be wiped. (Its contents at free don't tell: `free` overwrites
/// them first, in a debug build only.)
const GrowthCheck = struct {
    child: Allocator,
    big: usize,
    count: usize = 0,

    fn allocator(w: *GrowthCheck) Allocator {
        return .{ .ptr = w, .vtable = &.{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ret: usize) ?[*]u8 {
        const w: *GrowthCheck = @ptrCast(@alignCast(ctx));
        if (len >= w.big) w.count += 1;
        return w.child.rawAlloc(len, a, ret);
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ret: usize) void {
        const w: *GrowthCheck = @ptrCast(@alignCast(ctx));
        w.child.rawFree(m, a, ret);
    }
};

test "a rewrite's buffer never grows, so it leaves no copy of a hash behind" {
    const h: [16]u8 = @splat(0xcd);
    const hex = std.fmt.bytesToHex(h, .lower);
    var w: GrowthCheck = .{ .child = testing.allocator, .big = 512 };
    const gpa = w.allocator();
    var users: [40]UserRec = undefined;
    var names_buf: [40][8]u8 = undefined;
    for (&users, &names_buf, 0..) |*x, *n, i| x.* = .{ .name = try std.fmt.bufPrint(n, "user{d}", .{i}), .nt_hash = h };
    // New, and rewritten from a file with comments and a user who's gone.
    for ([_][]const u8{ "", "# team\nuser3:\n\n; gone\nskynet:\nuser1:" }) |text| {
        w.count = 0;
        const out = try Users.render(gpa, text, &users);
        defer freeSecret(gpa, out);
        try testing.expect(std.mem.indexOf(u8, out, "user39:" ++ hex ++ "\n") != null);
        try testing.expect(std.mem.indexOf(u8, out, "skynet") == null);
        // The working buffer and the result: nothing in between.
        try testing.expectEqual(@as(usize, 2), w.count);
    }
}
