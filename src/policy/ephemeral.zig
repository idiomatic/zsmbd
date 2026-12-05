//! The ephemeral shares and logins `serve` takes on its command line and
//! stdin (`--share`, `--users -`): parsed, validated like `share add` and
//! `user add`, and handed to the store's ephemeral layer.

const std = @import("std");
const Allocator = std.mem.Allocator;
const auth = @import("auth.zig");
const store = @import("../store/store.zig");
const Share = store.Share;

pub const Spec = struct {
    gpa: Allocator,
    logins: std.ArrayList(store.UserRec) = .empty,
    shares: std.ArrayList(Share) = .empty,

    pub fn init(gpa: Allocator) Spec {
        return .{ .gpa = gpa };
    }

    pub fn deinit(s: *Spec) void {
        store.freeUserRecs(s.gpa, &s.logins);
        for (s.shares.items) |x| x.free(s.gpa);
        s.shares.deinit(s.gpa);
    }

    /// `NAME:PATH[:OPTIONS[:TEXT]]`: OPTIONS is a comma-separated list of
    /// `ro`, `rw`, `guest`, and `noguest`; TEXT is the comment, and may
    /// contain colons. A share name may be given once.
    pub fn addShare(s: *Spec, spec: []const u8) !void {
        var it = std.mem.splitScalar(u8, spec, ':');
        const name = it.first();
        const path = it.next() orelse return error.InvalidShareSpec;
        const options = it.next() orelse "";
        const text = it.rest();
        if (path.len == 0) return error.InvalidShareSpec;
        // A relative path means relative to where `serve` started.
        const resolved = if (path[0] == '/') null else try resolveFromCwd(s.gpa, path);
        defer if (resolved) |r| s.gpa.free(r);
        var share: Share = .{ .name = name, .path = resolved orelse path, .comment = text };
        if (options.len > 0) {
            var opts = std.mem.splitScalar(u8, options, ',');
            while (opts.next()) |o| {
                if (std.mem.eql(u8, o, "ro")) share.read_only = true //
                else if (std.mem.eql(u8, o, "rw")) share.read_only = false //
                else if (std.mem.eql(u8, o, "guest")) share.guest_ok = true //
                else if (std.mem.eql(u8, o, "noguest")) share.guest_ok = false //
                else return error.InvalidOption;
            }
        }
        try auth.validateShareName(name);
        try auth.validateSharePath(s.gpa, share.path);
        try auth.validateComment(text);
        for (s.shares.items) |x| if (std.ascii.eqlIgnoreCase(x.name, name)) return error.DuplicateShare;
        const copy = try share.dupe(s.gpa);
        errdefer copy.free(s.gpa);
        try s.shares.append(s.gpa, copy);
    }

    /// `path` made absolute against the current directory, `.` and `..` folded.
    fn resolveFromCwd(gpa: Allocator, path: []const u8) ![]u8 {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const cwd = std.c.getcwd(&buf, buf.len) orelse return error.PathNotDirectory;
        return std.fs.path.resolve(gpa, &.{ std.mem.sliceTo(cwd, 0), path });
    }

    /// Users-file text, one login per line (stdin). `file` names it in
    /// error messages.
    pub fn addText(s: *Spec, file: []const u8, text: []const u8) !void {
        // The parser checks names as `user add` does, logging file:line.
        var recs = store.parseUsers(s.gpa, null, file, text) catch |e| return if (e == error.OutOfMemory) e else error.InvalidLogin;
        defer store.freeUserRecs(s.gpa, &recs);
        for (recs.items) |r| {
            for (s.logins.items) |x| if (std.ascii.eqlIgnoreCase(x.name, r.name)) return error.DuplicateLogin;
            const n = try s.gpa.dupe(u8, r.name);
            errdefer s.gpa.free(n);
            try s.logins.append(s.gpa, .{ .name = n, .nt_hash = r.nt_hash });
        }
    }

    /// Hands every share and login to the store's ephemeral layer.
    pub fn apply(s: *const Spec, db: *store.Db) !void {
        for (s.shares.items) |x| try db.addEphemeralShare(x);
        for (s.logins.items) |l| try db.addEphemeralUser(l.name, l.nt_hash);
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;
const hash_a = "00112233445566778899aabbccddeeff";

test "share specs" {
    var s: Spec = .init(testing.allocator);
    defer s.deinit();
    try s.addShare("docs:/:ro,guest:Team: files");
    try s.addShare("plain:/");
    try s.addShare("rw:/:rw");
    const d = s.shares.items[0];
    try testing.expectEqualStrings("docs", d.name);
    try testing.expectEqualStrings("Team: files", d.comment);
    try testing.expect(d.read_only and d.guest_ok);
    try testing.expect(!s.shares.items[1].read_only and !s.shares.items[1].guest_ok);
    try testing.expectEqualStrings("", s.shares.items[1].comment);
    try testing.expectError(error.DuplicateShare, s.addShare("DOCS:/"));
    try testing.expectError(error.InvalidShareSpec, s.addShare("nopath"));
    try testing.expectError(error.InvalidOption, s.addShare("x:/:ro,"));
    try testing.expectError(error.InvalidOption, s.addShare("x:/:readonly"));
    try testing.expectError(error.InvalidShareName, s.addShare(":/"));
    try testing.expectError(error.ReservedShareName, s.addShare("IPC$:/"));
    try testing.expectError(error.InvalidShareSpec, s.addShare("x:"));
    try testing.expectError(error.PathNotDirectory, s.addShare("x:no/such/dir"));
    // A relative path is made absolute against the current directory.
    try s.addShare("here:.");
    try s.addShare("up:../");
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const cwd = std.mem.sliceTo(std.c.getcwd(&buf, buf.len).?, 0);
    try testing.expectEqualStrings(cwd, s.shares.items[3].path);
    try testing.expectEqualStrings(std.fs.path.dirname(cwd) orelse "/", s.shares.items[4].path);
    try testing.expectError(error.PathNotDirectory, s.addShare("x:/nonexistent/skynet"));
    try testing.expectError(error.InvalidComment, s.addShare("x:/:ro:bad\x01"));
    try testing.expectEqual(@as(usize, 5), s.shares.items.len);
}

test "logins from users-file text" {
    // Malformed lines are logged as warnings, which here are expected.
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var s: Spec = .init(testing.allocator);
    defer s.deinit();
    try s.addText("stdin", "# users\nart:" ++ hash_a ++ "\nhal:\n");
    try testing.expectEqual(@as(usize, 2), s.logins.items.len);
    try testing.expect(s.logins.items[0].nt_hash != null and s.logins.items[1].nt_hash == null);
    try testing.expectError(error.InvalidLogin, s.addText("stdin", "art:zz\n"));
    try testing.expectError(error.InvalidLogin, s.addText("stdin", "a@b:\n"));
    try testing.expectError(error.DuplicateLogin, s.addText("stdin", "HAL:\n"));
}

test "applied entries are listed and can't take a stored name" {
    var db = try store.Db.memory(testing.allocator, testing.io);
    defer db.close();
    try db.putShare(.{ .name = "kept", .path = "/tmp" });
    var s: Spec = .init(testing.allocator);
    defer s.deinit();
    try s.addShare("DOCS:/:ro");
    try s.addText("stdin", "hal:" ++ hash_a ++ "\n");
    try s.apply(&db);
    try testing.expect((try db.ntHash("HAL")) != null);
    var clash: Spec = .init(testing.allocator);
    defer clash.deinit();
    try clash.addShare("kept:/");
    try testing.expectError(error.NameTaken, clash.apply(&db));
}

test "fuzz: ephemeral login and share specs" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            var s: Spec = .init(testing.allocator);
            defer s.deinit();
            s.addShare(in) catch {};
            s.addText("fuzz", in) catch {};
            for (s.logins.items) |l| try testing.expect(l.name.len > 0);
            for (s.shares.items) |x| try testing.expect(x.name.len > 0 and x.path.len > 0 and x.path[0] == '/');
        }
    }.one, &.{ "docs:/:ro,guest:Team: files", "hal:00112233445566778899aabbccddeeff", "hal:a:b:c", "a:\nb:00112233445566778899aabbccddeeff" });
}
