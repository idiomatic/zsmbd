//! The ephemeral shares `serve` takes on its command line (`--share`):
//! parsed, validated like `zsmbd share NAME PATH`, and handed to the store's ephemeral
//! layer.

const std = @import("std");
const Allocator = std.mem.Allocator;
const auth = @import("auth.zig");
const store = @import("../store/store.zig");
const textconf = @import("../store/textconf.zig");
const Share = store.Share;

pub const Spec = struct {
    gpa: Allocator,
    shares: std.ArrayList(Share) = .empty,

    pub fn init(gpa: Allocator) Spec {
        return .{ .gpa = gpa };
    }

    pub fn deinit(s: *Spec) void {
        for (s.shares.items) |x| x.free(s.gpa);
        s.shares.deinit(s.gpa);
    }

    /// `NAME PATH [ro|rw] [guest|noguest] [comment=TEXT]`, a config file's
    /// share line without its `share`, split and quoted as the file is;
    /// PATH may be relative. A share name may be given once.
    pub fn addShare(s: *Spec, spec: []const u8) !void {
        const scratch = try s.gpa.alloc(u8, spec.len);
        defer s.gpa.free(scratch);
        var f: textconf.Fields = .{};
        textconf.split(spec, scratch, &f) catch return error.InvalidShareSpec;
        if (f.len < 2) return error.InvalidShareSpec;
        const name = f.items[0];
        const path = f.items[1];
        if (path.len == 0) return error.InvalidShareSpec;
        var bad: []const u8 = "";
        const opts = textconf.shareOptions(f.items[2..f.len], &bad) catch |e| return switch (e) {
            error.UnknownOption, error.RepeatedOption => error.InvalidOption,
            else => |x| x,
        };
        // A relative path means relative to where `serve` started.
        const resolved = if (path[0] == '/') null else try resolveFromCwd(s.gpa, path);
        defer if (resolved) |r| s.gpa.free(r);
        const share = opts.apply(.{ .name = name, .path = resolved orelse path });
        try auth.validateShareName(name);
        try auth.validateSharePath(s.gpa, share.path);
        for (s.shares.items) |x| if (store.names.sameShare(x.name, name)) return error.DuplicateShare;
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
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "share specs" {
    var s: Spec = .init(testing.allocator);
    defer s.deinit();
    try s.addShare("docs / ro guest \"comment=Team: files\"");
    try s.addShare("plain /");
    try s.addShare("\"rw share\" / rw noguest");
    const d = s.shares.items[0];
    try testing.expectEqualStrings("docs", d.name);
    try testing.expectEqualStrings("Team: files", d.comment);
    try testing.expect(d.read_only and d.guest_ok);
    try testing.expect(!s.shares.items[1].read_only and !s.shares.items[1].guest_ok);
    try testing.expectEqualStrings("", s.shares.items[1].comment);
    try testing.expectEqualStrings("rw share", s.shares.items[2].name);
    try testing.expectError(error.DuplicateShare, s.addShare("DOCS /"));
    try s.addShare("\u{e9}t\u{e9} /");
    try testing.expectError(error.DuplicateShare, s.addShare("\u{c9}T\u{c9} /"));
    try testing.expectError(error.InvalidShareSpec, s.addShare("nopath"));
    try testing.expectError(error.InvalidShareSpec, s.addShare("x \"/"));
    try testing.expectError(error.InvalidOption, s.addShare("x / ro rw"));
    try testing.expectError(error.InvalidOption, s.addShare("x / readonly"));
    try testing.expectError(error.InvalidShareName, s.addShare("\"\" /"));
    try testing.expectError(error.ReservedShareName, s.addShare("IPC$ /"));
    try testing.expectError(error.InvalidShareSpec, s.addShare("x \"\""));
    try testing.expectError(error.PathNotDirectory, s.addShare("x no/such/dir"));
    // A relative path is made absolute against the current directory.
    try s.addShare("here .");
    try s.addShare("up ../");
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const cwd = std.mem.sliceTo(std.c.getcwd(&buf, buf.len).?, 0);
    try testing.expectEqualStrings(cwd, s.shares.items[4].path);
    try testing.expectEqualStrings(std.fs.path.dirname(cwd) orelse "/", s.shares.items[5].path);
    try testing.expectError(error.PathNotDirectory, s.addShare("x /nonexistent/skynet"));
    try testing.expectError(error.InvalidComment, s.addShare("x / ro comment=bad\x01"));
    try testing.expectEqual(@as(usize, 6), s.shares.items.len);
}

test "fuzz: ephemeral share specs" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            var s: Spec = .init(testing.allocator);
            defer s.deinit();
            s.addShare(in) catch {};
            for (s.shares.items) |x| try testing.expect(x.name.len > 0 and x.path.len > 0 and x.path[0] == '/');
        }
    }.one, &.{ "docs / ro guest \"comment=Team files\"", "hal a b c", "x . rw noguest", "\"a b\" \"/c d\"" });
}
