//! Shares given to `serve` on its command line (`--share`): kept in memory
//! only, never written, and never changed; nothing, the web console
//! included, can edit or delete them.
//!
//! Callers serialize access (Db.mutex).

const std = @import("std");
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const names = @import("names.zig");
const Share = types.Share;

pub const Ephemeral = struct {
    shares: std.ArrayList(Share) = .empty,

    pub fn deinit(e: *Ephemeral, gpa: Allocator) void {
        for (e.shares.items) |s| s.free(gpa);
        e.shares.deinit(gpa);
    }

    pub fn findShare(e: *const Ephemeral, name: []const u8) ?*const Share {
        for (e.shares.items) |*s| if (names.sameShare(s.name, name)) return s;
        return null;
    }

    /// Adds a copy marked ephemeral; a name already present is `error.NameTaken`.
    pub fn addShare(e: *Ephemeral, gpa: Allocator, share: Share) !void {
        if (e.findShare(share.name) != null) return error.NameTaken;
        var s = try share.dupe(gpa);
        s.ephemeral = true;
        errdefer s.free(gpa);
        try e.shares.append(gpa, s);
    }
};

test "shares are found without regard to case and names stay unique" {
    const t = std.testing;
    var e: Ephemeral = .{};
    defer e.deinit(t.allocator);
    try e.addShare(t.allocator, .{ .name = "Docs", .path = "/srv" });
    try t.expect(e.findShare("docs").?.ephemeral);
    try t.expectError(error.NameTaken, e.addShare(t.allocator, .{ .name = "DOCS", .path = "/x" }));
}
