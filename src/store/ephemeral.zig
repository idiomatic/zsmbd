//! Shares and users given to `serve` on its command line (`--share`) or
//! stdin (`--users -`): kept in memory only, never written, and never
//! changed; nothing, the web console included, can edit or delete them.
//!
//! Callers serialize access (Db.mutex).

const std = @import("std");
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const names = @import("names.zig");
const Share = types.Share;

pub const User = struct {
    name: []u8,
    nt_hash: ?[16]u8,
};

pub const Ephemeral = struct {
    users: std.ArrayList(User) = .empty,
    shares: std.ArrayList(Share) = .empty,

    pub fn deinit(e: *Ephemeral, gpa: Allocator) void {
        for (e.users.items) |u| gpa.free(u.name);
        // Their hashes are password-equivalent.
        types.deinitSecret(User, gpa, &e.users);
        for (e.shares.items) |s| s.free(gpa);
        e.shares.deinit(gpa);
    }

    pub fn findUser(e: *const Ephemeral, name: []const u8) ?*const User {
        for (e.users.items) |*u| if (std.ascii.eqlIgnoreCase(u.name, name)) return u;
        return null;
    }

    pub fn findShare(e: *const Ephemeral, name: []const u8) ?*const Share {
        for (e.shares.items) |*s| if (names.sameShare(s.name, name)) return s;
        return null;
    }

    /// Adds a copy; a name already present is `error.NameTaken`.
    pub fn addUser(e: *Ephemeral, gpa: Allocator, name: []const u8, nt_hash: ?[16]u8) !void {
        if (e.findUser(name) != null) return error.NameTaken;
        const n = try gpa.dupe(u8, name);
        errdefer gpa.free(n);
        try types.appendSecret(User, gpa, &e.users, .{ .name = n, .nt_hash = nt_hash });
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

test "entries are found without regard to case and names stay unique" {
    const t = std.testing;
    var e: Ephemeral = .{};
    defer e.deinit(t.allocator);
    try e.addUser(t.allocator, "Hal", null);
    try t.expect(e.findUser("hal") != null);
    try t.expectError(error.NameTaken, e.addUser(t.allocator, "HAL", null));
    try e.addShare(t.allocator, .{ .name = "Docs", .path = "/srv" });
    try t.expect(e.findShare("docs").?.ephemeral);
    try t.expectError(error.NameTaken, e.addShare(t.allocator, .{ .name = "DOCS", .path = "/x" }));
}
