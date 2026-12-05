//! Records shared by the store's parts and their callers.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = error{
    /// A file couldn't be read, parsed, or written (logged where it happened).
    Store,
    /// The entry was given to `serve` (command line or stdin) and can't change.
    Ephemeral,
    /// Users come from stdin (`--users -`), so none can be added or changed.
    NoUserStore,
    /// An ephemeral entry would hide a stored one of the same name.
    NameTaken,
    OutOfMemory,
};

/// The names of the server settings, the vocabulary of every store; what
/// each means is policy's (`auth.settings`).
pub const setting_keys = [_][]const u8{
    "server_name",
    "workgroup",
    "signing_required",
    "encrypt",
};

pub const Share = struct {
    name: []const u8,
    path: []const u8,
    comment: []const u8 = "",
    read_only: bool = false,
    guest_ok: bool = false,
    /// Given to `serve` on its command line; in memory only, and unchangeable.
    ephemeral: bool = false,

    pub fn dupe(s: Share, gpa: Allocator) !Share {
        const name = try gpa.dupe(u8, s.name);
        errdefer gpa.free(name);
        const path = try gpa.dupe(u8, s.path);
        errdefer gpa.free(path);
        return .{
            .name = name,
            .path = path,
            .comment = try gpa.dupe(u8, s.comment),
            .read_only = s.read_only,
            .guest_ok = s.guest_ok,
            .ephemeral = s.ephemeral,
        };
    }
    pub fn free(s: Share, gpa: Allocator) void {
        gpa.free(s.name);
        gpa.free(s.path);
        gpa.free(s.comment);
    }
};

/// The store's two parts: settings with shares, and users.
pub const Part = enum { config, users };

/// Where a part of the store comes from.
pub const Source = union(enum) {
    /// No file: in memory, ending with the process.
    memory,
    /// Users-file lines read from stdin at start (`--users -`).
    stdin,
    /// A file, by its canonical absolute path.
    file: []const u8,

    pub fn eql(a: Source, b: Source) bool {
        return switch (a) {
            .memory, .stdin => std.meta.activeTag(a) == std.meta.activeTag(b),
            .file => |p| b == .file and std.mem.eql(u8, p, b.file),
        };
    }
};

/// How `putUser` treats the stored NT hash.
pub fn Change(comptime T: type) type {
    return union(enum) { keep, clear, set: T };
}

/// A user signs in to SMB with a password, stored as its NT hash; a user
/// without one can't sign in.
pub const User = struct {
    name: []const u8,
    has_password: bool,
    /// Given to `serve` on stdin; in memory only, and unchangeable.
    ephemeral: bool = false,
};

pub fn freeShares(gpa: Allocator, shares: []Share) void {
    for (shares) |s| s.free(gpa);
    gpa.free(shares);
}

pub fn freeUsers(gpa: Allocator, users: []User) void {
    for (users) |u| gpa.free(u.name);
    gpa.free(users);
}

/// `items` sorted by name, ignoring ASCII case.
pub fn sortByName(comptime T: type, items: []T) void {
    std.mem.sort(T, items, {}, struct {
        fn lt(_: void, a: T, b: T) bool {
            return std.ascii.lessThanIgnoreCase(a.name, b.name);
        }
    }.lt);
}
