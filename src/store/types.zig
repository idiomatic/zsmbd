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
    /// The task was canceled (a stopping `serve` or `zsmbd web`).
    Canceled,
};

/// Appends `x` to a list of records holding secrets (NT hashes): when the
/// list grows, its old buffer is wiped before it's freed.
pub fn appendSecret(comptime T: type, gpa: Allocator, list: *std.ArrayList(T), x: T) Allocator.Error!void {
    if (list.items.len == list.capacity) {
        var grown: std.ArrayList(T) = try .initCapacity(gpa, @max(8, 2 * list.capacity));
        grown.appendSliceAssumeCapacity(list.items);
        deinitSecret(T, gpa, list);
        list.* = grown;
    }
    list.appendAssumeCapacity(x);
}

/// Frees a list of records holding secrets, wiped first (the spare
/// capacity too, where removed records may linger).
pub fn deinitSecret(comptime T: type, gpa: Allocator, list: *std.ArrayList(T)) void {
    const bytes = std.mem.sliceAsBytes(list.allocatedSlice());
    std.crypto.secureZero(u8, bytes);
    // `rawFree`, as `free` would but without first filling the buffer
    // with `undefined`, so a test's allocator can see it was wiped.
    if (bytes.len > 0) gpa.rawFree(bytes, .of(T), @returnAddress());
    list.* = .empty;
}

/// The names of the server settings, the vocabulary of every store; what
/// each means is policy's (`auth.settings`).
pub const setting_keys = [_][]const u8{
    "server_name",
    "workgroup",
    "signing_required",
    "encrypt",
};

/// One setting to change, as a key of `setting_keys` and its value.
pub const SettingValue = struct { key: []const u8, value: []const u8 };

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

/// An allocator that notes any buffer freed with bytes still set, for
/// tests of the code that wipes secrets. It never resizes in place, so
/// growth shows as a free.
const WipeCheck = struct {
    child: Allocator,
    dirty: bool = false,

    pub fn allocator(w: *WipeCheck) Allocator {
        return .{ .ptr = w, .vtable = &.{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ret: usize) ?[*]u8 {
        const w: *WipeCheck = @ptrCast(@alignCast(ctx));
        return w.child.rawAlloc(len, a, ret);
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ret: usize) void {
        const w: *WipeCheck = @ptrCast(@alignCast(ctx));
        if (std.mem.indexOfNone(u8, m, &.{0}) != null) w.dirty = true;
        w.child.rawFree(m, a, ret);
    }
};

test "lists of secrets are wiped as they grow and when freed" {
    var w: WipeCheck = .{ .child = std.testing.allocator };
    const Rec = struct { nt_hash: [16]u8 };
    var list: std.ArrayList(Rec) = .empty;
    for (0..40) |i| try appendSecret(Rec, w.allocator(), &list, .{ .nt_hash = @splat(@intCast(i + 1)) });
    _ = list.orderedRemove(0);
    deinitSecret(Rec, w.allocator(), &list);
    try std.testing.expect(!w.dirty);
}

/// `items` sorted by name, ignoring ASCII case.
pub fn sortByName(comptime T: type, items: []T) void {
    std.mem.sort(T, items, {}, struct {
        fn lt(_: void, a: T, b: T) bool {
            return std.ascii.lessThanIgnoreCase(a.name, b.name);
        }
    }.lt);
}
