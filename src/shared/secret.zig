//! Lists of records that hold secrets (keys, digests): no buffer they
//! leave, by growing, removing, or freeing, is given back unwiped.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// Appends `xs` to `list`, moving it to a larger buffer, and wiping the old
/// one, when it is short of room.
pub fn appendSlice(comptime T: type, gpa: Allocator, list: *std.ArrayList(T), xs: []const T) Allocator.Error!void {
    const need = list.items.len + xs.len;
    if (need > list.capacity) {
        var grown: std.ArrayList(T) = try .initCapacity(gpa, @max(8, need, 2 * list.capacity));
        grown.appendSliceAssumeCapacity(list.items);
        deinit(T, gpa, list);
        list.* = grown;
    }
    list.appendSliceAssumeCapacity(xs);
}

/// Appends `x` to `list` (see `appendSlice`).
pub fn append(comptime T: type, gpa: Allocator, list: *std.ArrayList(T), x: T) Allocator.Error!void {
    return appendSlice(T, gpa, list, &.{x});
}

/// Removes item `i`, replacing it with the last, and wipes the slot that
/// one leaves.
pub fn swapRemove(comptime T: type, list: *std.ArrayList(T), i: usize) T {
    const x = list.swapRemove(i);
    std.crypto.secureZero(u8, std.mem.asBytes(&list.items.ptr[list.items.len]));
    return x;
}

/// Removes item `i`, keeping the rest in order, and wipes the slot the last
/// leaves.
pub fn orderedRemove(comptime T: type, list: *std.ArrayList(T), i: usize) T {
    const x = list.orderedRemove(i);
    std.crypto.secureZero(u8, std.mem.asBytes(&list.items.ptr[list.items.len]));
    return x;
}

/// Frees `list`, wiped first (its spare capacity too, where removed
/// records may linger).
pub fn deinit(comptime T: type, gpa: Allocator, list: *std.ArrayList(T)) void {
    const bytes = std.mem.sliceAsBytes(list.allocatedSlice());
    std.crypto.secureZero(u8, bytes);
    // `rawFree`, as `free` would but without first filling the buffer with
    // `undefined`, so a test's allocator can see it was wiped.
    if (bytes.len > 0) gpa.rawFree(bytes, .of(T), @returnAddress());
    list.* = .empty;
}

const testing = std.testing;

/// An allocator that remembers whether every buffer given back to it was
/// all zeros.
const Checking = struct {
    child: Allocator,
    dirty: usize = 0,

    fn allocator(c: *Checking) Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn self(p: *anyopaque) *Checking {
        return @ptrCast(@alignCast(p));
    }
    fn alloc(p: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        return self(p).child.rawAlloc(n, a, ra);
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(p: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        if (std.mem.indexOfNone(u8, m, &.{0}) != null) self(p).dirty += 1;
        self(p).child.rawFree(m, a, ra);
    }
};

test "secret lists wipe what they grow out of, remove, and free" {
    var check: Checking = .{ .child = testing.allocator };
    const gpa = check.allocator();
    const Key = [16]u8;
    var list: std.ArrayList(Key) = .empty;
    for (0..40) |i| try append(Key, gpa, &list, @splat(@intCast(i + 1)));
    try appendSlice(Key, gpa, &list, &.{ @splat(0x41), @splat(0x42) });
    try testing.expectEqual(@as(usize, 42), list.items.len);
    try testing.expectEqual(@as(u8, 0x42), list.items[41][0]);

    try testing.expectEqual(@as(u8, 1), swapRemove(Key, &list, 0)[0]);
    try testing.expectEqual(@as(u8, 0x42), list.items[0][0]);
    try testing.expectEqual(@as(u8, 2), orderedRemove(Key, &list, 1)[0]);
    try testing.expectEqual(@as(u8, 3), list.items[1][0]);
    // The two slots the removals vacated.
    for (list.items.ptr[40..42]) |k| try testing.expectEqual(@as(Key, @splat(0)), k);
    deinit(Key, gpa, &list);
    try testing.expectEqual(@as(usize, 0), check.dirty);
}
