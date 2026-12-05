//! The 50-file tree (`a/b/N.txt`, holding "N\n") that the `tree` step
//! and the copy tools of `zsmbw client` copy, and its comparison. Each
//! function returns why it failed, or null; errors are only for memory.

const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;

pub const file_count = 50;

fn why(arena: Allocator, call: []const u8, path: []const u8, err: anyerror) Allocator.Error!?[]const u8 {
    return try std.fmt.allocPrint(arena, "{s} {s}: {s}", .{ call, path, @errorName(err) });
}

/// Writes the tree into `dir`.
pub fn make(io: Io, arena: Allocator, dir: Dir) Allocator.Error!?[]const u8 {
    dir.createDirPath(io, "a/b") catch |e| return why(arena, "mkdir -p", "a/b", e);
    for (1..file_count + 1) |i| {
        const name = try std.fmt.allocPrint(arena, "a/b/{d}.txt", .{i});
        const data = try std.fmt.allocPrint(arena, "{d}\n", .{i});
        dir.writeFile(io, .{ .sub_path = name, .data = data }) catch |e| return why(arena, "write", name, e);
    }
    return null;
}

/// Copies `src` into `dst` file by file, as a walk of `src` finds them.
pub fn copy(io: Io, arena: Allocator, src: Dir, dst: Dir) Allocator.Error!?[]const u8 {
    var w = try src.walk(arena);
    defer w.deinit();
    while (w.next(io) catch |e| return why(arena, "walk", "src", e)) |entry| switch (entry.kind) {
        .directory => dst.createDir(io, entry.path, .default_dir) catch |e| return why(arena, "mkdir", entry.path, e),
        .file => {
            const data = src.readFileAlloc(io, entry.path, arena, .limited(64)) catch |e| return why(arena, "read", entry.path, e);
            dst.writeFile(io, .{ .sub_path = entry.path, .data = data }) catch |e| return why(arena, "write", entry.path, e);
        },
        else => return try std.fmt.allocPrint(arena, "walk src: {s} is a {s}", .{ entry.path, @tagName(entry.kind) }),
    };
    return null;
}

/// `dst` holds exactly the tree's 50 files, with `src`'s contents.
pub fn compare(io: Io, arena: Allocator, src: Dir, dst: Dir) Allocator.Error!?[]const u8 {
    var files: usize = 0;
    var w = try dst.walk(arena);
    defer w.deinit();
    while (w.next(io) catch |e| return why(arena, "walk", "the copy", e)) |entry| {
        if (entry.kind != .file) continue;
        files += 1;
        const want = src.readFileAlloc(io, entry.path, arena, .limited(64)) catch |e| return why(arena, "read the original of", entry.path, e);
        const got = dst.readFileAlloc(io, entry.path, arena, .limited(64)) catch |e| return why(arena, "read the copy of", entry.path, e);
        if (!std.mem.eql(u8, want, got))
            return try std.fmt.allocPrint(arena, "the copy of {s} holds {f}, not {f}", .{ entry.path, std.zig.fmtString(got), std.zig.fmtString(want) });
    }
    if (files != file_count) return try std.fmt.allocPrint(arena, "the copy holds {d} files, not {d}", .{ files, file_count });
    return null;
}
