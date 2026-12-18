//! Fixes the relative links of the Markdown files copied into a release
//! archive, run by dist.sh:
//!
//!   zig run .github/distlinks.zig -- URL DIR REPO=ARCHIVE...
//!
//! Each REPO=ARCHIVE pair says the repository's file REPO was copied to
//! DIR/ARCHIVE. In each copied `.md` file, a link to a copied file points
//! at its copy; a link to anything else points at URL (the repository at
//! the release's tag, `.../blob/vX.Y.Z`) and its path there. Absolute
//! URLs and links within the page stay as they are.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const Copy = struct { repo: []const u8, archive: []const u8 };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 4) {
        std.debug.print("usage: distlinks URL DIR REPO=ARCHIVE...\n", .{});
        std.process.exit(2);
    }
    const url = args[1];
    var copies: std.ArrayList(Copy) = .empty;
    for (args[3..]) |a| {
        const eq = std.mem.indexOfScalar(u8, a, '=') orelse {
            std.debug.print("distlinks: {s}: expected REPO=ARCHIVE\n", .{a});
            std.process.exit(2);
        };
        try copies.append(arena, .{ .repo = a[0..eq], .archive = a[eq + 1 ..] });
    }
    var dir = try Io.Dir.cwd().openDir(init.io, args[2], .{});
    defer dir.close(init.io);
    for (copies.items) |c| {
        if (!std.mem.endsWith(u8, c.archive, ".md")) continue;
        const text = try dir.readFileAlloc(init.io, c.archive, arena, .limited(4 * 1024 * 1024));
        const out = try rewrite(arena, text, c, copies.items, url);
        try dir.writeFile(init.io, .{ .sub_path = c.archive, .data = out });
    }
}

/// `text` (the file `self` copied) with each relative link `](...)`
/// pointed at its copy or at `url`.
fn rewrite(gpa: Allocator, text: []const u8, self: Copy, copies: []const Copy, url: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, "](")) |at| {
        const start = at + 2;
        const end = std.mem.indexOfScalarPos(u8, text, start, ')') orelse break;
        try out.appendSlice(gpa, text[i..start]);
        const target = text[start..end];
        try out.appendSlice(gpa, try relink(gpa, target, self, copies, url) orelse target);
        i = end;
    }
    try out.appendSlice(gpa, text[i..]);
    return out.toOwnedSlice(gpa);
}

/// Where `target`, a link in `self`, goes in the archive; null to keep it.
fn relink(gpa: Allocator, target: []const u8, self: Copy, copies: []const Copy, url: []const u8) !?[]const u8 {
    if (target.len == 0 or target[0] == '#' or target[0] == '/') return null;
    if (std.mem.indexOf(u8, target, "://") != null or std.mem.startsWith(u8, target, "mailto:")) return null;
    if (std.mem.indexOfAny(u8, target, " <>\"") != null) return null;
    const hash = std.mem.indexOfScalar(u8, target, '#') orelse target.len;
    const repo = try resolve(gpa, dirname(self.repo), target[0..hash]) orelse return null;
    const frag = target[hash..];
    for (copies) |c| if (std.mem.eql(u8, c.repo, repo))
        return try std.mem.concat(gpa, u8, &.{ try relative(gpa, dirname(self.archive), c.archive), frag });
    return try std.mem.concat(gpa, u8, &.{ url, "/", repo, frag });
}

fn dirname(p: []const u8) []const u8 {
    return if (std.mem.lastIndexOfScalar(u8, p, '/')) |s| p[0..s] else "";
}

/// `dir`/`rel` with `.` and `..` resolved, keeping a trailing `/`; null
/// when it leaves the repository.
fn resolve(gpa: Allocator, dir: []const u8, rel: []const u8) !?[]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, dir, '/');
    while (it.next()) |p| try parts.append(gpa, p);
    var r = std.mem.tokenizeScalar(u8, rel, '/');
    while (r.next()) |p| {
        if (std.mem.eql(u8, p, ".")) continue;
        if (std.mem.eql(u8, p, "..")) {
            if (parts.items.len == 0) return null;
            _ = parts.pop();
        } else try parts.append(gpa, p);
    }
    const joined = try std.mem.join(gpa, "/", parts.items);
    if (joined.len == 0) return null;
    return if (std.mem.endsWith(u8, rel, "/")) try std.mem.concat(gpa, u8, &.{ joined, "/" }) else joined;
}

/// The path from directory `from` to `to`, both relative to one root.
fn relative(gpa: Allocator, from: []const u8, to: []const u8) ![]const u8 {
    var f = std.mem.tokenizeScalar(u8, from, '/');
    var t = std.mem.tokenizeScalar(u8, to, '/');
    var fp: std.ArrayList([]const u8) = .empty;
    var tp: std.ArrayList([]const u8) = .empty;
    while (f.next()) |p| try fp.append(gpa, p);
    while (t.next()) |p| try tp.append(gpa, p);
    var common: usize = 0;
    while (common < fp.items.len and common + 1 < tp.items.len and std.mem.eql(u8, fp.items[common], tp.items[common])) common += 1;
    var out: std.ArrayList(u8) = .empty;
    for (fp.items[common..]) |_| try out.appendSlice(gpa, "../");
    try out.appendSlice(gpa, try std.mem.join(gpa, "/", tp.items[common..]));
    return out.toOwnedSlice(gpa);
}

test "links go to the copy, or to the repository at the tag" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const url = "https://github.com/idiomatic/zsmbd/blob/v1.2.3";
    const server = [_]Copy{
        .{ .repo = "README.md", .archive = "README.md" },
        .{ .repo = "docs/reference.md", .archive = "docs/reference.md" },
        .{ .repo = "examples/zsmbd.conf", .archive = "examples/zsmbd.conf" },
    };
    try std.testing.expectEqualStrings(
        "[a](docs/reference.md#cli) [b](" ++ url ++ "/ARCHITECTURE.md) [c](https://x.org/y) [d](#top) [e](examples/zsmbd.conf)",
        try rewrite(a, "[a](docs/reference.md#cli) [b](ARCHITECTURE.md) [c](https://x.org/y) [d](#top) [e](examples/zsmbd.conf)", server[0], &server, url),
    );
    try std.testing.expectEqualStrings(
        "[r](../README.md) [s](" ++ url ++ "/SECURITY.md#secrets) [t](../examples/zsmbd.conf)",
        try rewrite(a, "[r](../README.md) [s](../SECURITY.md#secrets) [t](../examples/zsmbd.conf)", server[1], &server, url),
    );
    // The dev archive's README, copied up from src/smb/.
    const dev = [_]Copy{
        .{ .repo = "src/smb/README.md", .archive = "README.md" },
        .{ .repo = "include/smbd.h", .archive = "include/smbd.h" },
    };
    try std.testing.expectEqualStrings(
        "[h](include/smbd.h) [s](" ++ url ++ "/src/shared/) [b](" ++ url ++ "/build.zig) [x](../../../out)",
        try rewrite(a, "[h](../../include/smbd.h) [s](../shared/) [b](../../build.zig) [x](../../../out)", dev[0], &dev, url),
    );
}
