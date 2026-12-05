//! Enforces AGENTS.md's layering: each component (a folder of src/) may
//! import only those its arrows reach. Run by `zig build test` from the
//! build root; it reads src/ as text, so a backward import fails here even
//! where the compiler would accept it.

const std = @import("std");
const Io = std.Io;

const Component = enum { main, cli, web, control, policy, store, smbd, shared };

/// The arrows, made transitive: main → cli → web, control, policy, smbd;
/// web → control, policy; policy → store → shared; control → store; smbd
/// (smb/) → shared only.
fn allowed(from: Component, to: Component) bool {
    if (from == to) return true;
    const reach: []const Component = switch (from) {
        .main => &.{ .cli, .web, .control, .policy, .store, .smbd, .shared },
        .cli => &.{ .web, .control, .policy, .store, .smbd, .shared },
        .web => &.{ .control, .policy, .store, .shared },
        .policy => &.{ .store, .shared },
        .control => &.{ .store, .shared },
        .store => &.{.shared},
        .smbd => &.{.shared},
        .shared => &.{},
    };
    return std.mem.indexOfScalar(Component, reach, to) != null;
}

/// The component of a path relative to src/; null for one outside it.
fn componentOf(path: []const u8) ?Component {
    if (std.mem.startsWith(u8, path, "../")) return null;
    const slash = std.mem.indexOfScalar(u8, path, '/') orelse {
        // The root files: main.zig is main; serve.zig and shutdown.zig sit
        // with the CLI; smbd.zig and smbd_c.zig are libsmbd's roots.
        if (std.mem.eql(u8, path, "main.zig")) return .main;
        if (std.mem.eql(u8, path, "smbd.zig") or std.mem.eql(u8, path, "smbd_c.zig")) return .smbd;
        return .cli;
    };
    const dir = path[0..slash];
    if (std.mem.eql(u8, dir, "smb")) return .smbd;
    return std.meta.stringToEnum(Component, dir);
}

const Violation = struct { file: []const u8, line: usize, import: []const u8 };

/// The first import in `text` (the file `rel`, relative to src/) that its
/// component may not make; the file imports nothing else of src/ wrongly.
fn check(gpa: std.mem.Allocator, rel: []const u8, text: []const u8) !?Violation {
    const from = componentOf(rel) orelse return error.UnknownComponent;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (lines.next()) |l| {
        n += 1;
        if (std.mem.startsWith(u8, std.mem.trimStart(u8, l, " \t"), "//")) continue;
        var rest = l;
        while (std.mem.indexOf(u8, rest, "@import(\"")) |i| {
            rest = rest[i + "@import(\"".len ..];
            const end = std.mem.indexOfScalar(u8, rest, '"') orelse break;
            const name = rest[0..end];
            rest = rest[end..];
            // Packages and modules (std, builtin, build_options).
            if (!std.mem.endsWith(u8, name, ".zig")) continue;
            const target = try std.fs.path.resolvePosix(gpa, &.{ std.fs.path.dirnamePosix(rel) orelse ".", name });
            defer gpa.free(target);
            const to = componentOf(target) orelse return .{ .file = rel, .line = n, .import = name };
            if (!allowed(from, to)) return .{ .file = rel, .line = n, .import = name };
        }
    }
    return null;
}

test "each component imports only what the layering allows" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var src = try Io.Dir.cwd().openDir(io, "src", .{ .iterate = true });
    defer src.close(io);
    var walker = try src.walk(gpa);
    defer walker.deinit();
    var files: usize = 0;
    var bad: usize = 0;
    while (try walker.next(io)) |e| {
        if (e.kind != .file or !std.mem.endsWith(u8, e.path, ".zig")) continue;
        files += 1;
        const text = try src.readFileAlloc(io, e.path, gpa, .limited(4 * 1024 * 1024));
        defer gpa.free(text);
        if (try check(gpa, e.path, text)) |v| {
            std.debug.print("layering: src/{s}:{d}: @import(\"{s}\") goes against AGENTS.md's dependency arrows\n", .{ v.file, v.line, v.import });
            bad += 1;
        }
    }
    try std.testing.expect(files > 0);
    try std.testing.expectEqual(@as(usize, 0), bad);
}

test "backward and outside imports are caught" {
    const gpa = std.testing.allocator;
    try std.testing.expect(try check(gpa, "store/types.zig", "const a = @import(\"../shared/wire.zig\");\n") == null);
    try std.testing.expect(try check(gpa, "store/types.zig", "const a = @import(\"../policy/auth.zig\");\n") != null);
    try std.testing.expect(try check(gpa, "smb/auth/ntlm.zig", "const a = @import(\"../../store/store.zig\");\n") != null);
    try std.testing.expect(try check(gpa, "smb/auth/ntlm.zig", "const a = @import(\"../../shared/wire.zig\");\n") == null);
    try std.testing.expect(try check(gpa, "web/server.zig", "const a = @import(\"../smb/server.zig\");\n") != null);
    try std.testing.expect(try check(gpa, "control/control.zig", "const a = @import(\"../policy/auth.zig\");\n") != null);
    try std.testing.expect(try check(gpa, "serve.zig", "const a = @import(\"smbd.zig\");\n") == null);
    try std.testing.expect(try check(gpa, "smbd.zig", "const a = @import(\"cli.zig\");\n") != null);
    try std.testing.expect(try check(gpa, "cli.zig", "const a = @import(\"../test/x.zig\");\n") != null);
    // A comment doesn't count.
    try std.testing.expect(try check(gpa, "store/types.zig", "// @import(\"../policy/auth.zig\")\n") == null);
}
