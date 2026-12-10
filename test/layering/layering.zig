//! Enforces ARCHITECTURE.md's module dependencies: each component (a folder of src/) may
//! import only those its arrows reach. Run by `zig build test` from the
//! build root; it reads src/ as text, so a backward import fails here even
//! where the compiler would accept it.
//!
//! It also holds docs/reference.md's Usage block to src/usage.txt, the
//! text `zsmbd help` prints, so the documented synopsis can't drift.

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

/// The modules src/ may import by name; any other name (a module added
/// in build.zig) would hide what it reaches, so it is refused.
const named_modules = [_][]const u8{ "std", "builtin", "build_options" };

/// The first import in `text` (the file `rel`, relative to src/) that its
/// component may not make; the file imports nothing else of src/ wrongly.
/// Imports are found by Zig's own tokenizer, so comments and strings
/// don't count, and each path is decoded (`\x2f` is `/`) before it is
/// judged. ARENA holds the violation's text.
fn check(arena: std.mem.Allocator, rel: []const u8, text: []const u8) !?Violation {
    const from = componentOf(rel) orelse return error.UnknownComponent;
    const source = try arena.dupeSentinel(u8, text, 0);
    var tokens: std.zig.Tokenizer = .init(source);
    while (true) {
        const t = tokens.next();
        if (t.tag == .eof) return null;
        if (t.tag != .builtin or !std.mem.eql(u8, source[t.loc.start..t.loc.end], "@import")) continue;
        const line = 1 + std.mem.count(u8, source[0..t.loc.start], "\n");
        const paren = tokens.next();
        const lit = tokens.next();
        if (paren.tag != .l_paren or lit.tag != .string_literal)
            return .{ .file = rel, .line = line, .import = "(not a string literal)" };
        const raw = source[lit.loc.start..lit.loc.end];
        const name = std.zig.string_literal.parseAlloc(arena, raw) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .file = rel, .line = line, .import = raw },
        };
        if (!std.mem.endsWith(u8, name, ".zig")) {
            for (named_modules) |m| {
                if (std.mem.eql(u8, name, m)) break;
            } else return .{ .file = rel, .line = line, .import = name };
            continue;
        }
        const target = try std.fs.path.resolvePosix(arena, &.{ std.fs.path.dirnamePosix(rel) orelse ".", name });
        const to = componentOf(target) orelse return .{ .file = rel, .line = line, .import = name };
        if (!allowed(from, to)) return .{ .file = rel, .line = line, .import = name };
    }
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
        // A link would let one component's path reach another's files,
        // past the arrows below, and the walk doesn't follow it.
        if (e.kind == .sym_link) {
            std.debug.print("layering: src/{s} is a symbolic link; none may be under src/\n", .{e.path});
            bad += 1;
            continue;
        }
        if (e.kind != .file or !std.mem.endsWith(u8, e.path, ".zig")) continue;
        files += 1;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const text = try src.readFileAlloc(io, e.path, arena_state.allocator(), .limited(4 * 1024 * 1024));
        if (try check(arena_state.allocator(), e.path, text)) |v| {
            std.debug.print("layering: src/{s}:{d}: @import(\"{f}\") goes against ARCHITECTURE.md's dependency arrows\n", .{ v.file, v.line, std.zig.fmtString(v.import) });
            bad += 1;
        }
    }
    try std.testing.expect(files > 0);
    try std.testing.expectEqual(@as(usize, 0), bad);
}

test "backward and outside imports are caught" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();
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
    try std.testing.expect(try check(gpa, "store/types.zig", "const s = \"@import(\\\"../policy/auth.zig\\\")\";\n") == null);
    // Escapes are decoded before the path is judged.
    const escaped = (try check(gpa, "smb/conn.zig", "const a = @import(\"..\\x2fstore/store.zig\");\n")).?;
    try std.testing.expectEqualStrings("../store/store.zig", escaped.import);
    try std.testing.expect(try check(gpa, "smb/conn.zig", "const a = @import(\"..\\x2fshared/wire.zig\");\n") == null);
    // Named modules: only the allow-list.
    try std.testing.expect(try check(gpa, "smb/conn.zig", "const a = @import(\"std\");\nconst b = @import(\"builtin\");\n") == null);
    const named = (try check(gpa, "smb/conn.zig", "const a = @import(\"std\");\n\nconst b = @import(\"store\");\n")).?;
    try std.testing.expectEqual(@as(usize, 3), named.line);
    try std.testing.expectEqualStrings("store", named.import);
}

/// The fenced block under `heading` in `doc`, without its fences.
fn fencedBlock(doc: []const u8, heading: []const u8) ?[]const u8 {
    const h = std.mem.indexOf(u8, doc, heading) orelse return null;
    const open = std.mem.indexOfPos(u8, doc, h, "\n```\n") orelse return null;
    const start = open + "\n```\n".len;
    const close = std.mem.indexOfPos(u8, doc, start, "```\n") orelse return null;
    return doc[start..close];
}

test "docs/reference.md's Usage block is help's text" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const cwd = Io.Dir.cwd();
    const usage = try cwd.readFileAlloc(io, "src/usage.txt", gpa, .limited(64 * 1024));
    defer gpa.free(usage);
    const doc = try cwd.readFileAlloc(io, "docs/reference.md", gpa, .limited(1024 * 1024));
    defer gpa.free(doc);
    const block = fencedBlock(doc, "\n## Usage\n") orelse {
        std.debug.print("layering: docs/reference.md has no fenced block under ## Usage\n", .{});
        return error.TestUnexpectedResult;
    };
    if (!std.mem.eql(u8, block, usage)) {
        std.debug.print("layering: docs/reference.md's Usage block differs from src/usage.txt (help's text); copy one to the other\n", .{});
        return error.TestUnexpectedResult;
    }
}

test "fencedBlock takes the first block after its heading" {
    const doc = "# x\n\n## Usage\n\ntext\n```\na\n  b\n```\n\n```\nc\n```\n";
    try std.testing.expectEqualStrings("a\n  b\n", fencedBlock(doc, "\n## Usage\n").?);
    try std.testing.expect(fencedBlock(doc, "\n## Other\n") == null);
}
