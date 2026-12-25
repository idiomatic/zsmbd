//! Enforces ARCHITECTURE.md's module dependencies: each component (a folder of src/) may
//! import only those its arrows reach. Run by `zig build test` from the
//! build root; it reads src/ as text, so a backward import fails here even
//! where the compiler would accept it.
//!
//! It also holds the docs to the code, so they can't drift:
//! docs/reference.md's Usage block to src/usage.txt, `zsmbd help`'s text;
//! README.md's tables and the reference's limits to the values the source
//! declares; ARCHITECTURE.md's source layout to src/; SECURITY.md to the
//! fuzz tests; and every Markdown file's code blocks and relative links.

const std = @import("std");
const Io = std.Io;

const Component = enum { main, cli, web, control, policy, store, smbd, shared, bench };

/// The arrows, made transitive: main → cli → web, control, policy, smbd,
/// bench; web → control, policy; policy → store → shared; control →
/// store; smbd (smb/) → shared only; bench → nothing (zsmbw builds it
/// alone).
fn allowed(from: Component, to: Component) bool {
    if (from == to) return true;
    const reach: []const Component = switch (from) {
        .main => &.{ .cli, .web, .control, .policy, .store, .smbd, .shared, .bench },
        .cli => &.{ .web, .control, .policy, .store, .smbd, .shared, .bench },
        .web => &.{ .control, .policy, .store, .shared },
        .policy => &.{ .store, .shared },
        .control => &.{ .store, .shared },
        .store => &.{.shared},
        .smbd => &.{.shared},
        .shared, .bench => &.{},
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
    try std.testing.expect(try check(gpa, "bench/root.zig", "const a = @import(\"../shared/wire.zig\");\n") != null);
    try std.testing.expect(try check(gpa, "cli.zig", "const a = @import(\"bench/root.zig\");\n") == null);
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

test "help's text is at most 78 columns wide" {
    // docs/reference.md, Usage.
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const usage = try Io.Dir.cwd().readFileAlloc(io, "src/usage.txt", gpa, .limited(64 * 1024));
    defer gpa.free(usage);
    var it = std.mem.splitScalar(u8, usage, '\n');
    var n: usize = 0;
    while (it.next()) |l| {
        n += 1;
        const width = try std.unicode.utf8CountCodepoints(l);
        if (width > 78) {
            std.debug.print("layering: src/usage.txt:{d} is {d} columns; help's text is at most 78\n", .{ n, width });
            return error.TestUnexpectedResult;
        }
    }
}

test "fencedBlock takes the first block after its heading" {
    const doc = "# x\n\n## Usage\n\ntext\n```\na\n  b\n```\n\n```\nc\n```\n";
    try std.testing.expectEqualStrings("a\n  b\n", fencedBlock(doc, "\n## Usage\n").?);
    try std.testing.expect(fencedBlock(doc, "\n## Other\n") == null);
}

// ------------------------------------------------- README's checked tables

/// The value of the declaration `const NAME = VALUE;` (or a field default
/// `NAME: T = VALUE,`) in `src`, as written; null when there's none.
fn declared(src: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, src, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " ");
        const rest = if (std.mem.startsWith(u8, line, "pub const ")) line["pub const ".len..] else if (std.mem.startsWith(u8, line, "const ")) line["const ".len..] else line;
        if (!std.mem.startsWith(u8, rest, name)) continue;
        const after = rest[name.len..];
        if (after.len == 0 or (after[0] != ' ' and after[0] != ':')) continue;
        const eq = std.mem.indexOf(u8, after, "= ") orelse continue;
        const end = std.mem.lastIndexOfAny(u8, after, ";,") orelse continue;
        return std.mem.trim(u8, after[eq + 2 .. end], " ");
    }
    return null;
}

/// An integer as written in Zig (`16_384`, `16 * 1024`, `.fromMilliseconds(500)`).
fn number(text: []const u8) !u64 {
    var t = text;
    if (std.mem.indexOfScalar(u8, t, '(')) |open| t = t[open + 1 .. std.mem.lastIndexOfScalar(u8, t, ')') orelse return error.NotANumber];
    var product: u64 = 1;
    var it = std.mem.splitScalar(u8, t, '*');
    while (it.next()) |f| {
        var digits: [32]u8 = undefined;
        var n: usize = 0;
        for (std.mem.trim(u8, f, " ")) |ch| if (ch != '_') {
            if (n == digits.len) return error.NotANumber;
            digits[n] = ch;
            n += 1;
        };
        product *= std.fmt.parseInt(u64, digits[0..n], 10) catch return error.NotANumber;
    }
    return product;
}

/// `n` as the README writes it: thousands separated by commas.
fn grouped(buf: []u8, n: u64) ![]const u8 {
    var plain: [24]u8 = undefined;
    const s = try std.fmt.bufPrint(&plain, "{d}", .{n});
    var w: std.Io.Writer = .fixed(buf);
    for (s, 0..) |ch, i| {
        if (i > 0 and (s.len - i) % 3 == 0) try w.writeByte(',');
        try w.writeByte(ch);
    }
    return w.buffered();
}

/// The README's table row whose first cell is `first`.
fn row(readme: []const u8, first: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, readme, '\n');
    while (it.next()) |l| {
        if (!std.mem.startsWith(u8, l, "| ")) continue;
        const cell = std.mem.trim(u8, l[2 .. std.mem.indexOfScalarPos(u8, l, 2, '|') orelse continue], " ");
        if (std.mem.eql(u8, cell, first)) return l;
    }
    return null;
}

fn expectIn(readme_row: ?[]const u8, what: []const u8, want: []const u8) !void {
    const r = readme_row orelse {
        std.debug.print("layering: README.md has no row for {s}\n", .{what});
        return error.TestUnexpectedResult;
    };
    if (std.mem.indexOf(u8, r, want) == null) {
        std.debug.print("layering: README.md's row for {s} lacks {s}, as the code has it: {s}\n", .{ what, want, r });
        return error.TestUnexpectedResult;
    }
}

const ReadSource = struct {
    arena: std.mem.Allocator,
    fn get(r: ReadSource, path: []const u8) ![]const u8 {
        return Io.Dir.cwd().readFileAlloc(std.testing.io, path, r.arena, .limited(4 * 1024 * 1024));
    }
};

test "README's settings table is policy's list of settings and defaults" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const src: ReadSource = .{ .arena = arena_state.allocator() };
    const readme = try src.get("README.md");
    const auth = try src.get("src/policy/auth.zig");
    // Each `.{ .key = "K", ..., .default = D, ... }` line of `settings`.
    var keys: usize = 0;
    var it = std.mem.splitScalar(u8, auth, '\n');
    while (it.next()) |l| {
        const k = std.mem.indexOf(u8, l, ".key = \"") orelse continue;
        const d = std.mem.indexOf(u8, l, ".default = ") orelse continue;
        const key = l[k + 8 ..][0..std.mem.indexOfScalar(u8, l[k + 8 ..], '"').?];
        const raw = l[d + 11 ..][0..std.mem.indexOfScalar(u8, l[d + 11 ..], ',').?];
        // A literal, or `yes` or `no`, auth.zig's names for them.
        const default = if (raw[0] == '"') raw[1 .. raw.len - 1] else raw;
        keys += 1;
        var cell: [80]u8 = undefined;
        const r = row(readme, try std.fmt.bufPrint(&cell, "`{s}`", .{key}));
        // An empty default is worked out (the host's name), and described.
        try expectIn(r, key, if (default.len == 0) "" else try std.fmt.bufPrint(cell[40..], "`{s}`", .{default}));
    }
    try std.testing.expectEqual(@as(usize, 4), keys);
}

test "README's limits table is the code's limits" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const src: ReadSource = .{ .arena = arena_state.allocator() };
    const readme = try src.get("README.md");
    const server = try src.get("src/smb/server.zig");
    const files = try src.get("src/smb/files.zig");
    const web = try src.get("src/web/server.zig");
    var b: [4][32]u8 = undefined;
    const value = struct {
        fn of(text: []const u8, name: []const u8) !u64 {
            return number(declared(text, name) orelse {
                std.debug.print("layering: no declaration of {s}\n", .{name});
                return error.TestUnexpectedResult;
            });
        }
    }.of;
    const conns = row(readme, "Connections");
    try expectIn(conns, "connections per host", try std.fmt.bufPrint(&b[0], "{s} per host", .{try grouped(&b[1], try value(server, "max_host_connections"))}));
    try expectIn(conns, "connections in all", try std.fmt.bufPrint(&b[2], "| {s} |", .{try grouped(&b[3], try value(server, "max_connections"))}));
    try expectIn(row(readme, "Failed sign-ins"), "the logon delay", try std.fmt.bufPrint(&b[0], "{d} ms", .{try value(server, "logon_delay")}));
    try expectIn(row(readme, "Open files and folders"), "opens per connection", try std.fmt.bufPrint(&b[0], "({d} to {s})", .{ try value(files, "min_files"), try grouped(&b[1], try value(files, "max_files")) }));
    const console = row(readme, "Web console connections");
    try expectIn(console, "console connections per host", try std.fmt.bufPrint(&b[0], "{d} per host", .{try value(web, "max_host_conns")}));
    try expectIn(console, "console connections in all", try std.fmt.bufPrint(&b[0], "| {d} |", .{try value(web, "max_conns")}));
    // And the deadlines in the notes below it.
    try expectIn(readme, "the sign-in deadline", try std.fmt.bufPrint(&b[0], "within {d}\n  seconds", .{try value(server, "default_timeout")}));
    try expectIn(readme, "the frame rate", try std.fmt.bufPrint(&b[0], "{d} KiB/s", .{try value(server, "min_frame_rate") / 1024}));
}

test "declared and number read what Zig writes" {
    const src = "pub const a = 16_384;\nconst b = 16 * 1024;\n    c: Io.Duration = .fromMilliseconds(500),\nconst ab = 1;\n";
    try std.testing.expectEqual(@as(u64, 16384), try number(declared(src, "a").?));
    try std.testing.expectEqual(@as(u64, 16384), try number(declared(src, "b").?));
    try std.testing.expectEqual(@as(u64, 500), try number(declared(src, "c").?));
    try std.testing.expectEqual(null, declared(src, "d"));
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("1,024", try grouped(&buf, 1024));
    try std.testing.expectEqualStrings("16", try grouped(&buf, 16));
}

// ------------------------------------------------ the reference's limits

/// One limit as docs/reference.md states it: in the bullet led by `term`
/// under `section`, the text `before`, the value of `name` in `file`
/// divided by `unit`, then `after`.
const Stated = struct {
    section: []const u8,
    term: []const u8,
    before: []const u8,
    file: []const u8,
    name: []const u8,
    unit: u64 = 1,
    after: []const u8 = "",
};

const KiB = 1024;
const MiB = 1024 * 1024;

const stated = [_]Stated{
    .{ .section = "Resource limits", .term = "Connections", .before = "at most ", .file = "src/smb/server.zig", .name = "max_connections", .after = "," },
    .{ .section = "Resource limits", .term = "Connections", .before = "and ", .file = "src/smb/server.zig", .name = "max_host_connections", .after = " per IPv4" },
    .{ .section = "Resource limits", .term = "Connections", .before = "within ", .file = "src/smb/server.zig", .name = "default_timeout", .after = " s of accept" },
    .{ .section = "Resource limits", .term = "Opens", .before = "(", .file = "src/smb/files.zig", .name = "min_files", .after = " to " },
    .{ .section = "Resource limits", .term = "Opens", .before = " to ", .file = "src/smb/files.zig", .name = "max_files", .after = ")" },
    .{ .section = "Resource limits", .term = "Opens", .before = "; ", .file = "src/smb/files.zig", .name = "max_pipes", .after = " pipe opens" },
    .{ .section = "Resource limits", .term = "Opens", .before = "connection and ", .file = "src/smb/server.zig", .name = "descriptor_reserve", .after = " more" },
    .{ .section = "Resource limits", .term = "Limit", .before = "wildcard of up to ", .file = "src/smb/vfs.zig", .name = "max_match_len", .after = " bytes" },
    .{ .section = "Resource limits", .term = "Requests", .before = "", .file = "src/smb/files.zig", .name = "max_lock_elements", .after = " lock elements" },
    .{ .section = "Resource limits", .term = "Requests", .before = ", ", .file = "src/smb/files.zig", .name = "max_open_locks", .after = " locks per open" },
    .{ .section = "Resource limits", .term = "Requests", .before = "and ", .file = "src/smb/files.zig", .name = "max_node_locks", .after = " per file" },
    .{ .section = "Resource limits", .term = "Requests", .before = "at most ", .file = "src/smb/files.zig", .name = "max_chunks", .after = " chunks" },
    .{ .section = "Resource limits", .term = "Requests", .before = "chunks of ", .file = "src/smb/files.zig", .name = "max_chunk_size", .unit = MiB, .after = " MiB" },
    .{ .section = "Resource limits", .term = "Requests", .before = ", ", .file = "src/smb/files.zig", .name = "max_copy_total", .unit = MiB, .after = " MiB in all" },
    .{ .section = "Resource limits", .term = "Requests", .before = "rows at most ", .file = "src/smb/server.zig", .name = "max_activity_rows", .unit = KiB, .after = " KiB" },
    .{ .section = "Resource limits", .term = "Sessions, trees, and notifies", .before = "", .file = "src/smb/handshake.zig", .name = "max_sessions", .after = " sessions" },
    .{ .section = "Resource limits", .term = "Sessions, trees, and notifies", .before = ", ", .file = "src/smb/handshake.zig", .name = "max_trees", .after = " trees per session" },
    .{ .section = "Resource limits", .term = "Sessions, trees, and notifies", .before = "and ", .file = "src/smb/conn.zig", .name = "max_notifies", .after = " pending" },
    .{ .section = "Protocol", .term = "Lease keys", .before = "at most ", .file = "src/smb/files.zig", .name = "max_node_leases", .after = " leases on one file" },
    .{ .section = "Protocol", .term = "Lease breaks", .before = "no memory, or ", .file = "src/smb/conn.zig", .name = "max_breaks", .after = " already" },
    .{ .section = "Resource limits", .term = "Frames", .before = "within ", .file = "src/smb/server.zig", .name = "default_timeout", .after = " s plus" },
    .{ .section = "Resource limits", .term = "Frames", .before = "at ", .file = "src/smb/server.zig", .name = "min_frame_rate", .unit = KiB, .after = " KiB/s" },
    .{ .section = "Resource limits", .term = "Logons", .before = "one per ", .file = "src/smb/server.zig", .name = "logon_delay", .after = " ms per host" },
    .{ .section = "Resource limits", .term = "Write watchdog", .before = "over ", .file = "src/shared/timed.zig", .name = "max_unwatched_write", .unit = KiB, .after = " KiB" },
    .{ .section = "Files", .term = "Confinement", .before = "at most ", .file = "src/smb/vfs.zig", .name = "max_links", .after = ", by zsmbd" },
    .{ .section = "Files", .term = "Races", .before = "(up to ", .file = "src/smb/files.zig", .name = "max_rename_walks", .after = " times" },
    .{ .section = "Files", .term = "Held roots", .before = "at most ", .file = "src/smb/server.zig", .name = "max_roots_per_path", .after = " per root path" },
    .{ .section = "Store", .term = "Storage", .before = "at most ", .file = "src/main.zig", .name = "max_stdin", .unit = MiB, .after = " MiB" },
    .{ .section = "Store", .term = "Config file", .before = "At most ", .file = "src/store/textfile.zig", .name = "max_file", .unit = MiB, .after = " MiB" },
    .{ .section = "Store", .term = "Name rules", .before = "user name is 1 to ", .file = "src/store/names.zig", .name = "max_user_name", .after = " bytes" },
    .{ .section = "Store", .term = "Name rules", .before = "share name is 1 to ", .file = "src/store/names.zig", .name = "max_share_name", .after = " bytes" },
    .{ .section = "Store", .term = "Name rules", .before = "comment is at most ", .file = "src/store/names.zig", .name = "max_comment", .after = " bytes" },
    .{ .section = "Store", .term = "Setting values", .before = "at most ", .file = "src/store/names.zig", .name = "max_setting", .after = " bytes" },
    .{ .section = "Store", .term = "Setting values", .before = "(`server_name` ", .file = "src/store/names.zig", .name = "max_server_name", .after = ")" },
    .{ .section = "Store", .term = "Writes", .before = "or past ", .file = "src/store/textfile.zig", .name = "max_links", .after = " is refused" },
    .{ .section = "CLI", .term = "user", .before = "at most ", .file = "src/cli.zig", .name = "max_password", .after = " bytes" },
    .{ .section = "bench", .term = "Bounds", .before = "`--mib` 1 to ", .file = "src/bench/root.zig", .name = "max_mib", .after = ";" },
    .{ .section = "bench", .term = "Bounds", .before = "`--block` 4 to ", .file = "src/bench/root.zig", .name = "max_block_kib", .after = " KiB;" },
    .{ .section = "bench", .term = "Bounds", .before = "`--files` 1 to ", .file = "src/bench/root.zig", .name = "max_files", .after = ";" },
    .{ .section = "bench", .term = "Untrusted facts", .before = "at most ", .file = "src/bench/root.zig", .name = "max_info", .after = " bytes and " },
    .{ .section = "bench", .term = "Untrusted facts", .before = "and ", .file = "src/bench/root.zig", .name = "max_info_lines", .after = " lines of it" },
    .{ .section = "bench", .term = "Untrusted facts", .before = "NAME is at most ", .file = "src/bench/root.zig", .name = "max_name", .after = " lowercase" },
    .{ .section = "bench", .term = "Measurements", .before = "small files being ", .file = "src/bench/root.zig", .name = "small_size", .unit = KiB, .after = " KiB" },
    .{ .section = "bench", .term = "Measurements", .before = "from ", .file = "src/bench/root.zig", .name = "latency_ops", .after = " stats of one file" },
    .{ .section = "Control socket", .term = "Where", .before = "over ", .file = "src/control/control.zig", .name = "max_path", .after = " bytes" },
    .{ .section = "Control socket", .term = "Requests", .before = "at most ", .file = "src/control/control.zig", .name = "max_line", .after = " bytes" },
    .{ .section = "Control socket", .term = "Requests", .before = "NAME 1 to ", .file = "src/control/control.zig", .name = "max_name", .after = " bytes" },
    .{ .section = "Control socket", .term = "Requests", .before = "after ", .file = "src/control/control.zig", .name = "timeout", .after = " s at both ends" },
    .{ .section = "Control socket", .term = "Replies", .before = "at most ", .file = "src/control/control.zig", .name = "max_list", .unit = MiB, .after = " MiB" },
    .{ .section = "Web console", .term = "Routes", .before = "at most ", .file = "src/web/server.zig", .name = "max_body", .unit = KiB, .after = " KiB" },
    .{ .section = "Web console", .term = "Limits", .before = "", .file = "src/web/server.zig", .name = "request_timeout", .after = " s for each request" },
    .{ .section = "Web console", .term = "Limits", .before = "at most ", .file = "src/web/server.zig", .name = "max_conns", .after = " console connections" },
    .{ .section = "Web console", .term = "Limits", .before = ", ", .file = "src/web/server.zig", .name = "max_host_conns", .after = " per host" },
    .{ .section = "Web console", .term = "Sign-in", .before = "random ", .file = "src/web/server.zig", .name = "token_bytes", .after = "-byte token" },
    .{ .section = "Web console", .term = "Sign-in", .before = "lasts ", .file = "src/web/server.zig", .name = "session_ttl_ms", .unit = 60 * 60 * 1000, .after = " hours" },
};

/// The bullet led by `**term:**` under `## section` of `doc`.
fn bullet(doc: []const u8, section: []const u8, term: []const u8, buf: []u8) ?[]const u8 {
    return bulletFrom(doc, section, term, 0, buf);
}

/// The first such bullet starting at or after `from`.
fn bulletFrom(doc: []const u8, section: []const u8, term: []const u8, from: usize, buf: []u8) ?[]const u8 {
    const head = std.fmt.bufPrint(buf, "\n## {s}\n", .{section}) catch return null;
    const start = std.mem.indexOf(u8, doc, head) orelse return null;
    const end = std.mem.indexOfPos(u8, doc, start + head.len, "\n## ") orelse doc.len;
    const lead = std.fmt.bufPrint(buf, "\n* **{s}:**", .{term}) catch return null;
    const at = std.mem.indexOfPos(u8, doc[0..end], @max(start, from), lead) orelse return null;
    const stop = std.mem.indexOfScalarPos(u8, doc, at + 1, '\n') orelse doc.len;
    return doc[at + 1 .. stop];
}

/// Whether `want` is in a bullet led by `**term:**` under `## section`
/// (several share a term, as `Limit:` lines do).
const Stating = enum { states, no_bullet, differs };

fn statedIn(doc: []const u8, section: []const u8, term: []const u8, want: []const u8, buf: []u8) Stating {
    var from: usize = 0;
    var any = false;
    while (bulletFrom(doc, section, term, from, buf)) |b| {
        any = true;
        if (std.mem.indexOf(u8, b, want) != null) return .states;
        from = @intFromPtr(b.ptr) - @intFromPtr(doc.ptr) + b.len;
    }
    return if (any) .differs else .no_bullet;
}

test "docs/reference.md's limits are the values the source declares" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const src: ReadSource = .{ .arena = arena_state.allocator() };
    const doc = try src.get("docs/reference.md");
    var bad: usize = 0;
    for (stated) |s| {
        const text = try src.get(s.file);
        const raw = declared(text, s.name) orelse {
            std.debug.print("layering: {s} declares no {s}\n", .{ s.file, s.name });
            bad += 1;
            continue;
        };
        const v = try number(raw);
        if (v % s.unit != 0) {
            std.debug.print("layering: {s}'s {s} ({d}) isn't whole in the reference's unit\n", .{ s.file, s.name, v });
            bad += 1;
            continue;
        }
        var nb: [32]u8 = undefined;
        var wb: [128]u8 = undefined;
        var hb: [128]u8 = undefined;
        const want = try std.fmt.bufPrint(&wb, "{s}{s}{s}", .{ s.before, try grouped(&nb, v / s.unit), s.after });
        switch (statedIn(doc, s.section, s.term, want, &hb)) {
            .states => {},
            .no_bullet => {
                std.debug.print("layering: docs/reference.md has no {s} bullet under {s}\n", .{ s.term, s.section });
                bad += 1;
            },
            .differs => {
                std.debug.print("layering: docs/reference.md, {s}, {s}: expected \"{s}\" ({s} in {s})\n", .{ s.section, s.term, want, s.name, s.file });
                bad += 1;
            },
        }
    }
    try std.testing.expectEqual(@as(usize, 0), bad);
}

// ------------------------------------------- the control socket, the example

test "docs/reference.md's control requests are the ones control.zig parses" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const src: ReadSource = .{ .arena = arena_state.allocator() };
    const doc = try src.get("docs/reference.md");
    const control = try src.get("src/control/control.zig");
    var hb: [128]u8 = undefined;
    const requests = bullet(doc, "Control socket", "Requests", &hb) orelse return error.TestUnexpectedResult;
    // `List`'s members, each a `list X` request.
    const decl = declared(control, "List") orelse return error.TestUnexpectedResult;
    const open = std.mem.indexOfScalar(u8, decl, '{').?;
    var lists: usize = 0;
    var it = std.mem.tokenizeAny(u8, decl[open + 1 .. std.mem.lastIndexOfScalar(u8, decl, '}').?], ", ");
    var wb: [64]u8 = undefined;
    while (it.next()) |m| : (lists += 1) {
        const want = try std.fmt.bufPrint(&wb, "`list {s}`", .{m});
        if (std.mem.indexOf(u8, requests, want) == null) {
            std.debug.print("layering: docs/reference.md's control Requests lack {s}\n", .{want});
            return error.TestUnexpectedResult;
        }
    }
    // As many as the reference names, and the other requests.
    try std.testing.expectEqual(lists, std.mem.count(u8, requests, "`list "));
    for ([_][]const u8{ "`share NAME`", "`user NAME`", "`settings`", "`kick ID`" }) |r|
        try std.testing.expect(std.mem.indexOf(u8, requests, r) != null);
    const union_at = std.mem.indexOf(u8, control, "pub const Request = union(enum) {").?;
    const body = control[union_at..std.mem.indexOfPos(u8, control, union_at, "};").?];
    try std.testing.expectEqual(@as(usize, 5), std.mem.count(u8, body, ",\n"));
}

test "examples/zsmbd.conf loads, and its hashes are of the passwords it names" {
    const zsmbd = @import("zsmbd").docs_check;
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const src: ReadSource = .{ .arena = arena_state.allocator() };
    const text = try src.get("examples/zsmbd.conf");
    const conf = try zsmbd.textconf.Conf.fromText(gpa, "examples/zsmbd.conf", text, null);
    defer conf.close();
    // Its comment's table: `#   NAME  PASSWORD`, or `no password`.
    var named: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| {
        if (!std.mem.startsWith(u8, l, "#   ")) continue;
        var f = std.mem.tokenizeScalar(u8, l[1..], ' ');
        const name = f.next() orelse continue;
        const pw = f.rest();
        const stored = try conf.ntHash(name);
        if (std.mem.eql(u8, pw, "no password")) {
            try std.testing.expectEqual(null, stored);
        } else {
            const want = try zsmbd.crypto.ntHash(gpa, pw);
            if (stored == null or !std.mem.eql(u8, &stored.?, &want)) {
                std.debug.print("layering: examples/zsmbd.conf's hash for {s} isn't of {s}\n", .{ name, pw });
                return error.TestUnexpectedResult;
            }
        }
        named += 1;
    }
    try std.testing.expect(named >= 2);
}

// ------------------------------------------------ Markdown, layout, fuzzing

/// Directories the Markdown walk skips: build output, local files, and
/// hidden ones but CI's.
fn skipped(name: []const u8) bool {
    if (std.mem.eql(u8, name, ".github")) return false;
    if (name.len > 0 and name[0] == '.') return true;
    if (std.mem.endsWith(u8, name, ".egress")) return true;
    for ([_][]const u8{ "zig-out", "var", "local" }) |n| if (std.mem.eql(u8, name, n)) return true;
    return false;
}

/// `line` without its inline code spans, so links shown as code aren't
/// taken for links.
fn withoutCode(buf: []u8, line: []const u8) []const u8 {
    var n: usize = 0;
    var in_code = false;
    for (line) |ch| {
        if (ch == '`') {
            in_code = !in_code;
            continue;
        }
        if (!in_code and n < buf.len) {
            buf[n] = ch;
            n += 1;
        }
    }
    return buf[0..n];
}

/// The file a relative link names, from the directory `dir` of the
/// document: its anchor and a `:LINE` suffix dropped; null for links that
/// leave the repository's files (a URL, an anchor in the same document).
fn linkTarget(buf: []u8, dir: []const u8, target: []const u8) ?[]const u8 {
    if (target.len == 0 or target[0] == '#') return null;
    if (std.mem.indexOf(u8, target, "://") != null or std.mem.startsWith(u8, target, "mailto:")) return null;
    var t = target[0 .. std.mem.indexOfScalar(u8, target, '#') orelse target.len];
    if (std.mem.lastIndexOfScalar(u8, t, ':')) |colon| {
        const digits = t[colon + 1 ..];
        if (digits.len > 0) for (digits) |ch| {
            if (!std.ascii.isDigit(ch)) break;
        } else {
            t = t[0..colon];
        };
    }
    if (dir.len == 0) return t;
    return std.fmt.bufPrint(buf, "{s}/{s}", .{ dir, t }) catch null;
}

/// Problems in Markdown document `rel` (`text`): relative links, outside
/// code blocks, to missing files.
fn checkMarkdown(io: Io, rel: []const u8, text: []const u8) usize {
    const dir = std.fs.path.dirname(rel) orelse "";
    var bad: usize = 0;
    var in_block = false;
    var it = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (it.next()) |line| {
        n += 1;
        if (std.mem.startsWith(u8, std.mem.trimStart(u8, line, " "), "```")) {
            in_block = !in_block;
            continue;
        }
        if (in_block) continue;
        var lb: [4096]u8 = undefined;
        const plain = withoutCode(&lb, line);
        var at: usize = 0;
        while (std.mem.indexOfPos(u8, plain, at, "](")) |open| {
            const start = open + 2;
            const close = std.mem.indexOfScalarPos(u8, plain, start, ')') orelse break;
            at = close;
            var pb: [1024]u8 = undefined;
            const path = linkTarget(&pb, dir, plain[start..close]) orelse continue;
            Io.Dir.cwd().access(io, path, .{}) catch {
                std.debug.print("layering: {s}:{d}: the link to {s} leads to no file\n", .{ rel, n, plain[start..close] });
                bad += 1;
            };
        }
    }
    return bad;
}

test "Markdown's relative links lead to files" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var root = try Io.Dir.cwd().openDir(io, ".", .{ .iterate = true });
    defer root.close(io);
    var walker = try root.walkSelectively(gpa);
    defer walker.deinit();
    var docs: usize = 0;
    var bad: usize = 0;
    while (try walker.next(io)) |e| {
        if (e.kind == .directory) {
            if (!skipped(e.basename)) try walker.enter(io, e);
            continue;
        }
        if (e.kind != .file or !std.mem.endsWith(u8, e.path, ".md")) continue;
        docs += 1;
        const text = try root.readFileAlloc(io, e.path, gpa, .limited(4 * 1024 * 1024));
        defer gpa.free(text);
        bad += checkMarkdown(io, e.path, text);
    }
    try std.testing.expect(docs > 10);
    try std.testing.expectEqual(@as(usize, 0), bad);
}

test "linkTarget drops anchors and line numbers, and skips URLs" {
    var b: [64]u8 = undefined;
    try std.testing.expectEqualStrings("docs/a.md", linkTarget(&b, "docs", "a.md#x").?);
    try std.testing.expectEqualStrings("src/cli.zig", linkTarget(&b, "", "src/cli.zig:333").?);
    try std.testing.expectEqualStrings("a:b", linkTarget(&b, "", "a:b").?);
    try std.testing.expect(linkTarget(&b, "", "https://example.com/a") == null);
    try std.testing.expect(linkTarget(&b, "", "#usage") == null);
    var c: [64]u8 = undefined;
    try std.testing.expectEqualStrings("a b", withoutCode(&c, "a `[x](y)`b"));
}

/// The files ARCHITECTURE.md section 3's tree names, as paths from the
/// repository root (`dir/` lines open a directory, by indentation; a line
/// indented past the names continues a description).
fn layoutPaths(arena: std.mem.Allocator, tree: []const u8) !std.StringHashMapUnmanaged(void) {
    var paths: std.StringHashMapUnmanaged(void) = .empty;
    var dirs: [8][]const u8 = undefined;
    // Directories open at the current line; a line deeper is a
    // description's continuation.
    var open: usize = 0;
    var it = std.mem.splitScalar(u8, tree, '\n');
    while (it.next()) |line| {
        const indent = line.len - std.mem.trimStart(u8, line, " ").len;
        if (indent % 2 != 0 or indent > 12 or indent == line.len) continue;
        const depth = indent / 2;
        if (depth > open) continue;
        const rest = line[indent..];
        const name_end = std.mem.indexOf(u8, rest, "  ") orelse rest.len;
        var names = std.mem.splitSequence(u8, rest[0..name_end], ", ");
        while (names.next()) |name| {
            var full: std.ArrayList(u8) = .empty;
            for (dirs[0..depth]) |d| try full.appendSlice(arena, d);
            try full.appendSlice(arena, name);
            if (std.mem.endsWith(u8, name, "/")) {
                dirs[depth] = name;
                open = depth + 1;
            } else {
                try paths.put(arena, full.items, {});
                open = depth;
            }
        }
    }
    return paths;
}

test "ARCHITECTURE.md's source layout names every file under src/" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = std.testing.io;
    const src: ReadSource = .{ .arena = arena };
    const tree = fencedBlock(try src.get("ARCHITECTURE.md"), "\n## 3. Source layout\n") orelse return error.TestUnexpectedResult;
    var listed = try layoutPaths(arena, tree);
    var dir = try Io.Dir.cwd().openDir(io, "src", .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(arena);
    defer walker.deinit();
    var bad: usize = 0;
    var found: usize = 0;
    while (try walker.next(io)) |e| {
        // Dot files are the host's (Finder's `.DS_Store`), never source.
        if (e.kind != .file or e.basename[0] == '.') continue;
        const p = try std.fmt.allocPrint(arena, "src/{s}", .{e.path});
        if (listed.remove(p)) {
            found += 1;
        } else {
            std.debug.print("layering: {s} is missing from ARCHITECTURE.md's source layout\n", .{p});
            bad += 1;
        }
    }
    var left = listed.keyIterator();
    while (left.next()) |p| if (std.mem.startsWith(u8, p.*, "src/")) {
        std.debug.print("layering: ARCHITECTURE.md's source layout names {s}, which isn't there\n", .{p.*});
        bad += 1;
    };
    try std.testing.expect(found > 30);
    try std.testing.expectEqual(@as(usize, 0), bad);
}

test "layoutPaths reads a tree" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var p = try layoutPaths(arena_state.allocator(), "src/\n  a.zig   x\n            more\n  b/\n    c.zig\n.github/\n  d.sh, e.sh   y\n");
    for ([_][]const u8{ "src/a.zig", "src/b/c.zig", ".github/d.sh", ".github/e.sh" }) |k| try std.testing.expect(p.remove(k));
    try std.testing.expectEqual(@as(u32, 0), p.count());
}

test "SECURITY.md names every fuzz target, and only those" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = std.testing.io;
    var named: std.StringHashMapUnmanaged(void) = .empty;
    const doc = try (ReadSource{ .arena = arena }).get("SECURITY.md");
    var at: usize = 0;
    while (std.mem.indexOfPos(u8, doc, at, "`fuzz: ")) |i| {
        const end = std.mem.indexOfScalarPos(u8, doc, i + 1, '`') orelse break;
        try named.put(arena, doc[i + 1 .. end], {});
        at = end + 1;
    }
    var bad: usize = 0;
    var targets: usize = 0;
    for ([_][]const u8{ "src", "test" }) |top| {
        var dir = try Io.Dir.cwd().openDir(io, top, .{ .iterate = true });
        defer dir.close(io);
        var walker = try dir.walk(arena);
        defer walker.deinit();
        while (try walker.next(io)) |e| {
            if (e.kind != .file or !std.mem.endsWith(u8, e.path, ".zig")) continue;
            const text = try dir.readFileAlloc(io, e.path, arena, .limited(4 * 1024 * 1024));
            var lines = std.mem.splitScalar(u8, text, '\n');
            while (lines.next()) |line| {
                const lead = "test \"fuzz: ";
                if (!std.mem.startsWith(u8, line, lead)) continue;
                const end = std.mem.indexOfScalarPos(u8, line, lead.len, '"') orelse continue;
                const name = line["test \"".len..end];
                targets += 1;
                if (!named.remove(name)) {
                    std.debug.print("layering: {s}/{s}: `{s}` has no row in SECURITY.md\n", .{ top, e.path, name });
                    bad += 1;
                }
            }
        }
    }
    var left = named.keyIterator();
    while (left.next()) |n| {
        std.debug.print("layering: SECURITY.md names `{s}`, which no fuzz test is\n", .{n.*});
        bad += 1;
    }
    try std.testing.expect(targets > 10);
    try std.testing.expectEqual(@as(usize, 0), bad);
}
