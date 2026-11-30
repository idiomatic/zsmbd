//! QUERY_DIRECTORY (MS-SMB2 3.3.5.18): information classes, wildcards,
//! restarts, resuming across calls, and refusals.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Access = proto.Access;
const Info = proto.FileInfo;
const QF = proto.QueryDirFlags;

pub const tests = [_]h.Test{
    .{ .name = "dir.list", .spec = "MS-SMB2 3.3.5.18", .run = list },
    .{ .name = "dir.classes", .spec = "MS-FSCC 2.4", .run = classes },
    .{ .name = "dir.entry-fields", .spec = "MS-FSCC 2.4.22", .run = entryFields },
    .{ .name = "dir.wildcards", .spec = "MS-FSA 2.1.4.4", .run = wildcards },
    .{ .name = "dir.dos-wildcards", .spec = "MS-FSA 2.1.4.4", .run = dosWildcards },
    .{ .name = "dir.no-match", .spec = "MS-SMB2 3.3.5.18", .run = noMatch },
    .{ .name = "dir.end", .spec = "MS-SMB2 3.3.5.18", .run = end },
    .{ .name = "dir.restart", .spec = "MS-SMB2 3.3.5.18", .run = restart },
    .{ .name = "dir.restart-new-pattern", .spec = "MS-SMB2 3.3.5.18", .run = restartNewPattern },
    .{ .name = "dir.single-entry", .spec = "MS-SMB2 3.3.5.18", .run = singleEntry },
    .{ .name = "dir.resume", .spec = "MS-SMB2 3.3.5.18", .run = resumeSmall },
    .{ .name = "dir.large", .spec = "MS-SMB2 3.3.5.18", .run = large },
    .{ .name = "dir.buffer-too-small", .spec = "MS-SMB2 3.3.5.18", .run = bufferTooSmall },
    .{ .name = "dir.bad-class", .spec = "MS-SMB2 3.3.5.18", .run = badClass },
    .{ .name = "dir.on-file", .spec = "MS-SMB2 3.3.5.18", .run = onFile },
    .{ .name = "dir.needs-list-access", .spec = "MS-SMB2 3.3.5.18", .run = needsListAccess },
    .{ .name = "dir.closed-handle", .spec = "MS-SMB2 3.3.5.18", .run = closedHandle },
    .{ .name = "dir.sees-changes", .spec = "MS-SMB2 3.3.5.18", .run = seesChanges },
};

fn openDir(sh: h.Share, name: []const u8) !cl.FileId {
    return sh.open(name, .{ .access = Access.file_generic_read, .disposition = D.open, .options = proto.CreateOptions.directory_file });
}

/// The names of `entries`, sorted, without `.` and `..`, joined by spaces.
fn names(t: *T, entries: []const cl.DirEntry) ![]const u8 {
    const a = t.arena.allocator();
    var out: std.ArrayList([]const u8) = .empty;
    for (entries) |e| {
        if (std.mem.eql(u8, e.name, ".") or std.mem.eql(u8, e.name, "..")) continue;
        try out.append(a, e.name);
    }
    std.mem.sort([]const u8, out.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lt);
    return std.mem.join(a, " ", out.items);
}

fn expectNames(t: *T, want: []const u8, entries: []const cl.DirEntry) !void {
    const got = try names(t, entries);
    if (!std.mem.eql(u8, want, got)) return t.fail("entries: want \"{s}\", got \"{s}\"", .{ want, got });
}

fn count(entries: []const cl.DirEntry, name: []const u8) usize {
    var n: usize = 0;
    for (entries) |e| n += @intFromBool(std.mem.eql(u8, e.name, name));
    return n;
}

/// Three files and a directory.
fn populate(sh: h.Share) !void {
    try sh.put("a.txt", "a");
    try sh.put("b.txt", "bb");
    try sh.put("c.dat", "ccc");
    try sh.mkdir("sub");
}

fn list(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const entries = try sh.list("", .{});
    try expectNames(t, "a.txt b.txt c.dat sub", entries);
    try t.expectEq(@as(usize, 1), count(entries, "."), "\".\" entries");
    try t.expectEq(@as(usize, 1), count(entries, ".."), "\"..\" entries");
    // An empty directory holds only those two.
    const empty = try sh.list("sub", .{});
    try expectNames(t, "", empty);
    try t.expectEq(@as(usize, 2), empty.len, "entries in an empty directory");
}

/// Every class zsmbt decodes lists the same names, each entry aligned.
fn classes(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    for ([_]u8{ Info.directory, Info.full_directory, Info.both_directory, Info.id_both_directory, Info.id_full_directory, Info.names }) |class| {
        const entries = try sh.list("", .{ .class = class });
        const got = try names(t, entries);
        if (!std.mem.eql(u8, "a.txt b.txt c.dat sub", got)) return t.fail("class {d}: entries \"{s}\"", .{ class, got });
    }
}

fn entryFields(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    for ([_]u8{ Info.directory, Info.full_directory, Info.both_directory, Info.id_both_directory, Info.id_full_directory }) |class| {
        const entries = try sh.list("", .{ .class = class });
        // Every expected entry must be there, or the checks below pass on
        // an empty listing.
        for ([_][]const u8{ ".", "a.txt", "b.txt", "c.dat", "sub" }) |want| {
            for (entries) |e| {
                if (std.mem.eql(u8, e.name, want)) break;
            } else return t.fail("class {d}: no entry {s}", .{ class, want });
        }
        for (entries) |e| {
            const want_eof: u64 = if (std.mem.eql(u8, e.name, "a.txt")) 1 else if (std.mem.eql(u8, e.name, "b.txt")) 2 else if (std.mem.eql(u8, e.name, "c.dat")) 3 else continue;
            if (e.eof != want_eof) return t.fail("class {d}, {s}: EndOfFile {d}, want {d}", .{ class, e.name, e.eof, want_eof });
            if (e.attributes & proto.Attr.directory != 0) return t.fail("class {d}, {s}: attributes 0x{x} mark a directory", .{ class, e.name, e.attributes });
        }
        for (entries) |e| if (std.mem.eql(u8, e.name, "sub") or std.mem.eql(u8, e.name, ".")) {
            if (e.attributes & proto.Attr.directory == 0) return t.fail("class {d}, {s}: attributes 0x{x} lack DIRECTORY", .{ class, e.name, e.attributes });
        };
    }
}

fn wildcards(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const cases = [_]struct { pattern: []const u8, want: []const u8 }{
        .{ .pattern = "*", .want = "a.txt b.txt c.dat sub" },
        .{ .pattern = "*.*", .want = "a.txt b.txt c.dat sub" },
        .{ .pattern = "*.txt", .want = "a.txt b.txt" },
        .{ .pattern = "?.txt", .want = "a.txt b.txt" },
        .{ .pattern = "a*", .want = "a.txt" },
        .{ .pattern = "*u*", .want = "sub" },
        .{ .pattern = "b.txt", .want = "b.txt" },
        .{ .pattern = "B.TXT", .want = "b.txt" },
        .{ .pattern = "c.da?", .want = "c.dat" },
    };
    for (cases) |cs| {
        const got = try names(t, try sh.list("", .{ .pattern = cs.pattern }));
        if (!std.mem.eql(u8, cs.want, got)) return t.fail("pattern {s}: want \"{s}\", got \"{s}\"", .{ cs.pattern, cs.want, got });
    }
}

/// `<` (DOS_STAR), `>` (DOS_QM), and `"` (DOS_DOT), which Windows clients
/// send for `*.`-style patterns.
fn dosWildcards(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "");
    try sh.put("ab.txt", "");
    try sh.put("noext", "");
    const cases = [_]struct { pattern: []const u8, want: []const u8 }{
        .{ .pattern = "<.txt", .want = "a.txt ab.txt" },
        .{ .pattern = ">.txt", .want = "a.txt" },
        .{ .pattern = ">>.txt", .want = "a.txt ab.txt" },
        .{ .pattern = "noext\"*", .want = "noext" },
    };
    for (cases) |cs| {
        const got = try names(t, try sh.list("", .{ .pattern = cs.pattern }));
        if (!std.mem.eql(u8, cs.want, got)) return t.fail("pattern {s}: want \"{s}\", got \"{s}\"", .{ cs.pattern, cs.want, got });
    }
}

/// A first query that matches nothing is NO_SUCH_FILE, not NO_MORE_FILES.
fn noMatch(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    const r = try sh.c.queryDirectory(sh.tree, fid, .{ .pattern = "zzz*" });
    defer r.deinit();
    try t.expectStatus(St.no_such_file, r.status());
}

fn end(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    _ = try sh.listOpen(fid, .{});
    for (0..2) |_| {
        const r = try sh.c.queryDirectory(sh.tree, fid, .{});
        defer r.deinit();
        try t.expectStatus(St.no_more_files, r.status());
    }
}

fn restart(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    const first = try sh.listOpen(fid, .{});
    const again = try sh.listOpen(fid, .{ .flags = QF.restart_scans });
    try t.expectEq(first.len, again.len, "entries after a restart");
    try expectNames(t, try names(t, first), again);
}

/// A restart takes the new request's pattern.
fn restartNewPattern(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    try expectNames(t, "a.txt b.txt", try sh.listOpen(fid, .{ .pattern = "*.txt" }));
    try expectNames(t, "c.dat", try sh.listOpen(fid, .{ .pattern = "*.dat", .flags = QF.restart_scans }));
}

fn singleEntry(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    var all: std.ArrayList(cl.DirEntry) = .empty;
    while (true) {
        const r = try sh.c.queryDirectory(sh.tree, fid, .{ .flags = QF.return_single_entry });
        defer r.deinit();
        if (r.status() == St.no_more_files) break;
        try t.expectStatus(St.success, r.status());
        const before = all.items.len;
        cl.parseDir(t.arena.allocator(), r, Info.id_both_directory, &all) catch |e| return t.fail("entries: {s}", .{@errorName(e)});
        try t.expectEq(before + 1, all.items.len, "entries in one reply");
        if (all.items.len > 10) return t.fail("more than 10 entries for 6", .{});
    }
    try expectNames(t, "a.txt b.txt c.dat sub", all.items);
    try t.expectEq(@as(usize, 6), all.items.len, "entries");
}

/// A buffer too small for everything: later calls carry on where the last
/// stopped, with nothing lost or repeated.
fn resumeSmall(t: *T) !void {
    const sh = try t.scratch();
    for (0..20) |i| try sh.put(try t.str("file-with-a-long-name-{d:0>2}.txt", .{i}), "");
    const entries = try sh.list("", .{ .out_len = 300 });
    try t.expectEq(@as(usize, 22), entries.len, "entries");
    for (0..20) |i| {
        const name = try t.str("file-with-a-long-name-{d:0>2}.txt", .{i});
        if (count(entries, name) != 1) return t.fail("{s} listed {d} times", .{ name, count(entries, name) });
    }
}

fn large(t: *T) !void {
    const sh = try t.scratch();
    const n = 300;
    for (0..n) |i| {
        const fid = try sh.open(try t.str("{d:0>4}", .{i}), .{ .disposition = D.create });
        try sh.close(fid);
    }
    for ([_]u32{ 64 * 1024, 4096 }) |out_len| {
        const entries = try sh.list("", .{ .class = Info.full_directory, .out_len = out_len });
        try t.expectEq(@as(usize, n + 2), entries.len, "entries");
        var seen: [n]bool = @splat(false);
        for (entries) |e| {
            const i = std.fmt.parseInt(usize, e.name, 10) catch continue;
            if (i >= n or seen[i]) return t.fail("{s} unexpected or repeated", .{e.name});
            seen[i] = true;
        }
    }
}

/// A buffer that can't hold one entry fails rather than returning nothing.
fn bufferTooSmall(t: *T) !void {
    try t.only(.zsmbd); // Windows returns INFO_LENGTH_MISMATCH too; Samba differs
    const sh = try t.scratch();
    try sh.put("a-name-longer-than-the-buffer.txt", "");
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    const r = try sh.c.queryDirectory(sh.tree, fid, .{ .pattern = "a-name*", .out_len = 110 });
    defer r.deinit();
    try t.expectStatus(St.info_length_mismatch, r.status());
}

fn badClass(t: *T) !void {
    const sh = try t.scratch();
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    const r = try sh.c.queryDirectory(sh.tree, fid, .{ .class = Info.basic });
    defer r.deinit();
    try t.expectStatus(St.invalid_info_class, r.status());
}

fn onFile(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    const fid = try sh.open("a.txt", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const r = try sh.c.queryDirectory(sh.tree, fid, .{});
    defer r.deinit();
    try t.expectStatus(St.invalid_parameter, r.status());
}

/// Listing needs FILE_LIST_DIRECTORY on the handle.
fn needsListAccess(t: *T) !void {
    const sh = try t.scratch();
    try populate(sh);
    const fid = try sh.open("", .{ .access = Access.read_attributes, .disposition = D.open, .options = proto.CreateOptions.directory_file });
    defer sh.close(fid) catch {};
    const r = try sh.c.queryDirectory(sh.tree, fid, .{});
    defer r.deinit();
    try t.expectStatus(St.access_denied, r.status());
}

fn closedHandle(t: *T) !void {
    const sh = try t.scratch();
    const fid = try openDir(sh, "");
    try sh.close(fid);
    const r = try sh.c.queryDirectory(sh.tree, fid, .{});
    defer r.deinit();
    try t.expectStatus(St.file_closed, r.status());
}

/// A restart lists what changed since the last scan; so does a new handle.
fn seesChanges(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "");
    const fid = try openDir(sh, "");
    defer sh.close(fid) catch {};
    try expectNames(t, "a.txt", try sh.listOpen(fid, .{}));
    try sh.put("b.txt", "");
    try expectNames(t, "a.txt b.txt", try sh.listOpen(fid, .{ .flags = QF.restart_scans }));
    try expectNames(t, "a.txt b.txt", try sh.list("", .{}));
}
