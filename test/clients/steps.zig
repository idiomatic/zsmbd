//! The steps every client OS runs, and `Ctx`, what each step gets: the
//! two share roots, its own directory, and a place for why it failed.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const fixture = @import("fixture.zig");
const trees = @import("trees.zig");

/// The OS's own calls: copying, free space, and its own steps.
pub const os = switch (builtin.os.tag) {
    .macos => @import("macos.zig"),
    .windows => @import("windows.zig"),
    else => @import("other.zig"),
};

/// A step's result other than passing: `Failed` with `Ctx.why` set, or
/// `Skipped` with it saying why.
pub const Error = error{ Failed, Skipped, OutOfMemory };

pub const Run = *const fn (*Ctx) Error!void;

/// The directory, in the read-write share's root, holding each step's own.
pub const work_name = "zsmbw-work";
/// Where big-move puts its file, in the fixture's sub/.
pub const moved_name = "sub/zsmbw-big-move.bin";

pub const Ctx = struct {
    io: Io,
    /// Freed after each step.
    arena: Allocator,
    rw: Dir,
    ro: Dir,
    rw_root: []const u8,
    ro_root: []const u8,
    work: Dir,
    /// The step's own directory, `work_name/NAME`, empty at its start.
    dir: Dir,
    name: []const u8,
    /// `fixture.chunk` bytes for large reads and writes.
    buf: []u8,
    msg_buf: [1024]u8 = undefined,
    /// Why the step failed or was skipped, or a note on how it passed.
    msg: []const u8 = "",

    /// Records why the step failed.
    pub fn fail(c: *Ctx, comptime fmt: []const u8, args: anytype) error{Failed} {
        c.msg = std.fmt.bufPrint(&c.msg_buf, fmt, args) catch c.msg_buf[0..];
        return error.Failed;
    }

    /// Records a call that failed: "CALL PATH: ERROR".
    pub fn failed(c: *Ctx, call: []const u8, path: []const u8, err: anyerror) error{Failed} {
        c.describe(call, path, err);
        return error.Failed;
    }

    /// Sets the message to "CALL PATH: ERROR".
    pub fn describe(c: *Ctx, call: []const u8, path: []const u8, err: anyerror) void {
        c.msg = std.fmt.bufPrint(&c.msg_buf, "{s} {s}: {s}", .{ call, path, @errorName(err) }) catch c.msg_buf[0..];
    }

    pub fn skip(c: *Ctx, why: []const u8) error{Skipped} {
        c.msg = why;
        return error.Skipped;
    }

    /// Notes how a passing step passed (which error, which form).
    pub fn note(c: *Ctx, comptime fmt: []const u8, args: anytype) void {
        c.msg = std.fmt.bufPrint(&c.msg_buf, fmt, args) catch c.msg_buf[0..];
    }

    /// `ROOT/SUB` in the OS's own form, for calls outside std.Io.
    pub fn joinRoot(c: *Ctx, root: []const u8, sub: []const u8) Error![:0]u8 {
        const sep = std.fs.path.sep;
        const trailing = root.len > 0 and std.fs.path.isSep(root[root.len - 1]);
        const out = try std.fmt.allocPrintSentinel(c.arena, "{s}{s}{s}", .{ root, if (trailing) "" else &[_]u8{sep}, sub }, 0);
        if (sep != '/') std.mem.replaceScalar(u8, out, '/', sep);
        return out;
    }

    /// The step's file SUB in the OS's own form.
    pub fn stepPath(c: *Ctx, sub: []const u8) Error![:0]u8 {
        const rel = try std.fmt.allocPrint(c.arena, "{s}/{s}/{s}", .{ work_name, c.name, sub });
        return c.joinRoot(c.rw_root, rel);
    }

    /// Creates SUB in `dir` holding `data`.
    pub fn create(c: *Ctx, dir: Dir, sub: []const u8, data: []const u8) Error!void {
        const f = dir.createFile(c.io, sub, .{}) catch |e| return c.failed("create", sub, e);
        defer f.close(c.io);
        f.writeStreamingAll(c.io, data) catch |e| return c.failed("write", sub, e);
    }

    pub fn expectContent(c: *Ctx, dir: Dir, sub: []const u8, want: []const u8) Error!void {
        const got = dir.readFileAlloc(c.io, sub, c.arena, .limited(1 << 16)) catch |e| return c.failed("read", sub, e);
        if (!std.mem.eql(u8, got, want))
            return c.fail("read {s}: {f}, not {f}", .{ sub, std.zig.fmtString(got), std.zig.fmtString(want) });
    }

    /// SUB is gone: stat says FileNotFound.
    pub fn expectGone(c: *Ctx, dir: Dir, sub: []const u8) Error!void {
        if (dir.statFile(c.io, sub, .{})) |_| {
            return c.fail("stat {s}: still there", .{sub});
        } else |e| switch (e) {
            error.FileNotFound => {},
            else => return c.failed("stat", sub, e),
        }
    }

    pub fn delete(c: *Ctx, dir: Dir, sub: []const u8) Error!void {
        dir.deleteFile(c.io, sub) catch |e| return c.failed("delete", sub, e);
    }

    /// The names in `dir`'s SUB (or `dir` itself), "." and ".." aside.
    pub fn list(c: *Ctx, dir: Dir, sub: ?[]const u8) Error![]const []const u8 {
        const shown = sub orelse ".";
        const d = dir.openDir(c.io, shown, .{ .iterate = true }) catch |e| return c.failed("open", shown, e);
        defer d.close(c.io);
        var names: std.ArrayList([]const u8) = .empty;
        var it = d.iterate();
        while (it.next(c.io) catch |e| return c.failed("list", shown, e)) |entry|
            try names.append(c.arena, try c.arena.dupe(u8, entry.name));
        return names.items;
    }

    /// Writes SIZE bytes of `fixture.Stream.init(seed)` to SUB; returns
    /// their SHA-256.
    pub fn writeStream(c: *Ctx, dir: Dir, sub: []const u8, seed: u64, size: u64) Error![64]u8 {
        const f = dir.createFile(c.io, sub, .{}) catch |e| return c.failed("create", sub, e);
        defer f.close(c.io);
        var s: fixture.Stream = .init(seed);
        var h: Sha256 = .init(.{});
        var off: u64 = 0;
        while (off < size) {
            const n: usize = @intCast(@min(size - off, c.buf.len));
            s.fill(c.buf[0..n]);
            h.update(c.buf[0..n]);
            f.writePositionalAll(c.io, c.buf[0..n], off) catch |e| return c.failed("write", sub, e);
            off += n;
        }
        return std.fmt.bytesToHex(h.finalResult(), .lower);
    }

    /// Reads SUB to its end, checking it holds SIZE bytes; returns their
    /// SHA-256.
    pub fn hashFile(c: *Ctx, dir: Dir, sub: []const u8, size: u64) Error![64]u8 {
        const f = dir.openFile(c.io, sub, .{}) catch |e| return c.failed("open", sub, e);
        defer f.close(c.io);
        var h: Sha256 = .init(.{});
        var off: u64 = 0;
        while (true) {
            const n = f.readPositional(c.io, &.{c.buf}, off) catch |e| return c.failed("read", sub, e);
            if (n == 0) break;
            h.update(c.buf[0..n]);
            off += n;
        }
        if (off != size) return c.fail("read {s}: {d} bytes, not {d}", .{ sub, off, size });
        return std.fmt.bytesToHex(h.finalResult(), .lower);
    }
};

fn contains(names: []const []const u8, name: []const u8) bool {
    for (names) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

// ------------------------------------------------------------------ steps

pub fn list(c: *Ctx) Error!void {
    const want = try fixture.rootNames(c.arena);
    const got = try c.list(c.rw, null);
    var missing: usize = 0;
    var first: []const u8 = "";
    for (want) |n| if (!contains(got, n)) {
        if (missing == 0) first = n;
        missing += 1;
    };
    if (missing > 0) return c.fail("listing of {d} names lacks {d} of the fixture's, {s} first", .{ got.len, missing, first });
}

pub fn statDeep(c: *Ctx) Error!void {
    const st = c.rw.statFile(c.io, fixture.deep_path, .{}) catch |e| return c.failed("stat", fixture.deep_path, e);
    if (st.kind != .file) return c.fail("stat {s}: a {s}", .{ fixture.deep_path, @tagName(st.kind) });
    if (st.size != fixture.deep_content.len) return c.fail("stat {s}: {d} bytes, not {d}", .{ fixture.deep_path, st.size, fixture.deep_content.len });
}

pub fn readBig(c: *Ctx) Error!void {
    const got = try c.hashFile(c.rw, fixture.big_name, fixture.big_size);
    if (!std.mem.eql(u8, &got, fixture.big_sha256)) return c.fail("read {s}: SHA-256 {s}", .{ fixture.big_name, &got });
}

pub fn writeBig(c: *Ctx) Error!void {
    const wrote = try c.writeStream(c.dir, "big.bin", 2, fixture.big_size);
    const got = try c.hashFile(c.dir, "big.bin", fixture.big_size);
    if (!std.mem.eql(u8, &got, &wrote)) return c.fail("read big.bin back: SHA-256 {s}, not {s}", .{ &got, &wrote });
    try c.delete(c.dir, "big.bin");
}

/// The OS's own copy of big.bin (Windows: a server-side copy), checked.
pub fn copy(c: *Ctx) Error!void {
    const how = try os.copy(c, try c.joinRoot(c.rw_root, fixture.big_name), try c.stepPath("big.bin"));
    const got = try c.hashFile(c.dir, "big.bin", fixture.big_size);
    if (!std.mem.eql(u8, &got, fixture.big_sha256)) return c.fail("read the copy: SHA-256 {s}", .{&got});
    try c.delete(c.dir, "big.bin");
    c.note("{s}", .{how});
}

pub fn mkdir(c: *Ctx) Error!void {
    c.dir.createDir(c.io, "d", .default_dir) catch |e| return c.failed("mkdir", "d", e);
    const st = c.dir.statFile(c.io, "d", .{}) catch |e| return c.failed("stat", "d", e);
    if (st.kind != .directory) return c.fail("stat d: a {s}", .{@tagName(st.kind)});
    c.dir.deleteDir(c.io, "d") catch |e| return c.failed("rmdir", "d", e);
}

pub fn writeAppend(c: *Ctx) Error!void {
    try c.create(c.dir, "a.txt", "one\n");
    {
        const f = c.dir.openFile(c.io, "a.txt", .{ .mode = .read_write }) catch |e| return c.failed("open", "a.txt", e);
        defer f.close(c.io);
        const end = f.length(c.io) catch |e| return c.failed("stat", "a.txt", e);
        if (end != 4) return c.fail("stat a.txt: {d} bytes, not 4", .{end});
        f.writePositionalAll(c.io, "two\n", end) catch |e| return c.failed("append to", "a.txt", e);
    }
    try c.expectContent(c.dir, "a.txt", "one\ntwo\n");
    try c.delete(c.dir, "a.txt");
}

pub fn rename(c: *Ctx) Error!void {
    try c.create(c.dir, "a.txt", "renamed\n");
    c.dir.rename("a.txt", c.dir, "b.txt", c.io) catch |e| return c.failed("rename", "a.txt", e);
    try c.expectGone(c.dir, "a.txt");
    try c.expectContent(c.dir, "b.txt", "renamed\n");
    try c.delete(c.dir, "b.txt");
}

pub fn caseRename(c: *Ctx) Error!void {
    try c.create(c.dir, "b.txt", "case\n");
    c.dir.rename("b.txt", c.dir, "B.txt", c.io) catch |e| return c.failed("rename", "b.txt", e);
    const names = try c.list(c.dir, null);
    if (!contains(names, "B.txt") or contains(names, "b.txt"))
        return c.fail("listing after renaming b.txt to B.txt: {f}", .{fmtNames(names)});
    try c.delete(c.dir, "B.txt");
}

/// Opens Mixed.txt through other spellings of its directory and name.
pub fn caseLookup(c: *Ctx) Error!void {
    try c.create(c.dir, "Mixed.txt", "mixed\n");
    const upper = try std.ascii.allocUpperString(c.arena, c.name);
    const other = try std.fmt.allocPrint(c.arena, "{s}/mIXED.TXT", .{upper});
    try c.expectContent(c.work, other, "mixed\n");
    try c.delete(c.dir, "Mixed.txt");
}

pub fn rmdirNonempty(c: *Ctx) Error!void {
    c.dir.createDir(c.io, "d", .default_dir) catch |e| return c.failed("mkdir", "d", e);
    try c.create(c.dir, "d/x.txt", "x\n");
    if (c.dir.deleteDir(c.io, "d")) |_| {
        return c.fail("rmdir d: removed a directory holding a file", .{});
    } else |e| switch (e) {
        error.DirNotEmpty => c.note("DirNotEmpty", .{}),
        else => return c.failed("rmdir", "d", e),
    }
    try c.delete(c.dir, "d/x.txt");
    c.dir.deleteDir(c.io, "d") catch |e| return c.failed("rmdir", "d", e);
}

pub fn rm(c: *Ctx) Error!void {
    try c.create(c.dir, "a.txt", "x\n");
    try c.delete(c.dir, "a.txt");
    try c.expectGone(c.dir, "a.txt");
}

pub fn rmdir(c: *Ctx) Error!void {
    c.dir.createDir(c.io, "d", .default_dir) catch |e| return c.failed("mkdir", "d", e);
    c.dir.deleteDir(c.io, "d") catch |e| return c.failed("rmdir", "d", e);
    try c.expectGone(c.dir, "d");
}

/// "café ☃.txt", precomposed (NFC) as typed, and decomposed (NFD).
pub const unicode_nfc = "caf\u{e9} \u{2603}.txt";
pub const unicode_nfd = "cafe\u{301} \u{2603}.txt";

/// Create, stat, and delete by the typed name, with no listing between
/// (DEVELOPMENT.md, "macOS client oddities").
pub fn unicode(c: *Ctx) Error!void {
    try c.create(c.dir, unicode_nfc, "x");
    const st = c.dir.statFile(c.io, unicode_nfc, .{}) catch |e| return c.failed("stat", unicode_nfc, e);
    if (st.size != 1) return c.fail("stat {s}: {d} bytes, not 1", .{ unicode_nfc, st.size });
    try c.delete(c.dir, unicode_nfc);
    try c.expectGone(c.dir, unicode_nfc);
}

/// The name appears in a listing, as NFC or NFD; deleted by the name
/// listed, never the typed one.
pub fn unicodeListing(c: *Ctx) Error!void {
    try c.create(c.dir, unicode_nfc, "x");
    const names = try c.list(c.dir, null);
    const listed, const form = if (contains(names, unicode_nfc))
        .{ unicode_nfc, "NFC" }
    else if (contains(names, unicode_nfd))
        .{ unicode_nfd, "NFD" }
    else
        return c.fail("listing lacks {s} in NFC and NFD: {f}", .{ unicode_nfc, fmtNames(names) });
    try c.delete(c.dir, listed);
    try c.expectGone(c.dir, listed);
    c.note("listed as {s}", .{form});
}

pub fn longname(c: *Ctx) Error!void {
    const name: [200]u8 = @splat('n');
    try c.create(c.dir, &name, "x");
    _ = c.dir.statFile(c.io, &name, .{}) catch |e| return c.failed("stat", "the 200-character name", e);
    try c.delete(c.dir, &name);
    try c.expectGone(c.dir, &name);
}

/// 50 files in src/a/b, copied file by file to dst, compared, removed.
pub fn tree(c: *Ctx) Error!void {
    inline for (.{ "src", "dst" }) |sub| c.dir.createDir(c.io, sub, .default_dir) catch |e| return c.failed("mkdir", sub, e);
    // Close both before removing them: Windows keeps a directory with an
    // open handle delete-pending, which a stat then reports as busy.
    if (try copyTree(c)) |why| return c.fail("{s}", .{why});
    inline for (.{ "src", "dst" }) |sub| {
        c.dir.deleteTree(c.io, sub) catch |e| return c.failed("rm -r", sub, e);
        try c.expectGone(c.dir, sub);
    }
}

fn copyTree(c: *Ctx) Error!?[]const u8 {
    const src = c.dir.openDir(c.io, "src", .{ .iterate = true }) catch |e| return c.failed("open", "src", e);
    defer src.close(c.io);
    const dst = c.dir.openDir(c.io, "dst", .{ .iterate = true }) catch |e| return c.failed("open", "dst", e);
    defer dst.close(c.io);
    if (try trees.make(c.io, c.arena, src)) |why| return why;
    if (try trees.copy(c.io, c.arena, src, dst)) |why| return why;
    return trees.compare(c.io, c.arena, src, dst);
}

/// 2020-01-02 03:04:05 UTC.
const mtime_s = 1_577_934_245;

/// Set through an open file: std.Io can't set a path's times on Windows.
pub fn timestamps(c: *Ctx) Error!void {
    try c.create(c.dir, "t.txt", "t\n");
    const want: Io.Timestamp = .{ .nanoseconds = @as(i96, mtime_s) * std.time.ns_per_s };
    {
        const f = c.dir.openFile(c.io, "t.txt", .{ .mode = .read_write }) catch |e| return c.failed("open", "t.txt", e);
        defer f.close(c.io);
        f.setTimestamps(c.io, .{ .modify_timestamp = .{ .new = want } }) catch |e| return c.failed("set times of", "t.txt", e);
    }
    const st = c.dir.statFile(c.io, "t.txt", .{}) catch |e| return c.failed("stat", "t.txt", e);
    if (st.mtime.nanoseconds != want.nanoseconds)
        return c.fail("stat t.txt: modified {d} ns after the epoch, not {d}", .{ st.mtime.nanoseconds, want.nanoseconds });
    try c.delete(c.dir, "t.txt");
}

/// Unlinks a file while it's open, then closes it; the name is gone at
/// once and stays gone. Windows has its own (`FILE_SHARE_DELETE`).
pub fn deleteOpenFilePosix(c: *Ctx) Error!void {
    try c.create(c.dir, "open.txt", "open\n");
    const f = c.dir.openFile(c.io, "open.txt", .{}) catch |e| return c.failed("open", "open.txt", e);
    var closed = false;
    defer if (!closed) f.close(c.io);
    try c.delete(c.dir, "open.txt");
    try c.expectGone(c.dir, "open.txt");
    f.close(c.io);
    closed = true;
    try c.expectGone(c.dir, "open.txt");
}

pub fn dirRename(c: *Ctx) Error!void {
    c.dir.createDir(c.io, "d1", .default_dir) catch |e| return c.failed("mkdir", "d1", e);
    try c.create(c.dir, "d1/x.txt", "x\n");
    c.dir.rename("d1", c.dir, "d2", c.io) catch |e| return c.failed("rename", "d1", e);
    try c.expectGone(c.dir, "d1");
    try c.expectContent(c.dir, "d2/x.txt", "x\n");
    try c.delete(c.dir, "d2/x.txt");
    c.dir.deleteDir(c.io, "d2") catch |e| return c.failed("rmdir", "d2", e);
}

/// A 20 MB file moved into the fixture's sub/, then deleted there.
pub fn bigMove(c: *Ctx) Error!void {
    _ = try c.writeStream(c.dir, "big.bin", 3, fixture.big_size);
    c.dir.rename("big.bin", c.rw, moved_name, c.io) catch |e| return c.failed("rename big.bin to", moved_name, e);
    try c.expectGone(c.dir, "big.bin");
    const st = c.rw.statFile(c.io, moved_name, .{}) catch |e| return c.failed("stat", moved_name, e);
    if (st.size != fixture.big_size) return c.fail("stat {s}: {d} bytes, not {d}", .{ moved_name, st.size, fixture.big_size });
    try c.delete(c.rw, moved_name);
    try c.expectGone(c.rw, moved_name);
}

pub fn roRead(c: *Ctx) Error!void {
    try c.expectContent(c.ro, fixture.ro_name, fixture.ro_content);
}

/// Creating a file in the read-only share is refused; notes how.
pub fn roWriteRefused(c: *Ctx) Error!void {
    const name = "zsmbw-ro-write.txt";
    if (c.ro.createFile(c.io, name, .{})) |f| {
        f.close(c.io);
        c.ro.deleteFile(c.io, name) catch {};
        return c.fail("create {s}: created in the read-only share", .{name});
    } else |e| switch (e) {
        error.AccessDenied, error.PermissionDenied, error.ReadOnlyFileSystem => c.note("{s}", .{@errorName(e)}),
        else => return c.failed("create", name, e),
    }
}

/// Free space on the read-write share, and the file system's type where
/// the OS says.
pub const FreeSpace = struct { bytes: u64, fs: ?[]const u8 };

pub fn freeSpace(c: *Ctx) Error!void {
    const free = try os.freeSpace(c);
    if (free.bytes == 0) return c.fail("free space: none", .{});
    if (free.fs) |fs| c.note("{d} bytes free on {s}", .{ free.bytes, fs }) else c.note("{d} bytes free", .{free.bytes});
}

fn fmtNames(names: []const []const u8) std.fmt.Alt([]const []const u8, formatNames) {
    return .{ .data = names };
}

fn formatNames(names: []const []const u8, w: *Io.Writer) Io.Writer.Error!void {
    for (names, 0..) |n, i| {
        if (i == 8) return w.print(" and {d} more", .{names.len - 8});
        try w.print("{s}{f}", .{ if (i == 0) "" else " ", std.zig.fmtString(n) });
    }
}
