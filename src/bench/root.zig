//! `zsmbd bench`: times an SMB client, through the OS's file APIs, against
//! a share it has mounted, from any server. `seed`, on the server host,
//! writes the file `run` reads, so the read crosses the network rather
//! than coming from the client's cache, and `zsmbd-bench.txt`, the
//! server host's facts, which `run` relays before its own. Depends on std
//! only, so zsmbw (test/clients) runs the same code on Windows.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;
const host = @import("host.zig");

test {
    _ = @import("linux.zig");
}

/// The file `seed` writes and `run` reads, in the share's root.
pub const seed_name = "zsmbd-bench.bin";
/// The server host's facts, which `seed` writes beside it and `run`
/// relays: at most `max_info` bytes and `max_info_lines` lines of it,
/// each fact's name at most `max_name` bytes.
pub const info_name = "zsmbd-bench.txt";
pub const max_info = 4096;
pub const max_info_lines = 32;
const max_name = 32;
/// The directory `run` works in, in the share's root: made, and removed
/// after (one left by an interrupted run is removed first).
pub const work_name = "zsmbd-bench";

/// Bounds on the options, so a typo can't fill a disk or run for days.
pub const max_mib = 65536;
pub const max_block_kib = 16384;
pub const max_files = 100_000;

const small_size = 4096;
/// The stats timed for `stat-latency`.
const latency_ops = 1000;

pub const Mode = enum { seed, run };

/// The tool running bench: its build line names it and its version, and
/// its messages start `NAME: bench: `.
pub const Tool = struct {
    name: []const u8,
    version: []const u8,

    fn note(t: Tool, comptime fmt: []const u8, args: anytype) void {
        std.debug.print("{s}: bench: " ++ fmt ++ "\n", .{t.name} ++ args);
    }
};

/// Why `Options.parse` refused the arguments, for the usage error's
/// message; `msg` points into `buf`, so it's read in place.
pub const Refusal = struct {
    buf: [128]u8 = undefined,
    msg: []const u8 = "",

    fn refuse(r: *Refusal, comptime fmt: []const u8, args: anytype) error{Usage} {
        r.msg = std.fmt.bufPrint(&r.buf, fmt, args) catch &r.buf;
        return error.Usage;
    }
};

pub const Options = struct {
    mode: Mode,
    /// `seed`'s DIR or `run`'s ROOT.
    path: []const u8,
    /// MiB written: `seed`'s file, or `run`'s `write-seq`.
    mib: u32 = 1024,
    /// Bytes per read and write.
    block: u32 = 1024 * 1024,
    files: u32 = 1000,

    /// `seed DIR [--mib N]` or `run ROOT [--mib N] [--block KiB]
    /// [--files N]`, each flag at most once; anything else is
    /// error.Usage, with what was wrong in `why`.
    pub fn parse(args: []const [:0]const u8, why: *Refusal) error{Usage}!Options {
        if (args.len == 0) return why.refuse("give seed DIR or run ROOT", .{});
        const mode = std.meta.stringToEnum(Mode, args[0]) orelse
            return why.refuse("unknown mode {s}; give seed DIR or run ROOT", .{args[0]});
        if (args.len < 2) return why.refuse("{s} needs {s}", .{ args[0], if (mode == .seed) "DIR" else "ROOT" });
        var o: Options = .{ .mode = mode, .path = args[1] };
        const Flag = enum { @"--mib", @"--block", @"--files" };
        var seen: std.EnumSet(Flag) = .empty;
        var i: usize = 2;
        while (i < args.len) : (i += 2) {
            const f = std.meta.stringToEnum(Flag, args[i]) orelse return why.refuse("unknown option {s}", .{args[i]});
            if (o.mode == .seed and f != .@"--mib") return why.refuse("seed takes only --mib", .{});
            if (seen.contains(f)) return why.refuse("{t} given twice", .{f});
            if (i + 1 >= args.len) return why.refuse("{t} needs a number", .{f});
            seen.insert(f);
            const v = std.fmt.parseInt(u32, args[i + 1], 10) catch 0;
            switch (f) {
                .@"--mib" => o.mib = try bounded(why, f, v, 1, max_mib, ""),
                .@"--block" => o.block = 1024 * try bounded(why, f, v, 4, max_block_kib, " KiB"),
                .@"--files" => o.files = try bounded(why, f, v, 1, max_files, ""),
            }
        }
        return o;
    }

    fn bounded(why: *Refusal, flag: anytype, v: u32, lo: u32, hi: u32, unit: []const u8) error{Usage}!u32 {
        return if (v < lo or v > hi) why.refuse("{t} takes {d} to {d}{s}", .{ flag, lo, hi, unit }) else v;
    }
};

/// What a run was doing when it failed, for its message.
pub const Failure = struct { step: []const u8 = "" };

/// A failure's cause in everyday words, where it's a common one.
pub fn describe(e: anyerror) []const u8 {
    return switch (e) {
        error.FileNotFound => "no such file or directory",
        error.NotDir => "not a directory",
        error.AccessDenied, error.PermissionDenied => "permission denied",
        error.NoSpaceLeft => "no space left on the share",
        error.WrongCount => "the listing missed files the run made",
        error.SymLinkLoop => "it is a symbolic link, which bench doesn't follow in the share",
        error.NotRegular => "it isn't a regular file",
        error.UnsafeDir => "another user owns it or can write it, so could swap in a link; seed a directory only you (or root) own and can write (chmod go-w)",
        else => @errorName(e),
    };
}

/// The bytes both sides write: from a fixed seed, so no link or file
/// system compresses them away.
fn fill(buf: []u8) void {
    var prng = std.Random.DefaultPrng.init(0x7a736d6264);
    prng.random().bytes(buf);
}

/// Writes `o.mib` MiB to `o.path`/zsmbd-bench.bin, and this host's
/// facts to zsmbd-bench.txt, each written aside and renamed over the
/// name, so a link planted there is replaced, never written through;
/// makes `o.path` (and its parents) if missing, and refuses it if
/// another user owns it or can write it (`ownDir`).
pub fn seed(gpa: Allocator, io: Io, o: Options, tool: Tool, why: *Failure) !void {
    why.step = o.path;
    const dir = try Dir.cwd().createDirPathOpen(io, o.path, .{ .permissions = new_dir });
    defer dir.close(io);
    try ownDir(io, dir);
    const buf = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(buf);
    fill(buf);
    why.step = "write " ++ seed_name;
    {
        var af = try dir.createFileAtomic(io, seed_name, .{ .replace = true });
        defer af.deinit(io);
        for (0..o.mib) |_| try af.file.writeStreamingAll(io, buf);
        try af.file.sync(io);
        try af.replace(io);
    }
    why.step = "write " ++ info_name;
    var ib: [max_info]u8 = undefined;
    var w: Io.Writer = .fixed(&ib);
    try host.writeBuild(&w, "", tool.name, tool.version);
    try host.writeOs(&w, "");
    try host.writeCpu(gpa, io, &w, "");
    const zpath = try gpa.dupeSentinel(u8, o.path, 0);
    defer gpa.free(zpath);
    var nb: host.NameBuf = undefined;
    if (try host.writeFs(&w, "", zpath, &nb)) |fs| if (fs.in_memory)
        tool.note("warning: {s} is in memory ({s}), so write-seq won't reach a disk; seed a folder on one, such as /var/tmp/bench", .{ o.path, fs.name });
    try host.writeTime(io, &w, "", "seeded-at");
    var af = try dir.createFileAtomic(io, info_name, .{ .replace = true });
    defer af.deinit(io);
    try af.file.writeStreamingAll(io, w.buffered());
    try af.replace(io);
}

/// The mode `seed` makes a missing DIR with, so a umask of 002 doesn't
/// leave it one `ownDir` refuses.
const new_dir: Dir.Permissions = if (builtin.os.tag == .windows) .default_dir else .fromMode(0o755);

/// error.UnsafeDir unless `dir` is owned by this process's user or root,
/// and no group or others may write it: in any other, a user could swap
/// a link in for the temporary file before its rename. POSIX only;
/// Windows' ACLs aren't checked.
fn ownDir(io: Io, dir: Dir) !void {
    if (builtin.os.tag == .windows) return;
    const mode = (try dir.stat(io)).permissions.toMode();
    if (!dirTrusted(try ownerOf(dir), mode, euid())) return error.UnsafeDir;
}

fn dirTrusted(owner: std.posix.uid_t, mode: std.posix.mode_t, self: std.posix.uid_t) bool {
    return (owner == self or owner == 0) and mode & 0o022 == 0;
}

/// statx(2) on Linux, where Zig's libc bindings have no `fstat`, and
/// zsmbw links no libc; fstat(2) elsewhere.
fn ownerOf(dir: Dir) !std.posix.uid_t {
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        var st: linux.Statx = undefined;
        return switch (linux.errno(linux.statx(dir.handle, "", linux.AT.EMPTY_PATH, .{ .UID = true }, &st))) {
            .SUCCESS => st.uid,
            else => error.UnsafeDir,
        };
    }
    var st: std.c.Stat = undefined;
    if (std.c.fstat(dir.handle, &st) != 0) return error.UnsafeDir;
    return st.uid;
}

fn euid() std.posix.uid_t {
    return if (builtin.os.tag == .linux) std.os.linux.geteuid() else std.c.geteuid();
}

/// `name` in `dir` opened for reading only if it is a regular file: never
/// through a symbolic link, and without waiting for a FIFO's writer.
/// error.NotRegular for anything else.
fn openRegular(io: Io, dir: Dir, name: []const u8) !Io.File {
    const f: Io.File = if (builtin.os.tag == .windows)
        try dir.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false })
    else f: {
        // Not through `Io`, which can't open without waiting.
        const fd = std.posix.openat(dir.handle, name, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true, .NOCTTY = true }, 0) catch |e| switch (e) {
            error.IsDir => return error.NotRegular,
            else => return e,
        };
        break :f .{ .handle = fd, .flags = .{ .nonblocking = false } };
    };
    errdefer f.close(io);
    if ((try f.stat(io)).kind != .file) return error.NotRegular;
    if (builtin.os.tag != .windows) try blocking(f.handle);
    return f;
}

/// Clears O_NONBLOCK, which `Io` doesn't expect.
fn blocking(fd: std.posix.fd_t) !void {
    const sys = std.posix.system;
    const fl = sys.fcntl(fd, sys.F.GETFL, @as(usize, 0));
    if (std.posix.errno(fl) != .SUCCESS) return error.NotRegular;
    const nonblock: usize = @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true }));
    const set = sys.fcntl(fd, sys.F.SETFL, @as(usize, @intCast(fl)) & ~nonblock);
    if (std.posix.errno(set) != .SUCCESS) return error.NotRegular;
}

/// Prints the server's facts, `text` (zsmbd-bench.txt, which whoever
/// serves the share controls): each `NAME VALUE` line, NAME of lowercase
/// letters, digits, and `-`, at most `max_name`, as `server-NAME VALUE`, with
/// anything but printable ASCII in VALUE escaped (`\xNN`, and `\\`);
/// other lines are skipped. At most `max_info_lines` lines.
pub fn relay(text: []const u8, out: *Io.Writer) Io.Writer.Error!void {
    var it = std.mem.splitScalar(u8, text[0..@min(text.len, max_info)], '\n');
    var lines: usize = 0;
    while (it.next()) |raw| {
        if (lines == max_info_lines) break;
        const entry = std.mem.trimEnd(u8, raw, "\r");
        const sp = std.mem.indexOfScalar(u8, entry, ' ') orelse continue;
        const name = entry[0..sp];
        if (!infoName(name)) continue;
        try out.print("server-{s} ", .{name});
        for (entry[sp + 1 ..]) |ch| switch (ch) {
            '\\' => try out.writeAll("\\\\"),
            0x20...0x5b, 0x5d...0x7e => try out.writeByte(ch),
            else => try out.print("\\x{x:0>2}", .{ch}),
        };
        try out.writeByte('\n');
        lines += 1;
    }
}

fn infoName(name: []const u8) bool {
    if (name.len == 0 or name.len > max_name) return false;
    for (name) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-')) return false;
    return true;
}

/// The server's facts (`relay`), this host's as `client-NAME VALUE`,
/// then one measurement per line on `out`: `NAME VALUE UNIT`.
pub fn run(gpa: Allocator, io: Io, o: Options, tool: Tool, out: *Io.Writer, why: *Failure) !void {
    why.step = o.path;
    const share = try Dir.cwd().openDir(io, o.path, .{});
    defer share.close(io);
    why.step = "read " ++ info_name;
    if (openRegular(io, share, info_name)) |f| {
        defer f.close(io);
        var ib: [max_info]u8 = undefined;
        var n: usize = 0;
        while (n < ib.len) {
            const k = try f.readPositional(io, &.{ib[n..]}, n);
            if (k == 0) break;
            n += k;
        }
        try relay(ib[0..n], out);
    } else |e| switch (e) {
        error.FileNotFound => tool.note("no " ++ info_name ++ " in the share, so no server- lines: run `zsmbd bench seed DIR` on the server", .{}),
        else => return e,
    }
    why.step = "describe this host";
    try host.writeBuild(out, "client-", tool.name, tool.version);
    try host.writeOs(out, "client-");
    try host.writeCpu(gpa, io, out, "client-");
    const zroot = try gpa.dupeSentinel(u8, o.path, 0);
    defer gpa.free(zroot);
    try host.writeMount(gpa, io, out, "client-", zroot);
    try out.flush();
    why.step = "remove an old " ++ work_name;
    try share.deleteTree(io, work_name);
    why.step = "make " ++ work_name;
    try share.createDir(io, work_name, .default_dir);
    defer share.deleteTree(io, work_name) catch {};
    const dir = try openOwn(io, share, work_name);
    defer dir.close(io);

    const buf = try gpa.alloc(u8, o.block);
    defer gpa.free(buf);
    fill(buf);
    try writeSeq(io, dir, buf, o.mib, out, why);
    try readSeq(io, share, buf, tool, out, why);
    try small(io, dir, buf[0..small_size], o.files, out, why);
    try latency(gpa, io, dir, buf[0..small_size], out, why);
}

/// A directory `run` just made, opened only if it is still one: not
/// through a link the server swapped in.
fn openOwn(io: Io, parent: Dir, name: []const u8) !Dir {
    return parent.openDir(io, name, .{ .follow_symlinks = false });
}

fn line(out: *Io.Writer, name: []const u8, value: f64, unit: []const u8) !void {
    try out.print("{s} {d:.1} {s}\n", .{ name, value, unit });
    try out.flush();
}

fn seconds(start: Io.Clock.Timestamp, io: Io) f64 {
    const ns = start.durationTo(.now(io, .awake)).raw.nanoseconds;
    // A clock too coarse for the step: one nanosecond, not a division by 0.
    return @as(f64, @floatFromInt(@max(ns, 1))) / std.time.ns_per_s;
}

const mib_f: f64 = 1 << 20;

fn writeSeq(io: Io, dir: Dir, buf: []const u8, mib: u32, out: *Io.Writer, why: *Failure) !void {
    const total: u64 = @as(u64, mib) << 20;
    why.step = "write";
    const f = try dir.createFile(io, "big", .{ .exclusive = true });
    defer f.close(io);
    const t: Io.Clock.Timestamp = .now(io, .awake);
    var done: u64 = 0;
    while (done < total) {
        const n: usize = @intCast(@min(buf.len, total - done));
        try f.writeStreamingAll(io, buf[0..n]);
        done += n;
    }
    try f.sync(io);
    try line(out, "write-seq", @as(f64, @floatFromInt(total)) / mib_f / seconds(t, io), "MiB/s");
}

/// Reads `seed`'s file, if there is one, up to its size when opened;
/// else says, on stderr, that `read-seq` needs it.
fn readSeq(io: Io, share: Dir, buf: []u8, tool: Tool, out: *Io.Writer, why: *Failure) !void {
    why.step = "read " ++ seed_name;
    const f = openRegular(io, share, seed_name) catch |e| switch (e) {
        error.FileNotFound => {
            tool.note("no " ++ seed_name ++ " in the share, so no read-seq", .{});
            return;
        },
        else => return e,
    };
    defer f.close(io);
    const size = (try f.stat(io)).size;
    const t: Io.Clock.Timestamp = .now(io, .awake);
    var off: u64 = 0;
    while (off < size) {
        const n = try f.readPositional(io, &.{buf[0..@intCast(@min(buf.len, size - off))]}, off);
        if (n == 0) break;
        off += n;
    }
    try line(out, "read-seq", @as(f64, @floatFromInt(off)) / mib_f / seconds(t, io), "MiB/s");
}

fn smallName(b: *[24]u8, i: usize) []const u8 {
    return std.fmt.bufPrint(b, "f{d}", .{i}) catch unreachable;
}

fn small(io: Io, dir: Dir, data: []const u8, files: u32, out: *Io.Writer, why: *Failure) !void {
    why.step = "make small";
    try dir.createDir(io, "small", .default_dir);
    {
        const d = try openOwn(io, dir, "small");
        defer d.close(io);
        try smallFiles(io, d, data, files, out, why);
    }
    try dir.deleteDir(io, "small");
}

/// `small`'s steps, in `d`, its directory.
fn smallFiles(io: Io, d: Dir, data: []const u8, files: u32, out: *Io.Writer, why: *Failure) !void {
    const n: f64 = @floatFromInt(files);
    var nb: [24]u8 = undefined;
    why.step = "create small files";
    var t: Io.Clock.Timestamp = .now(io, .awake);
    for (0..files) |i| {
        const f = try d.createFile(io, smallName(&nb, i), .{ .exclusive = true });
        defer f.close(io);
        try f.writeStreamingAll(io, data);
    }
    try line(out, "create-small", n / seconds(t, io), "files/s");

    why.step = "stat small files";
    t = .now(io, .awake);
    for (0..files) |i| _ = try d.statFile(io, smallName(&nb, i), .{});
    try line(out, "stat-small", n / seconds(t, io), "files/s");

    why.step = "list small";
    t = .now(io, .awake);
    {
        // Opened again, as a listing does.
        const ld = try d.openDir(io, ".", .{ .iterate = true });
        defer ld.close(io);
        var it = ld.iterate();
        var seen: usize = 0;
        while (try it.next(io)) |_| seen += 1;
        if (seen != files) return error.WrongCount;
    }
    try line(out, "list-small", n / seconds(t, io), "entries/s");

    why.step = "read small files";
    var rb: [small_size]u8 = undefined;
    t = .now(io, .awake);
    for (0..files) |i| {
        const f = try d.openFile(io, smallName(&nb, i), .{ .follow_symlinks = false });
        defer f.close(io);
        _ = try f.readPositional(io, &.{&rb}, 0);
    }
    try line(out, "read-small", n / seconds(t, io), "files/s");

    why.step = "delete small files";
    t = .now(io, .awake);
    for (0..files) |i| try d.deleteFile(io, smallName(&nb, i));
    try line(out, "delete-small", n / seconds(t, io), "files/s");
}

fn latency(gpa: Allocator, io: Io, dir: Dir, data: []const u8, out: *Io.Writer, why: *Failure) !void {
    why.step = "stat latency";
    try dir.writeFile(io, .{ .sub_path = "lat", .data = data, .flags = .{ .exclusive = true } });
    const samples = try gpa.alloc(i96, latency_ops);
    defer gpa.free(samples);
    for (samples) |*s| {
        const t: Io.Clock.Timestamp = .now(io, .awake);
        _ = try dir.statFile(io, "lat", .{});
        s.* = t.durationTo(.now(io, .awake)).raw.nanoseconds;
    }
    std.mem.sort(i96, samples, {}, std.sort.asc(i96));
    const us = std.time.ns_per_us;
    try line(out, "stat-latency-p50", @as(f64, @floatFromInt(samples[samples.len / 2])) / us, "us");
    try line(out, "stat-latency-p99", @as(f64, @floatFromInt(samples[samples.len * 99 / 100])) / us, "us");
}

const test_tool: Tool = .{ .name = "zsmbd", .version = "test" };

// docs/reference.md, bench, Bounds.
test "options parse once, bounded, each flag once and only where it applies" {
    const t = std.testing;
    var why: Refusal = .{};
    const o = try Options.parse(&.{ "run", "/mnt/s", "--block", "4096", "--files", "10" }, &why);
    try t.expectEqual(Mode.run, o.mode);
    try t.expectEqual(@as(u32, 4096 * 1024), o.block);
    try t.expectEqual(@as(u32, 1024), o.mib);
    try t.expectEqual(@as(u32, 10), o.files);
    try t.expectEqual(@as(u32, 8), (try Options.parse(&.{ "seed", "/srv/s", "--mib", "8" }, &why)).mib);
    for ([_]struct { []const [:0]const u8, []const u8 }{
        .{ &.{}, "give seed DIR or run ROOT" },
        .{ &.{"run"}, "run needs ROOT" },
        .{ &.{"seed"}, "seed needs DIR" },
        .{ &.{ "bogus", "/mnt/s" }, "unknown mode bogus; give seed DIR or run ROOT" },
        .{ &.{ "run", "/mnt/s", "--mib" }, "--mib needs a number" },
        .{ &.{ "run", "/mnt/s", "--mib", "0" }, "--mib takes 1 to 65536" },
        .{ &.{ "run", "/mnt/s", "--mib", "65537" }, "--mib takes 1 to 65536" },
        .{ &.{ "run", "/mnt/s", "--mib", "x" }, "--mib takes 1 to 65536" },
        .{ &.{ "run", "/mnt/s", "--block", "2" }, "--block takes 4 to 16384 KiB" },
        .{ &.{ "run", "/mnt/s", "--files", "1", "--files", "2" }, "--files given twice" },
        .{ &.{ "run", "/mnt/s", "extra" }, "unknown option extra" },
        .{ &.{ "seed", "/srv/s", "--files", "10" }, "seed takes only --mib" },
    }) |case| {
        try t.expectError(error.Usage, Options.parse(case[0], &why));
        try t.expectEqualStrings(case[1], why.msg);
    }
}

test "seed, then run, measure a directory and leave only the seed" {
    const t = std.testing;
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, pb[0..std.fs.max_path_bytes]);
    pb[len] = 0;
    const root = pb[0..len :0];
    var why: Failure = .{};
    var refusal: Refusal = .{};
    try seed(t.allocator, t.io, try .parse(&.{ "seed", root, "--mib", "2" }, &refusal), test_tool, &why);
    // A missing DIR is made, parents included.
    var nb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const nested = try std.fmt.bufPrintSentinel(&nb, "{s}/b/c", .{root}, 0);
    try seed(t.allocator, t.io, try .parse(&.{ "seed", nested, "--mib", "1" }, &refusal), test_tool, &why);
    try t.expectEqual(@as(u64, 1 << 20), (try tmp.dir.statFile(t.io, "b/c/" ++ seed_name, .{})).size);
    var buf: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try run(t.allocator, t.io, try .parse(&.{ "run", root, "--mib", "1", "--block", "64", "--files", "5" }, &refusal), test_tool, &w, &why);
    var names: [9][]const u8 = undefined;
    var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, w.buffered(), "\n"), '\n');
    // The server's facts, then this host's, then the measurements.
    try t.expectStringStartsWith(it.next().?, "server-build zsmbd test ");
    var cur = it.next().?;
    while (std.mem.startsWith(u8, cur, "server-") or std.mem.startsWith(u8, cur, "client-")) cur = it.next().?;
    names[0] = std.mem.sliceTo(cur, ' ');
    for (names[1..]) |*n| n.* = std.mem.sliceTo(it.next().?, ' ');
    try t.expect(it.next() == null);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "\nserver-seeded-at 20") != null);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "\nclient-build zsmbd test ") != null);
    try t.expectEqualDeep([_][]const u8{ "write-seq", "read-seq", "create-small", "stat-small", "list-small", "read-small", "delete-small", "stat-latency-p50", "stat-latency-p99" }, names);
    try t.expectEqual(@as(u64, 2 << 20), (try tmp.dir.statFile(t.io, seed_name, .{})).size);
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, work_name, .{}));
}

/// `tmp`'s real path, NUL-terminated in `buf`, for a bench path.
fn tmpRoot(tmp: *std.testing.TmpDir, buf: *[std.fs.max_path_bytes + 1]u8, sub: []const u8) ![:0]const u8 {
    const len = try tmp.dir.realPath(std.testing.io, buf[0..std.fs.max_path_bytes]);
    const rest = std.fmt.bufPrintSentinel(buf[len..], "{s}", .{sub}, 0) catch return error.NameTooLong;
    return buf[0 .. len + rest.len :0];
}

fn expectContents(dir: Dir, name: []const u8, want: []const u8) !void {
    var b: [64]u8 = undefined;
    const got = try dir.readFile(std.testing.io, name, &b);
    try std.testing.expectEqualStrings(want, got);
}

const posix_test = struct {
    extern "c" fn mkfifo(path: [*:0]const u8, mode: std.c.mode_t) c_int;
};

// docs/reference.md, bench, Seed's DIR.
test "seed replaces links planted at its names, leaving what they name, and refuses a DIR others can write" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    // By name: on Linux the test directory is an O_PATH descriptor.
    try tmp.dir.setFilePermissions(t.io, ".", .fromMode(0o755), .{});
    try tmp.dir.createDir(t.io, "s", .fromMode(0o755));
    try tmp.dir.setFilePermissions(t.io, "s", .fromMode(0o755), .{});
    try tmp.dir.writeFile(t.io, .{ .sub_path = "victim", .data = "keep\n" });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "hard", .data = "keep\n" });
    try tmp.dir.symLink(t.io, "../victim", "s/" ++ seed_name, .{});
    try tmp.dir.hardLink("hard", tmp.dir, "s/" ++ info_name, t.io, .{});
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    var why: Failure = .{};
    var refusal: Refusal = .{};
    try seed(t.allocator, t.io, try .parse(&.{ "seed", try tmpRoot(&tmp, &pb, "/s"), "--mib", "1" }, &refusal), test_tool, &why);
    try expectContents(tmp.dir, "victim", "keep\n");
    try expectContents(tmp.dir, "hard", "keep\n");
    for ([_][]const u8{ "s/" ++ seed_name, "s/" ++ info_name }) |name| {
        const st = try tmp.dir.statFile(t.io, name, .{ .follow_symlinks = false });
        try t.expectEqual(Io.File.Kind.file, st.kind);
        try t.expectEqual(@as(@TypeOf(st.nlink), 1), st.nlink);
    }
    try t.expectEqual(@as(u64, 1 << 20), (try tmp.dir.statFile(t.io, "s/" ++ seed_name, .{})).size);
    // A DIR group or others can write: refused, and nothing written.
    try tmp.dir.createDir(t.io, "open", .default_dir);
    try tmp.dir.setFilePermissions(t.io, "open", .fromMode(0o777), .{});
    try t.expectError(error.UnsafeDir, seed(t.allocator, t.io, try .parse(&.{ "seed", try tmpRoot(&tmp, &pb, "/open"), "--mib", "1" }, &refusal), test_tool, &why));
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, "open/" ++ seed_name, .{}));
    try tmp.dir.setFilePermissions(t.io, "open", .fromMode(0o775), .{});
    try t.expectError(error.UnsafeDir, seed(t.allocator, t.io, try .parse(&.{ "seed", try tmpRoot(&tmp, &pb, "/open"), "--mib", "1" }, &refusal), test_tool, &why));
    // One owned by another user (root's choice to make): refused as well.
    try t.expect(!dirTrusted(65534, 0o755, 501));
    try t.expect(dirTrusted(0, 0o755, 501));
    try t.expect(dirTrusted(501, 0o700, 501));
    try t.expect(!dirTrusted(0, 0o1777, 0));
}

// docs/reference.md, bench, Share's links and Share's files.
test "run follows no link the server planted, and reads only regular files" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "victim", .data = "keep\n" });
    try tmp.dir.createDir(t.io, "elsewhere", .default_dir);
    var pb: [std.fs.max_path_bytes + 1]u8 = undefined;
    const root = try tmpRoot(&tmp, &pb, "");
    var why: Failure = .{};
    var refusal: Refusal = .{};
    var buf: [4096]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    const o = try Options.parse(&.{ "run", root, "--mib", "1", "--block", "64", "--files", "2" }, &refusal);
    // A link at zsmbd-bench.txt: not read, so its lines aren't relayed.
    try tmp.dir.symLink(t.io, "victim", info_name, .{});
    try t.expectError(error.SymLinkLoop, run(t.allocator, t.io, o, test_tool, &w, &why));
    try t.expectEqualStrings("read " ++ info_name, why.step);
    try tmp.dir.deleteFile(t.io, info_name);
    try tmp.dir.writeFile(t.io, .{ .sub_path = info_name, .data = "os test\n" });
    // A FIFO at zsmbd-bench.bin: refused, without waiting for a writer.
    var fb: [std.fs.max_path_bytes + 1]u8 = undefined;
    try t.expectEqual(@as(c_int, 0), posix_test.mkfifo(try tmpRoot(&tmp, &fb, "/" ++ seed_name), 0o600));
    w = .fixed(&buf);
    try t.expectError(error.NotRegular, run(t.allocator, t.io, o, test_tool, &w, &why));
    try t.expectEqualStrings("read " ++ seed_name, why.step);
    try tmp.dir.deleteFile(t.io, seed_name);
    // A directory there too.
    try tmp.dir.createDir(t.io, seed_name, .default_dir);
    w = .fixed(&buf);
    try t.expectError(error.NotRegular, run(t.allocator, t.io, o, test_tool, &w, &why));
    try tmp.dir.deleteDir(t.io, seed_name);
    // The work directory, and `small`, swapped for links: not entered.
    try tmp.dir.symLink(t.io, "elsewhere", work_name, .{ .is_directory = true });
    // ELOOP on Linux, ENOTDIR on macOS.
    if (openOwn(t.io, tmp.dir, work_name)) |opened| {
        opened.close(t.io);
        return error.TestUnexpectedResult;
    } else |e| try t.expect(e == error.SymLinkLoop or e == error.NotDir);
    // Files it times, planted first: not written through.
    try tmp.dir.symLink(t.io, "../victim", "elsewhere/big", .{});
    try tmp.dir.symLink(t.io, "../victim", "elsewhere/lat", .{});
    const d = try tmp.dir.openDir(t.io, "elsewhere", .{});
    defer d.close(t.io);
    var data: [small_size]u8 = @splat(0);
    w = .fixed(&buf);
    try t.expectError(error.PathAlreadyExists, writeSeq(t.io, d, &data, 1, &w, &why));
    try t.expectError(error.PathAlreadyExists, latency(t.allocator, t.io, d, &data, &w, &why));
    try expectContents(tmp.dir, "victim", "keep\n");
}

test "the server's lines are relayed escaped, and nothing else" {
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try relay("os Linux 6.12\r\nBad name\nfs a\x1b]0;x\x07\\b\xc2\x9b\nnospace\n-ok- \n", &w);
    try std.testing.expectEqualStrings("server-os Linux 6.12\nserver-fs a\\x1b]0;x\\x07\\\\b\\xc2\\x9b\nserver--ok- \n", w.buffered());
}

test "fuzz: bench's server lines" {
    const Target = struct {
        fn one(_: void, s: *std.testing.Smith) anyerror!void {
            var in: [max_info + 64]u8 = undefined;
            const n = s.slice(&in);
            var buf: [max_info * 4 + max_info_lines * 16]u8 = undefined;
            var w: Io.Writer = .fixed(&buf);
            try relay(in[0..n], &w);
            // Every line is a server- line, of printable ASCII.
            var lines: usize = 0;
            var it = std.mem.splitScalar(u8, w.buffered(), '\n');
            while (it.next()) |l| {
                if (l.len == 0) continue;
                lines += 1;
                try std.testing.expect(std.mem.startsWith(u8, l, "server-"));
                for (l) |ch| try std.testing.expect(ch >= 0x20 and ch < 0x7f);
            }
            try std.testing.expect(lines <= max_info_lines);
        }
    };
    try std.testing.fuzz({}, Target.one, .{ .corpus = &.{
        "build zsmbd 0.5.0 x86_64-linux-musl ReleaseSafe, hardware AES\nos Linux 6.12.8 x86_64\n",
        "fs \x1b[2J\xc2\x9b\\\nos a\nb c\nd e\n",
    } });
}
