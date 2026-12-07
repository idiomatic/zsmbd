//! macOS: copyfile(3), statfs(2), and the steps only macOS runs (flock,
//! extended attributes, tags, and fcntl locks), through libc.

const std = @import("std");
const builtin = @import("builtin");
const c_ = std.c;
const steps = @import("steps.zig");
const Ctx = steps.Ctx;
const Error = steps.Error;

pub const deleteOpenFile = steps.deleteOpenFilePosix;

const COPYFILE_ALL: u32 = 0xf; // ACL, STAT, XATTR, and DATA
const COPYFILE_CLONE: u32 = 1 << 24; // clonefile first, else copy
extern "c" fn copyfile(from: [*:0]const u8, to: [*:0]const u8, state: ?*anyopaque, flags: u32) c_int;
extern "c" fn setxattr(path: [*:0]const u8, name: [*:0]const u8, value: [*]const u8, size: usize, position: u32, options: c_int) c_int;
extern "c" fn getxattr(path: [*:0]const u8, name: [*:0]const u8, value: ?[*]u8, size: usize, position: u32, options: c_int) isize;
extern "c" fn removexattr(path: [*:0]const u8, name: [*:0]const u8, options: c_int) c_int;

/// struct statfs with 64-bit inodes, the only kind on arm64; x86_64
/// names it statfs$INODE64.
const Statfs = extern struct {
    bsize: u32,
    iosize: i32,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [2]i32,
    owner: u32,
    type: u32,
    flags: u32,
    fssubtype: u32,
    fstypename: [16]u8,
    mntonname: [1024]u8,
    mntfromname: [1024]u8,
    flags_ext: u32,
    reserved: [7]u32,
};
const statfs = @extern(*const fn ([*:0]const u8, *Statfs) callconv(.c) c_int, .{
    .name = if (builtin.cpu.arch == .x86_64) "statfs$INODE64" else "statfs",
});

/// The errno of a failed call, printed as its name ("ENOTSUP").
fn errnoOf(rc: anytype) Errno {
    return .{ .e = c_.errno(rc) };
}

const Errno = struct {
    e: c_.E,
    pub fn format(self: Errno, w: *std.Io.Writer) std.Io.Writer.Error!void {
        // macOS's ENOTSUP is std's OPNOTSUPP.
        if (self.e == .OPNOTSUPP) return w.writeAll("ENOTSUP");
        if (std.enums.tagName(c_.E, self.e)) |name| return w.print("E{s}", .{name});
        try w.print("errno {d}", .{@backingInt(self.e)});
    }
};

fn failCall(c: *Ctx, call: []const u8, rc: anytype) error{Failed} {
    return c.fail("{s}: {f}", .{ call, errnoOf(rc) });
}

pub fn copy(c: *Ctx, from: [:0]const u8, to: [:0]const u8) Error![]const u8 {
    const rc = copyfile(from, to, null, COPYFILE_ALL | COPYFILE_CLONE);
    if (rc != 0) return failCall(c, "copyfile", rc);
    return "copyfile(COPYFILE_ALL | COPYFILE_CLONE)";
}

pub fn freeSpace(c: *Ctx) Error!steps.FreeSpace {
    const root = try c.arena.dupeSentinel(u8, c.rw_root, 0);
    var st: Statfs = undefined;
    const rc = statfs(root, &st);
    if (rc != 0) return failCall(c, "statfs", rc);
    return .{ .bytes = st.bavail * st.bsize, .fs = try c.arena.dupe(u8, std.mem.sliceTo(&st.fstypename, 0)) };
}

/// An open descriptor of the step's file SUB, for libc calls.
fn open(c: *Ctx, sub: []const u8) Error!std.Io.File {
    return c.dir.openFile(c.io, sub, .{ .mode = .read_write }) catch |e| c.failed("open", sub, e);
}

/// An exclusive flock held here refuses another process's, EWOULDBLOCK
/// (asked of a child, `zsmbw flock-probe`). macOS's smbfs sends one LOCK
/// for the first flock and decides the others locally: it grants a second
/// descriptor of the same process, which the note records.
pub fn flock(c: *Ctx) Error!void {
    try c.create(c.dir, "lk", "lock\n");
    {
        const a = try open(c, "lk");
        defer a.close(c.io);
        const ex_nb = c_.LOCK.EX | c_.LOCK.NB;
        const rc_a = c_.flock(a.handle, ex_nb);
        if (rc_a != 0) return failCall(c, "flock(LOCK_EX | LOCK_NB)", rc_a);

        const self = std.process.executablePathAlloc(c.io, c.arena) catch |e| return c.failed("find", "zsmbw's own path", e);
        const ran = runProbe(c, self, try c.stepPath("lk")) catch |e| return c.failed("run", "zsmbw flock-probe", e);
        switch (ran.term) {
            .exited => |code| switch (code) {
                probe_refused => {},
                probe_granted => return c.fail("flock(LOCK_EX | LOCK_NB) from another process: granted", .{}),
                else => return c.fail("zsmbw flock-probe: exit {d}: {s}", .{ code, std.mem.trim(u8, ran.stderr, " \r\n") }),
            },
            else => return c.fail("zsmbw flock-probe: ended by {t}", .{ran.term}),
        }

        const b = try open(c, "lk");
        defer b.close(c.io);
        const rc_b = c_.flock(b.handle, ex_nb);
        const same = if (rc_b == 0) "granted" else if (c_.errno(rc_b) == .AGAIN) "EWOULDBLOCK" else try std.fmt.allocPrint(c.arena, "{f}", .{errnoOf(rc_b)});
        if (rc_b == 0) _ = c_.flock(b.handle, c_.LOCK.UN);
        const rc_u = c_.flock(a.handle, c_.LOCK.UN);
        if (rc_u != 0) return failCall(c, "flock(LOCK_UN)", rc_u);
        c.note("another process EWOULDBLOCK; same process {s}", .{same});
    }
    try c.delete(c.dir, "lk");
}

fn runProbe(c: *Ctx, self: []const u8, path: []const u8) !cl.Ran {
    return cl.runTool(c.arena, c.io, &.{ self, "flock-probe", path }, null);
}

/// `zsmbw flock-probe PATH`'s exit status: granted, refused
/// (EWOULDBLOCK), or 1 for anything else.
pub const probe_granted: u8 = 0;
pub const probe_refused: u8 = 3;

/// `zsmbw flock-probe PATH` (internal, for the flock step): tries an
/// exclusive non-blocking flock of PATH and exits with what happened.
pub fn flockProbe(io: Io, path: []const u8) u8 {
    const f = Dir.cwd().openFile(io, path, .{ .mode = .read_write }) catch |e| {
        std.debug.print("zsmbw flock-probe: open {s}: {s}\n", .{ path, @errorName(e) });
        return 1;
    };
    defer f.close(io);
    const rc = c_.flock(f.handle, c_.LOCK.EX | c_.LOCK.NB);
    if (rc == 0) return probe_granted;
    if (c_.errno(rc) == .AGAIN) return probe_refused;
    std.debug.print("zsmbw flock-probe: flock: {f}\n", .{errnoOf(rc)});
    return 1;
}

/// Sets NAME to VALUE on the step's file SUB, reads it back, removes it,
/// and checks it's gone (ENOATTR).
fn xattrRoundTrip(c: *Ctx, sub: []const u8, name: [:0]const u8, value: []const u8) Error!void {
    try c.create(c.dir, sub, "x\n");
    const path = try c.stepPath(sub);
    const set = setxattr(path, name, value.ptr, value.len, 0, 0);
    if (set != 0) return c.fail("setxattr {s}: {f}", .{ name, errnoOf(set) });
    var buf: [256]u8 = undefined;
    const n = getxattr(path, name, &buf, buf.len, 0, 0);
    if (n < 0) return c.fail("getxattr {s}: {f}", .{ name, errnoOf(n) });
    if (!std.mem.eql(u8, buf[0..@intCast(n)], value))
        return c.fail("getxattr {s}: {f}, not {f}", .{ name, std.zig.fmtString(buf[0..@intCast(n)]), std.zig.fmtString(value) });
    const rm = removexattr(path, name, 0);
    if (rm != 0) return c.fail("removexattr {s}: {f}", .{ name, errnoOf(rm) });
    const gone = getxattr(path, name, null, 0, 0, 0);
    if (gone >= 0) return c.fail("getxattr {s} after removexattr: still there", .{name});
    if (c_.errno(gone) != .NOATTR) return c.fail("getxattr {s} after removexattr: {f}, not ENOATTR", .{ name, errnoOf(gone) });
    try c.delete(c.dir, sub);
}

pub fn xattr(c: *Ctx) Error!void {
    try xattrRoundTrip(c, "xa", "com.example.t", "v");
}

/// The tag list Finder writes for a Red tag: a binary property list of
/// one string, "Red\n6".
const red_tag = "bplist00" ++ // header
    "\xa1\x01" ++ // object 0 at 8: an array of object 1
    "\x55Red\n6" ++ // object 1 at 10: a 5-character ASCII string
    "\x08\x0a" ++ // offset table at 16
    "\x00\x00\x00\x00\x00\x00\x01\x01" ++ // trailer: 1-byte offsets and refs
    "\x00\x00\x00\x00\x00\x00\x00\x02" ++ // 2 objects
    "\x00\x00\x00\x00\x00\x00\x00\x00" ++ // top object 0
    "\x00\x00\x00\x00\x00\x00\x00\x10"; // offset table at 16

pub fn tags(c: *Ctx) Error!void {
    try xattrRoundTrip(c, "tagged", "com.apple.metadata:_kMDItemUserTags", red_tag);
}

/// An fcntl write lock on 4 bytes: granted, or ENOTSUP (macOS 27.2's
/// smbfs refuses it locally); notes which.
pub fn fcntlLock(c: *Ctx) Error!void {
    try c.create(c.dir, "lk", "lock\n");
    {
        const f = try open(c, "lk");
        defer f.close(c.io);
        var fl: c_.Flock = .{ .start = 0, .len = 4, .pid = 0, .type = c_.F.WRLCK, .whence = 0 };
        const rc = c_.fcntl(f.handle, c_.F.SETLK, &fl);
        if (rc == 0) {
            fl.type = c_.F.UNLCK;
            const un = c_.fcntl(f.handle, c_.F.SETLK, &fl);
            if (un != 0) return failCall(c, "fcntl(F_SETLK, F_UNLCK)", un);
            c.note("granted", .{});
        } else if (c_.errno(rc) == .OPNOTSUPP) {
            c.note("ENOTSUP, as known", .{});
        } else return failCall(c, "fcntl(F_SETLK, F_WRLCK)", rc);
    }
    try c.delete(c.dir, "lk");
}

comptime {
    std.debug.assert(red_tag.len == 50);
}

// ----------------------------------------------------------------- client

const Io = std.Io;
const Dir = Io.Dir;
const cl = @import("client.zig");
const trees = @import("trees.zig");

pub const Saved = std.posix.termios;

/// Turns off the terminal's echo, returning the mode to restore.
pub fn quietStdin(f: Io.File) ?Saved {
    const t = std.posix.tcgetattr(f.handle) catch return null;
    var quiet = t;
    quiet.lflag.ECHO = false;
    std.posix.tcsetattr(f.handle, .FLUSH, quiet) catch return null;
    return t;
}

pub fn restoreStdin(f: Io.File, t: Saved) void {
    std.posix.tcsetattr(f.handle, .FLUSH, t) catch {};
}

/// Appends S percent-encoded for a URL's user or password part.
fn percentEncode(out: *std.ArrayList(u8), arena: std.mem.Allocator, s: []const u8) !void {
    for (s) |ch| switch (ch) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => try out.append(arena, ch),
        else => try out.print(arena, "%{X:0>2}", .{ch}),
    };
}

const Mounts = struct {
    pub_dir: []const u8,
    ro_dir: []const u8,
    pub_mounted: bool = false,
    ro_mounted: bool = false,
};

/// Mounts pub and ro with mount_smbfs, checks the connection, runs
/// rsync, ditto, and cp -c, then the steps, and unmounts.
pub fn client(e: *cl.Env) !void {
    const r = e.report;
    const base = try cl.tempDir(e);
    var m: Mounts = .{
        .pub_dir = try std.fs.path.join(e.arena, &.{ base, "pub" }),
        .ro_dir = try std.fs.path.join(e.arena, &.{ base, "ro" }),
    };
    const tree_dir = try std.fs.path.join(e.arena, &.{ base, "tree" });
    for ([_][]const u8{ m.pub_dir, m.ro_dir, tree_dir }) |d| Dir.cwd().createDirPath(e.io, d) catch |err|
        return r.fail("setup", "mkdir -p {s}: {s}", .{ d, @errorName(err) });
    // Mount points are removed only empty (never recursively: one still
    // mounted would take the share's files with it).
    defer {
        Dir.cwd().deleteTree(e.io, tree_dir) catch {};
        for ([_][]const u8{ m.pub_dir, m.ro_dir, base }) |d| Dir.cwd().deleteDir(e.io, d) catch {};
    }

    m.pub_mounted = try mount(e, "pub", m.pub_dir);
    m.ro_mounted = try mount(e, "ro", m.ro_dir);
    defer unmount(e, &m);
    if (!m.pub_mounted or !m.ro_mounted) return;

    try statshares(e, m.pub_dir);

    const pub_root = Dir.cwd().openDir(e.io, m.pub_dir, .{}) catch |err|
        return r.fail("setup", "open {s}: {s}", .{ m.pub_dir, @errorName(err) });
    defer pub_root.close(e.io);
    {
        const tree = try Dir.cwd().openDir(e.io, tree_dir, .{});
        defer tree.close(e.io);
        if (try trees.make(e.io, e.arena, tree)) |why| return r.fail("setup", "{s}", .{why});
    }
    const rsync_dst = try std.fmt.allocPrint(e.arena, "{s}/zsmbw-rsync/", .{m.pub_dir});
    if (cl.runStepTool(e, "rsync", &.{ "rsync", "-a", try std.fmt.allocPrint(e.arena, "{s}/", .{tree_dir}), rsync_dst })) |rsync| {
        if (rsync.ok()) cl.checkCopy(e, "rsync", tree_dir, pub_root, "zsmbw-rsync") else {
            pub_root.deleteTree(e.io, "zsmbw-rsync") catch {};
            r.fail("rsync", "rsync -a: {f}", .{cl.fmtRan(rsync)});
        }
    }
    if (cl.runStepTool(e, "ditto", &.{ "ditto", tree_dir, try std.fs.path.join(e.arena, &.{ m.pub_dir, "zsmbw-ditto" }) })) |ditto| {
        if (ditto.ok()) cl.checkCopy(e, "ditto", tree_dir, pub_root, "zsmbw-ditto") else {
            pub_root.deleteTree(e.io, "zsmbw-ditto") catch {};
            r.fail("ditto", "ditto: {f}", .{cl.fmtRan(ditto)});
        }
    }
    try cpClone(e, m.pub_dir, pub_root);

    try e.runSteps(e.gpa, e.io, m.pub_dir, m.ro_dir, r);
}

/// mount_smbfs //USER:PASSWORD@HOST:PORT/SHARE DIR; the password has no
/// other way in (a limit: test-only passwords).
fn mount(e: *cl.Env, share: []const u8, dir: []const u8) !bool {
    const o = e.options;
    // Room for the longest encoding first: growing would leave copies of
    // the password behind.
    const tail_max = "@:65535/".len + o.host.len + share.len;
    var url: std.ArrayList(u8) = try .initCapacity(e.arena, "//:".len + 3 * (o.user.len + e.password.len) + tail_max);
    const room = url.capacity;
    defer std.crypto.secureZero(u8, url.allocatedSlice());
    defer std.debug.assert(url.capacity == room);
    try url.appendSlice(e.arena, "//");
    try percentEncode(&url, e.arena, o.user);
    try url.append(e.arena, ':');
    try percentEncode(&url, e.arena, e.password);
    try url.print(e.arena, "@{s}:{d}/{s}", .{ o.host, o.port, share });
    const step = try std.fmt.allocPrint(e.arena, "mount-{s}", .{share});
    const ran = cl.runTool(e.arena, e.io, &.{ "mount_smbfs", "-N", url.items, dir }, null) catch |err| {
        e.report.fail(step, "mount_smbfs: {s}", .{@errorName(err)});
        return false;
    };
    if (!ran.ok()) {
        e.report.fail(step, "mount_smbfs: {f}", .{cl.fmtRan(ran)});
        return false;
    }
    e.report.pass(step, dir);
    return true;
}

fn unmount(e: *cl.Env, m: *Mounts) void {
    var failed: ?[]const u8 = null;
    for ([_]struct { bool, []const u8 }{ .{ m.pub_mounted, m.pub_dir }, .{ m.ro_mounted, m.ro_dir } }) |pair| {
        const mounted, const dir = pair;
        if (!mounted) continue;
        const ran = cl.runTool(e.arena, e.io, &.{ "umount", dir }, null) catch |err| {
            failed = @errorName(err);
            continue;
        };
        if (!ran.ok()) failed = std.fmt.allocPrint(e.arena, "umount {s}: {f}", .{ dir, cl.fmtRan(ran) }) catch "umount failed";
    }
    if (!m.pub_mounted and !m.ro_mounted) return;
    if (failed) |why| e.report.fail("unmount", "{s}", .{why}) else e.report.pass("unmount", "");
}

/// One "ATTRIBUTE VALUE" line of smbutil statshares.
const Attr = struct { name: []const u8, value: []const u8, line: []const u8 };

fn attrs(arena: std.mem.Allocator, text: []const u8) ![]Attr {
    var out: std.ArrayList(Attr) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var words: std.ArrayList([]const u8) = .empty;
        var it = std.mem.tokenizeAny(u8, line, " \t\r");
        while (it.next()) |w| try words.append(arena, w);
        if (words.items.len < 2) continue;
        try out.append(arena, .{
            .name = words.items[words.items.len - 2],
            .value = words.items[words.items.len - 1],
            .line = std.mem.trim(u8, line, " \t\r"),
        });
    }
    return out.items;
}

/// smbutil statshares -m DIR: SMB_VERSION SMB_3.1.1, and SIGNING_ON TRUE
/// or SMB_CURR_ENCRYPT_ALGORITHM other than OFF (AES-128-GCM seen on
/// macOS 27.2); a failure lists the lines it saw.
fn statshares(e: *cl.Env, dir: []const u8) !void {
    const r = e.report;
    const expect = @tagName(e.options.expect);
    const ran = cl.runTool(e.arena, e.io, &.{ "smbutil", "statshares", "-m", dir }, null) catch |err| {
        r.fail("dialect", "smbutil statshares: {s}", .{@errorName(err)});
        return r.fail(expect, "smbutil statshares: {s}", .{@errorName(err)});
    };
    if (!ran.ok()) {
        r.fail("dialect", "smbutil statshares: {f}", .{cl.fmtRan(ran)});
        return r.fail(expect, "smbutil statshares: {f}", .{cl.fmtRan(ran)});
    }
    const all = try attrs(e.arena, ran.stdout);
    var version: ?[]const u8 = null;
    var found: ?[]const u8 = null;
    var seen: std.ArrayList(u8) = .empty;
    const needle = switch (e.options.expect) {
        .signed => "SIGN",
        .encrypted => "ENCRYPT",
    };
    for (all) |a| {
        if (std.mem.eql(u8, a.name, "SMB_VERSION")) version = a.value;
        if (std.mem.indexOf(u8, a.name, needle) == null) continue;
        try seen.print(e.arena, "{s}{s}", .{ if (seen.items.len == 0) "" else " | ", a.line });
        const hit = switch (e.options.expect) {
            .signed => std.mem.eql(u8, a.name, "SIGNING_ON") and std.mem.eql(u8, a.value, "TRUE"),
            .encrypted => std.mem.eql(u8, a.name, "SMB_CURR_ENCRYPT_ALGORITHM") and !std.mem.eql(u8, a.value, "OFF"),
        };
        if (hit and found == null) found = a.line;
    }
    if (version) |v| {
        if (std.mem.eql(u8, v, "SMB_3.1.1")) r.pass("dialect", v) else r.fail("dialect", "SMB_VERSION {s}", .{v});
    } else r.fail("dialect", "statshares has no SMB_VERSION line", .{});
    if (found) |line| r.pass(expect, line) else r.fail(expect, "statshares lines naming {s}: {s}", .{ needle, if (seen.items.len == 0) "none" else seen.items });
}

/// cp -c of f1.txt (a clone request), compared.
fn cpClone(e: *cl.Env, pub_dir: []const u8, pub_root: Dir) !void {
    const r = e.report;
    const name = "zsmbw-cp-c.txt";
    defer pub_root.deleteFile(e.io, name) catch {};
    const ran = cl.runStepTool(e, "cp-c", &.{
        "cp",
        "-c",
        try std.fs.path.join(e.arena, &.{ pub_dir, "f1.txt" }),
        try std.fs.path.join(e.arena, &.{ pub_dir, name }),
    }) orelse return;
    if (!ran.ok()) return r.fail("cp-c", "cp -c: {f}", .{cl.fmtRan(ran)});
    const got = pub_root.readFileAlloc(e.io, name, e.arena, .limited(64)) catch |err|
        return r.fail("cp-c", "read {s}: {s}", .{ name, @errorName(err) });
    if (!std.mem.eql(u8, got, "file 1\n")) return r.fail("cp-c", "{s} holds {f}", .{ name, std.zig.fmtString(got) });
    pub_root.deleteFile(e.io, name) catch |err| return r.fail("cp-c", "delete {s}: {s}", .{ name, @errorName(err) });
    r.pass("cp-c", "");
}

test "errno names print once prefixed" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("copyfile: ENOTSUP", try std.fmt.bufPrint(&buf, "copyfile: {f}", .{Errno{ .e = .OPNOTSUPP }}));
    try std.testing.expectEqualStrings("flock: EAGAIN", try std.fmt.bufPrint(&buf, "flock: {f}", .{Errno{ .e = .AGAIN }}));
}

test "URL user parts are percent-encoded" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var out: std.ArrayList(u8) = .empty;
    try percentEncode(&out, arena_state.allocator(), "p@ss:w/rd é~");
    try std.testing.expectEqualStrings("p%40ss%3Aw%2Frd%20%C3%A9~", out.items);
}

test "statshares lines give their last two words" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const text =
        \\SHARE                         ATTRIBUTE TYPE                VALUE
        \\pub
        \\                              SMB_VERSION                   SMB_3.1.1
        \\                              SIGNING_ON                    TRUE
    ;
    const got = try attrs(arena_state.allocator(), text);
    try std.testing.expectEqual(@as(usize, 3), got.len);
    try std.testing.expectEqualStrings("SMB_VERSION", got[1].name);
    try std.testing.expectEqualStrings("SMB_3.1.1", got[1].value);
    try std.testing.expectEqualStrings("TRUE", got[2].value);
}
