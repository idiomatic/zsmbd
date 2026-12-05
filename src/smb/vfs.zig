//! POSIX file system access for SMB: path resolution confined to a share root,
//! stat → SMB attribute mapping, directory listing, and errno → NTSTATUS.

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const Allocator = std.mem.Allocator;
const proto = @import("proto.zig");
const Status = proto.Status;

const is_linux = builtin.os.tag == .linux;
const is_darwin = builtin.os.tag.isDarwin();

extern "c" fn close(fd: c_int) c_int;
extern "c" fn dup(fd: c_int) c_int;
extern "c" fn fsync(fd: c_int) c_int;

pub const Fd = c_int;

pub const Error = error{
    NotFound,
    PathNotFound,
    Exists,
    AccessDenied,
    NotDir,
    IsDir,
    NotEmpty,
    NoSpace,
    NameTooLong,
    ReadOnlyFs,
    Invalid,
    TooManyFiles,
    CrossDevice,
    Io,
    OutOfMemory,
};

fn mapErrno(e: c.E) Error {
    return switch (e) {
        .NOENT => error.NotFound,
        .EXIST => error.Exists,
        .ACCES, .PERM => error.AccessDenied,
        .NOTDIR => error.NotDir,
        .ISDIR => error.IsDir,
        .NOTEMPTY => error.NotEmpty,
        .NOSPC, .DQUOT => error.NoSpace,
        .NAMETOOLONG => error.NameTooLong,
        .ROFS => error.ReadOnlyFs,
        .LOOP => error.AccessDenied,
        .MFILE, .NFILE => error.TooManyFiles,
        .INVAL => error.Invalid,
        .NOMEM => error.OutOfMemory,
        .XDEV => error.CrossDevice,
        else => error.Io,
    };
}

pub fn status(err: anyerror) u32 {
    return switch (err) {
        error.NotFound => Status.object_name_not_found,
        error.PathNotFound => Status.object_path_not_found,
        error.Exists => Status.object_name_collision,
        error.AccessDenied => Status.access_denied,
        error.NotDir => Status.not_a_directory,
        error.IsDir => Status.file_is_a_directory,
        error.NotEmpty => Status.directory_not_empty,
        error.NoSpace => Status.disk_full,
        error.NameTooLong => Status.name_too_long,
        error.ReadOnlyFs => Status.media_write_protected,
        error.Invalid => Status.invalid_parameter,
        error.TooManyFiles => Status.too_many_opened_files,
        error.OutOfMemory => Status.insufficient_resources,
        error.CrossDevice => Status.not_same_device,
        error.Malformed => Status.invalid_parameter,
        else => Status.unexpected_io_error,
    };
}

inline fn check(rc: c_int) Error!void {
    if (rc == -1) return mapErrno(c.errno(rc));
}

pub const Kind = enum { file, dir, symlink, other };

pub const Info = struct {
    dev: u64,
    ino: u64,
    kind: Kind,
    mode: u32,
    nlink: u32,
    size: u64,
    alloc: u64,
    /// NT times (100ns since 1601).
    atime: u64,
    mtime: u64,
    ctime: u64,
    btime: u64,

    pub fn isDir(i: Info) bool {
        return i.kind == .dir;
    }

    /// DOS attributes for an entry (name is the final path component).
    pub fn attributes(i: Info, name: []const u8) u32 {
        var a: u32 = 0;
        if (i.kind == .dir) a |= proto.Attr.directory else a |= proto.Attr.archive;
        if (i.kind != .dir and i.mode & 0o222 == 0) a |= proto.Attr.readonly;
        if (name.len > 1 and name[0] == '.' and !std.mem.eql(u8, name, "..")) a |= proto.Attr.hidden;
        return a;
    }

    /// The 64-bit SMB file ID: the inode number on the share root's
    /// device (`root_dev`), and for a file system mounted inside the share,
    /// a fixed hash of device and inode with the top bit set, so that IDs
    /// stay unique and stable across mounts.
    pub fn fileId(i: Info, root_dev: u64) u64 {
        if (i.dev == root_dev) return i.ino;
        return (1 << 63) | (mix(i.dev ^ mix(i.ino)) >> 1);
    }
};

/// SplitMix64's finalizer; fixed here so that file IDs never change with
/// the standard library's hashes.
fn mix(x: u64) u64 {
    var z = x +% 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) *% 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) *% 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

fn ts(sec: anytype, nsec: anytype) u64 {
    return proto.unixToNt(@intCast(sec), @intCast(nsec));
}

fn kindOf(mode: u32) Kind {
    return switch (mode & 0o170000) {
        0o040000 => .dir,
        0o100000 => .file,
        0o120000 => .symlink,
        else => .other,
    };
}

fn fromStat(st: *const c.Stat) Info {
    const mode: u32 = @intCast(st.mode);
    const mt = st.mtime();
    const bt = if (@hasDecl(c.Stat, "birthtime")) st.birthtime() else mt;
    return .{
        .dev = @bitCast(@as(i64, st.dev)),
        .ino = @intCast(st.ino),
        .kind = kindOf(mode),
        .mode = mode,
        .nlink = @intCast(st.nlink),
        .size = @intCast(@max(st.size, 0)),
        .alloc = @as(u64, @intCast(@max(st.blocks, 0))) * 512,
        .atime = ts(st.atime().sec, st.atime().nsec),
        .mtime = ts(mt.sec, mt.nsec),
        .ctime = ts(st.ctime().sec, st.ctime().nsec),
        .btime = ts(bt.sec, bt.nsec),
    };
}

fn fromStatx(st: *const std.os.linux.Statx) Info {
    const mode: u32 = st.mode;
    const bt = if (st.mask.BTIME) st.btime else if (st.ctime.sec < st.mtime.sec) st.ctime else st.mtime;
    return .{
        .dev = (@as(u64, st.dev_major) << 32) | st.dev_minor,
        .ino = st.ino,
        .kind = kindOf(mode),
        .mode = mode,
        .nlink = st.nlink,
        .size = st.size,
        .alloc = st.blocks * 512,
        .atime = ts(st.atime.sec, st.atime.nsec),
        .mtime = ts(st.mtime.sec, st.mtime.nsec),
        .ctime = ts(st.ctime.sec, st.ctime.nsec),
        .btime = ts(bt.sec, bt.nsec),
    };
}

const AT_EMPTY_PATH = 0x1000;

fn statxMask() std.os.linux.STATX {
    return .{ .TYPE = true, .MODE = true, .NLINK = true, .UID = true, .GID = true, .ATIME = true, .MTIME = true, .CTIME = true, .INO = true, .SIZE = true, .BLOCKS = true, .BTIME = true };
}

pub fn statFd(fd: Fd) Error!Info {
    if (is_linux) {
        var st: std.os.linux.Statx = undefined;
        try check(c.statx(fd, "", AT_EMPTY_PATH, statxMask(), &st));
        return fromStatx(&st);
    } else {
        var st: c.Stat = undefined;
        try check(c.fstat(fd, &st));
        return fromStat(&st);
    }
}

/// `name` in `dirfd`, following a final symlink.
pub fn statAt(dirfd: Fd, name: [*:0]const u8) Error!Info {
    return statFlags(dirfd, name, 0);
}

/// `name` in `dirfd`; a final symlink is reported as one.
pub fn lstatAt(dirfd: Fd, name: [*:0]const u8) Error!Info {
    return statFlags(dirfd, name, c.AT.SYMLINK_NOFOLLOW);
}

pub fn statPath(path: [:0]const u8) Error!Info {
    return statAt(c.AT.FDCWD, path.ptr);
}

pub fn lstatPath(path: [:0]const u8) Error!Info {
    return lstatAt(c.AT.FDCWD, path.ptr);
}

/// Whether nothing is at `path` (a final symlink is something).
pub fn absent(path: [:0]const u8) bool {
    _ = lstatPath(path) catch |e| return e == error.NotFound;
    return false;
}

fn statFlags(dirfd: Fd, name: [*:0]const u8, flags: u32) Error!Info {
    if (is_linux) {
        var st: std.os.linux.Statx = undefined;
        try check(c.statx(dirfd, name, flags, statxMask(), &st));
        return fromStatx(&st);
    } else {
        var st: c.Stat = undefined;
        try check(c.fstatat(dirfd, name, &st, @intCast(flags)));
        return fromStat(&st);
    }
}

pub const OpenMode = enum {
    read,
    read_write,

    fn flags(m: OpenMode) c.O {
        return .{
            .ACCMODE = switch (m) {
                .read => .RDONLY,
                .read_write => .RDWR,
            },
            .CLOEXEC = true,
            .NOFOLLOW = true,
        };
    }
};

/// Open an existing file, never through a final symlink.
pub fn openFile(path: [:0]const u8, mode: OpenMode) Error!Fd {
    return open(path, mode.flags());
}

/// Create a file that must not exist yet (mode 0666 less the umask).
pub fn createFile(path: [:0]const u8, mode: OpenMode) Error!Fd {
    var o = mode.flags();
    o.CREAT = true;
    o.EXCL = true;
    return open(path, o);
}

pub fn openDir(path: [:0]const u8) Error!Fd {
    return open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true });
}

fn open(path: [:0]const u8, o: c.O) Error!Fd {
    while (true) {
        const fd = c.openat(c.AT.FDCWD, path.ptr, o, @as(c_uint, 0o666));
        if (fd >= 0) return fd;
        const e = c.errno(fd);
        if (e != .INTR) return mapErrno(e);
    }
}

pub fn closeFd(fd: Fd) void {
    _ = close(fd);
}

pub fn mkdir(path: [:0]const u8) Error!void {
    try check(c.mkdirat(c.AT.FDCWD, path.ptr, 0o777));
}

/// Remove a file (not a directory).
pub fn unlink(path: [:0]const u8) Error!void {
    try check(c.unlinkat(c.AT.FDCWD, path.ptr, 0));
}

/// Remove an empty directory.
pub fn rmdir(path: [:0]const u8) Error!void {
    try check(c.unlinkat(c.AT.FDCWD, path.ptr, c.AT.REMOVEDIR));
}

pub fn rename(old: [:0]const u8, new: [:0]const u8) Error!void {
    try check(c.renameat(c.AT.FDCWD, old.ptr, c.AT.FDCWD, new.ptr));
}

/// `rename` that fails with `error.Exists` rather than replace `new`, even
/// if `new` appears after the caller looked. A file system that can't do
/// that atomically gets a plain rename.
pub fn renameNew(old: [:0]const u8, new: [:0]const u8) Error!void {
    if (is_linux) {
        const linux = std.os.linux;
        const rc = linux.renameat2(c.AT.FDCWD, old.ptr, c.AT.FDCWD, new.ptr, .{ .NOREPLACE = true });
        switch (linux.errno(rc)) {
            .SUCCESS => return,
            .INVAL, .NOSYS => {},
            else => |e| return mapErrno(@fromBackingInt(@intCast(@backingInt(e)))),
        }
    } else if (is_darwin) {
        const RENAME_EXCL: c_uint = 0x4;
        if (renamex_np(old.ptr, new.ptr, RENAME_EXCL) == 0) return;
        switch (c.errno(@as(c_int, -1))) {
            .OPNOTSUPP, .INVAL => {},
            else => |e| return mapErrno(e),
        }
    }
    return rename(old, new);
}

extern "c" fn renamex_np(from: [*:0]const u8, to: [*:0]const u8, flags: c_uint) c_int;

/// Offsets and sizes come from clients; POSIX takes a signed 64-bit off_t.
fn checkRange(off: u64, len: usize) Error!void {
    const max: u64 = std.math.maxInt(i64);
    if (off > max or len > max - off) return error.Invalid;
}

pub fn pread(fd: Fd, buf: []u8, off: u64) Error!usize {
    try checkRange(off, buf.len);
    while (true) {
        const n = c.pread(fd, buf.ptr, buf.len, @intCast(off));
        if (n >= 0) return @intCast(n);
        const e = c.errno(n);
        if (e == .INTR) continue;
        return mapErrno(e);
    }
}

pub fn pwriteAll(fd: Fd, buf: []const u8, off: u64) Error!void {
    try checkRange(off, buf.len);
    var done: usize = 0;
    while (done < buf.len) {
        const n = c.pwrite(fd, buf[done..].ptr, buf.len - done, @intCast(off + done));
        if (n < 0) {
            const e = c.errno(n);
            if (e == .INTR) continue;
            return mapErrno(e);
        }
        done += @intCast(n);
    }
}

pub fn truncate(fd: Fd, size: u64) Error!void {
    try checkRange(size, 0);
    try check(c.ftruncate(fd, @intCast(size)));
}

pub fn sync(fd: Fd) Error!void {
    try check(fsync(fd));
}

pub fn chmod(fd: Fd, mode: u32) Error!void {
    try check(c.fchmod(fd, @intCast(mode & 0o7777)));
}

/// Refuses a symlink on every platform (macOS would change the link's own
/// mode), then asks the libc not to follow one either. glibc and musl
/// implement that flag through /proc: without it, glibc reports the flag
/// unsupported and musl reports ENOENT, and the plain call is used, with
/// the check above as the only guard (the file really being gone fails
/// that call the same way).
pub fn chmodPath(path: [:0]const u8, mode: u32) Error!void {
    if ((try lstatPath(path)).kind == .symlink) return error.AccessDenied;
    const m: c.mode_t = @intCast(mode & 0o7777);
    const rc = c.fchmodat(c.AT.FDCWD, path.ptr, m, c.AT.SYMLINK_NOFOLLOW);
    if (rc != -1) return;
    const e = c.errno(rc);
    if (!flagUnsupported(e)) return mapErrno(e);
    try check(c.fchmodat(c.AT.FDCWD, path.ptr, m, 0));
}

fn flagUnsupported(e: c.E) bool {
    const op = if (@hasField(c.E, "OPNOTSUPP")) e == .OPNOTSUPP else false;
    const ns = if (@hasField(c.E, "NOTSUP")) e == .NOTSUP else false;
    return op or ns or e == .NOENT;
}

fn timespecs(atime_nt: ?u64, mtime_nt: ?u64) [2]c.timespec {
    return .{ timespec(atime_nt), timespec(mtime_nt) };
}

fn timespec(nt: ?u64) c.timespec {
    const u = proto.ntToUnix(nt orelse return c.UTIME.OMIT);
    return .{ .sec = @intCast(u.sec), .nsec = @intCast(u.nsec) };
}

/// Set access/modify times; null leaves a time unchanged.
pub fn setTimes(fd: Fd, atime_nt: ?u64, mtime_nt: ?u64) Error!void {
    const t = timespecs(atime_nt, mtime_nt);
    try check(c.futimens(fd, &t));
}

pub fn setTimesPath(path: [:0]const u8, atime_nt: ?u64, mtime_nt: ?u64) Error!void {
    const t = timespecs(atime_nt, mtime_nt);
    try check(c.utimensat(c.AT.FDCWD, path.ptr, &t, c.AT.SYMLINK_NOFOLLOW));
}

/// realpath(3) into an allocated string.
pub fn realpath(gpa: Allocator, path: [:0]const u8) Error![:0]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const r = c.realpath(path.ptr, &buf) orelse return mapErrno(c.errno(@as(c_int, -1)));
    return try gpa.dupeSentinel(u8, std.mem.sliceTo(r, 0), 0);
}

// ---------------------------------------------------------------- directory listing

pub fn listDir(gpa: Allocator, dirfd: Fd) Error![][]u8 {
    const o: c.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true };
    const fd = c.openat(dirfd, ".", o, @as(c_uint, 0));
    if (fd < 0) return mapErrno(c.errno(fd));
    const d = c.fdopendir(fd) orelse {
        _ = close(fd);
        return error.Io;
    };
    defer _ = c.closedir(d);
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |n| gpa.free(n);
        out.deinit(gpa);
    }
    while (true) {
        // readdir(3) ends and fails alike with null; only errno tells.
        c._errno().* = 0;
        const ent = c.readdir(d) orelse break;
        const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&ent.name)), 0);
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        // Room first, so a failed append can't strand the copy.
        try out.ensureUnusedCapacity(gpa, 1);
        out.appendAssumeCapacity(try gpa.dupe(u8, name));
    }
    const e = c._errno().*;
    if (e != 0) return mapErrno(@fromBackingInt(@intCast(e)));
    return out.toOwnedSlice(gpa);
}

pub fn freeList(gpa: Allocator, names: [][]u8) void {
    for (names) |n| gpa.free(n);
    gpa.free(names);
}

// ---------------------------------------------------------------- volume info

pub const VolInfo = struct { block_size: u64, total: u64, free: u64, avail: u64 };

const StatvfsLinux = extern struct {
    f_bsize: c_ulong,
    f_frsize: c_ulong,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: c_ulong,
    f_flag: c_ulong,
    f_namemax: c_ulong,
    __spare: [6]c_int,
};

const StatfsDarwin = extern struct {
    f_bsize: u32,
    f_iosize: i32,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [2]i32,
    f_owner: u32,
    f_type: u32,
    f_flags: u32,
    f_fssubtype: u32,
    f_fstypename: [16]u8,
    f_mntonname: [1024]u8,
    f_mntfromname: [1024]u8,
    f_flags_ext: u32,
    f_reserved: [7]u32,
};

const sys = struct {
    extern "c" fn fstatvfs(fd: c_int, buf: *StatvfsLinux) c_int;
    /// On x86_64 the plain symbol fills the legacy 32-bit `struct statfs`;
    /// the layout above is `fstatfs$INODE64`'s (aarch64 has only that one).
    const fstatfs = if (builtin.cpu.arch == .x86_64) private.@"fstatfs$INODE64" else private.fstatfs;
    const private = struct {
        extern "c" fn @"fstatfs$INODE64"(fd: c_int, buf: *StatfsDarwin) c_int;
        extern "c" fn fstatfs(fd: c_int, buf: *StatfsDarwin) c_int;
    };
};

pub fn volInfo(fd: Fd) Error!VolInfo {
    if (is_darwin) {
        var s: StatfsDarwin = undefined;
        try check(sys.fstatfs(fd, &s));
        return .{ .block_size = s.f_bsize, .total = s.f_blocks, .free = s.f_bfree, .avail = s.f_bavail };
    } else {
        var s: StatvfsLinux = undefined;
        try check(sys.fstatvfs(fd, &s));
        const bs: u64 = if (s.f_frsize != 0) s.f_frsize else s.f_bsize;
        return .{ .block_size = bs, .total = s.f_blocks, .free = s.f_bfree, .avail = s.f_bavail };
    }
}

// ---------------------------------------------------------------- path handling

pub const PathError = error{ Invalid, OutOfMemory };

/// Convert an SMB path (UTF-8 already, backslash separated, relative to the share)
/// into a normalized '/'-separated relative path. Rejects "..", stream names and
/// characters that are illegal in Windows names. Empty result = share root.
pub fn normalize(gpa: Allocator, smb_path: []const u8) PathError![]u8 {
    var p = smb_path;
    // The default data stream suffix refers to the file itself.
    if (std.ascii.endsWithIgnoreCase(p, "::$DATA")) p = p[0 .. p.len - 7];
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var it = std.mem.splitScalar(u8, p, '\\');
    while (it.next()) |comp| {
        if (comp.len == 0) continue;
        if (std.mem.eql(u8, comp, ".")) continue;
        if (std.mem.eql(u8, comp, "..")) return error.Invalid;
        for (comp) |ch| {
            if (ch < 0x20) return error.Invalid;
            switch (ch) {
                '/', ':', '*', '?', '"', '<', '>', '|' => return error.Invalid,
                else => {},
            }
        }
        if (out.items.len > 0) try out.append(gpa, '/');
        try out.appendSlice(gpa, comp);
    }
    return out.toOwnedSlice(gpa);
}

pub const Resolved = struct {
    /// Absolute host path (symlinks inside the share resolved).
    path: [:0]u8,
    /// When the last component is a symlink, the link's own host path
    /// (`path` is then its target's): deleting or renaming the name acts
    /// on the link, as Windows and Samba do.
    link: ?[:0]u8 = null,
    info: ?Info,

    pub fn deinit(r: Resolved, gpa: Allocator) void {
        gpa.free(r.path);
        if (r.link) |l| gpa.free(l);
    }

    /// The directory entry the name is: the link itself, or the file.
    pub fn entry(r: Resolved) [:0]const u8 {
        return r.link orelse r.path;
    }
};

/// Whether host path `p` is `root` or beneath it.
pub fn underRoot(root: []const u8, p: []const u8) bool {
    if (std.mem.eql(u8, root, "/")) return true;
    if (!std.mem.startsWith(u8, p, root)) return false;
    return p.len == root.len or p[root.len] == '/';
}

fn joinZ(gpa: Allocator, a: []const u8, b: []const u8) ![:0]u8 {
    if (a.len > 0 and a[a.len - 1] == '/') return std.fmt.allocPrintSentinel(gpa, "{s}{s}", .{ a, b }, 0);
    return std.fmt.allocPrintSentinel(gpa, "{s}/{s}", .{ a, b }, 0);
}

/// Case-insensitive match of a single component within `dir`, which has
/// no exact match. It lists the directory, so creating N names in one
/// costs O(N²); a case-insensitive volume (APFS by default) has already
/// answered, and is skipped.
fn findCaseless(gpa: Allocator, dir: [:0]const u8, name: []const u8) Error!?[]u8 {
    if (foldsCase(dir)) return null;
    const fd = openDir(dir) catch return null;
    defer closeFd(fd);
    const names = try listDir(gpa, fd);
    defer freeList(gpa, names);
    for (names) |n| {
        if (eqlFold(n, name)) return try gpa.dupe(u8, n);
    }
    return null;
}

/// Whether the volume holding `dir` is known to match names regardless of
/// case, so a lookup that missed missed every spelling (its folding is
/// wider than `eqlFold`'s ASCII). Only macOS says so (pathconf(2)); Linux
/// casefolding, per directory, is listed.
fn foldsCase(dir: [:0]const u8) bool {
    if (!is_darwin) return false;
    const _PC_CASE_SENSITIVE = 11;
    return pathconf(dir.ptr, _PC_CASE_SENSITIVE) == 0;
}

extern "c" fn pathconf(path: [*:0]const u8, name: c_int) c_long;

pub fn eqlFold(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

/// Whether `path` is strictly beneath `dir`, ignoring ASCII case. Host paths
/// keep each client's spelling, which on a case-insensitive file system
/// (APFS by default, Linux casefold) names one directory many ways, so
/// checks that only cost a spurious answer when wrong compare this way.
pub fn underFold(path: []const u8, dir: []const u8) bool {
    return path.len > dir.len and std.ascii.startsWithIgnoreCase(path, dir) and path[dir.len] == '/';
}

/// Resolve a normalized relative path inside `root` (an absolute realpath).
/// Missing final components yield `info == null`; missing intermediate
/// components yield error.PathNotFound. Symlinks are followed only when their
/// target stays inside the share.
pub fn resolve(gpa: Allocator, root: []const u8, rel: []const u8) Error!Resolved {
    var cur: [:0]u8 = try gpa.dupeSentinel(u8, root, 0);
    errdefer gpa.free(cur);
    if (rel.len == 0) return .{ .path = cur, .info = try statPath(cur) };
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |comp| {
        const last = it.peek() == null;
        const next = try resolveEntry(gpa, root, cur, comp, last);
        gpa.free(cur);
        if (last) return next;
        // A directory reached through a link is named by its own path.
        if (next.link) |l| gpa.free(l);
        cur = next.path;
        const i = next.info orelse return error.PathNotFound;
        if (i.kind != .dir) return error.PathNotFound;
    }
    unreachable; // `rel` has at least one component
}

/// The entry `name` of directory `dir`, matched case-insensitively when
/// no exact match exists, and followed when it is a symlink that stays in
/// the share (keeping the link's own path in `link`). The returned paths
/// are the caller's.
fn resolveEntry(gpa: Allocator, root: []const u8, dir: [:0]const u8, name: []const u8, last: bool) Error!Resolved {
    var path = try joinZ(gpa, dir, name);
    errdefer gpa.free(path);
    var info: ?Info = lstatPath(path) catch |e| switch (e) {
        error.NotFound => null,
        error.NotDir => return error.PathNotFound,
        else => |x| return x,
    };
    if (info == null) if (try findCaseless(gpa, dir, name)) |real| {
        defer gpa.free(real);
        const p = try joinZ(gpa, dir, real);
        gpa.free(path);
        path = p;
        info = lstatPath(path) catch null;
    };
    const i = info orelse return .{ .path = path, .info = null };
    if (i.kind != .symlink) return .{ .path = path, .info = i };
    // A dangling or looping link is absent: it can't be opened.
    const target = realpath(gpa, path) catch return if (last) error.NotFound else error.PathNotFound;
    errdefer gpa.free(target);
    if (!underRoot(root, target)) return error.AccessDenied;
    return .{ .path = target, .link = path, .info = try statPath(target) };
}

pub fn basename(p: []const u8) []const u8 {
    const i = std.mem.lastIndexOfScalar(u8, p, '/') orelse return p;
    return p[i + 1 ..];
}

pub fn dirname(p: []const u8) []const u8 {
    const i = std.mem.lastIndexOfScalar(u8, p, '/') orelse return ".";
    if (i == 0) return "/";
    return p[0..i];
}

// ---------------------------------------------------------------- wildcard matching

fn lower(ch: u8) u8 {
    return std.ascii.toLower(ch);
}

/// Longest pattern or name `wildcardMatch` considers; longer ones never
/// match. A component is at most 255 UTF-16 units, so 1024 UTF-8 bytes.
pub const max_match_len = 1024;

/// Windows-style wildcard match (case-insensitive), including DOS wildcards
/// `<` (DOS_STAR), `>` (DOS_QM) and `"` (DOS_DOT).
///
/// The pattern comes from the client, so this runs in O(pattern × name) time
/// with a table, never backtracking (a recursive matcher is exponential on
/// patterns like `*a*a*a*a*b`).
pub fn wildcardMatch(pat: []const u8, name: []const u8) bool {
    if (pat.len == 0 or std.mem.eql(u8, pat, "*") or std.mem.eql(u8, pat, "*.*")) return true;
    if (pat.len > max_match_len or name.len > max_match_len) return false;
    const n = name.len;
    const last_dot = std.mem.lastIndexOfScalar(u8, name, '.');
    // next[j]: pat[i+1..] matches name[j..]; cur[j]: pat[i..] matches name[j..].
    var a: [max_match_len + 1]bool = undefined;
    var b: [max_match_len + 1]bool = undefined;
    var next = a[0 .. n + 1];
    var cur = b[0 .. n + 1];
    @memset(next, false);
    next[n] = true; // the empty pattern matches only the empty name
    var i = pat.len;
    while (i > 0) {
        i -= 1;
        switch (pat[i]) {
            '*' => {
                var acc = false;
                var j = n + 1;
                while (j > 0) {
                    j -= 1;
                    acc = acc or next[j];
                    cur[j] = acc;
                }
            },
            '<' => {
                // Zero or more characters, up to and including the final '.'.
                var acc = false;
                var j = n + 1;
                while (j > 0) {
                    j -= 1;
                    if (last_dot) |l| if (j == l) {
                        acc = false;
                    };
                    acc = acc or next[j];
                    cur[j] = acc;
                }
            },
            '?' => for (cur, 0..) |*m, j| {
                m.* = j < n and next[j + 1];
            },
            '>' => for (cur, 0..) |*m, j| {
                m.* = if (j == n or name[j] == '.') next[j] else next[j + 1];
            },
            '"' => for (cur, 0..) |*m, j| {
                m.* = if (j == n) next[j] else name[j] == '.' and next[j + 1];
            },
            else => |ch| for (cur, 0..) |*m, j| {
                m.* = j < n and lower(ch) == lower(name[j]) and next[j + 1];
            },
        }
        std.mem.swap([]bool, &next, &cur);
    }
    return next[0];
}

test "chmodPath refuses a symlink" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.symLink(std.testing.io, "target", "link", .{});
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(std.testing.io, &buf)];
    const link = try std.fmt.allocPrintSentinel(gpa, "{s}/link", .{dir}, 0);
    defer gpa.free(link);
    try std.testing.expectError(error.AccessDenied, chmodPath(link, 0o644));
}

test "chmodPath changes a regular file's mode" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "art.txt", .data = "hal" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(std.testing.io, &buf)];
    const path = try std.fmt.allocPrintSentinel(gpa, "{s}/art.txt", .{dir}, 0);
    defer gpa.free(path);
    try chmodPath(path, 0o600);
    try std.testing.expectEqual(@as(u32, 0o600), (try lstatPath(path)).mode & 0o7777);
    try chmodPath(path, 0o644);
    try std.testing.expectEqual(@as(u32, 0o644), (try lstatPath(path)).mode & 0o7777);
    const gone = try std.fmt.allocPrintSentinel(gpa, "{s}/gone.txt", .{dir}, 0);
    defer gpa.free(gone);
    try std.testing.expectError(error.NotFound, chmodPath(gone, 0o644));
}

test "a cross-device rename is STATUS_NOT_SAME_DEVICE, so clients copy" {
    try std.testing.expectEqual(Status.not_same_device, status(mapErrno(.XDEV)));
}

test "file IDs stay unique across nested mounts" {
    var a = std.mem.zeroes(Info);
    a.dev = 25;
    a.ino = 34;
    var b = a;
    b.dev = 26;
    try std.testing.expectEqual(@as(u64, 34), a.fileId(25));
    try std.testing.expect(b.fileId(25) != a.fileId(25));
    try std.testing.expect(b.fileId(25) >> 63 == 1);
    try std.testing.expectEqual(b.fileId(25), b.fileId(25));
    var d = b;
    d.ino = 35;
    try std.testing.expect(d.fileId(25) != b.fileId(25));
}

test "volume sizes are plausible" {
    // A struct layout that doesn't match the call reads garbage here.
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    buf[n] = 0;
    const fd = try openDir(buf[0..n :0]);
    defer closeFd(fd);
    const v = try volInfo(fd);
    try std.testing.expect(v.block_size >= 512 and v.block_size <= 1 << 20 and std.math.isPowerOfTwo(v.block_size));
    try std.testing.expect(v.total > 0 and v.free <= v.total and v.avail <= v.free);
}

test "renameNew never replaces" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    const gpa = std.testing.allocator;
    const a = try std.fmt.allocPrintSentinel(gpa, "{s}/a", .{buf[0..n]}, 0);
    defer gpa.free(a);
    const b = try std.fmt.allocPrintSentinel(gpa, "{s}/b", .{buf[0..n]}, 0);
    defer gpa.free(b);
    const c2 = try std.fmt.allocPrintSentinel(gpa, "{s}/c", .{buf[0..n]}, 0);
    defer gpa.free(c2);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "a", .data = "a" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "b", .data = "b" });
    try std.testing.expectError(error.Exists, renameNew(a, b));
    try renameNew(a, c2);
    try std.testing.expectError(error.NotFound, lstatPath(a));
}

test "underFold ignores case and needs a separator" {
    try std.testing.expect(underFold("/srv/Data/x", "/srv/data"));
    try std.testing.expect(underFold("/srv/data/x/y", "/SRV/DATA"));
    try std.testing.expect(!underFold("/srv/data", "/srv/data"));
    try std.testing.expect(!underFold("/srv/database", "/srv/data"));
}

test "wildcards" {
    try std.testing.expect(wildcardMatch("*", "abc"));
    try std.testing.expect(wildcardMatch("*.TXT", "notes.txt"));
    try std.testing.expect(!wildcardMatch("*.txt", "notes.doc"));
    try std.testing.expect(wildcardMatch("a?c", "abc"));
    try std.testing.expect(wildcardMatch("<.txt", "x.y.txt"));
    try std.testing.expect(wildcardMatch("Foo", "foo"));
}

test "normalize" {
    const gpa = std.testing.allocator;
    const a = try normalize(gpa, "\\dir\\sub\\file.txt");
    defer gpa.free(a);
    try std.testing.expectEqualStrings("dir/sub/file.txt", a);
    try std.testing.expectError(error.Invalid, normalize(gpa, "a\\..\\b"));
    try std.testing.expectError(error.Invalid, normalize(gpa, "file:stream"));
    const b = try normalize(gpa, "file::$DATA");
    defer gpa.free(b);
    try std.testing.expectEqualStrings("file", b);
}

/// The original recursive matcher, kept as a reference for the fuzz test.
fn matchSlow(pat: []const u8, name: []const u8) bool {
    if (pat.len == 0) return name.len == 0;
    switch (pat[0]) {
        '*' => {
            var i: usize = 0;
            while (i <= name.len) : (i += 1) if (matchSlow(pat[1..], name[i..])) return true;
            return false;
        },
        '<' => {
            var i: usize = 0;
            while (i <= name.len) : (i += 1) {
                if (matchSlow(pat[1..], name[i..])) return true;
                if (i < name.len and name[i] == '.' and std.mem.indexOfScalar(u8, name[i + 1 ..], '.') == null) {
                    return matchSlow(pat[1..], name[i..]);
                }
            }
            return false;
        },
        '?' => return name.len > 0 and matchSlow(pat[1..], name[1..]),
        '>' => {
            if (name.len == 0 or name[0] == '.') return matchSlow(pat[1..], name);
            return matchSlow(pat[1..], name[1..]);
        },
        '"' => {
            if (name.len == 0) return matchSlow(pat[1..], name);
            return name[0] == '.' and matchSlow(pat[1..], name[1..]);
        },
        else => return name.len > 0 and lower(pat[0]) == lower(name[0]) and matchSlow(pat[1..], name[1..]),
    }
}

const fuzz = @import("../shared/fuzz.zig");

test "fuzz: wildcardMatch agrees with the reference matcher" {
    try fuzz.run({}, struct {
        fn one(_: void, in: []const u8) !void {
            // "pattern\x00name", both short enough for the slow matcher.
            const z = std.mem.indexOfScalar(u8, in, 0) orelse in.len;
            const pat = in[0..@min(z, 12)];
            const name = if (z < in.len) in[z + 1 .. @min(in.len, z + 1 + 16)] else "";
            const fast = wildcardMatch(pat, name);
            const ref = pat.len == 0 or std.mem.eql(u8, pat, "*") or std.mem.eql(u8, pat, "*.*") or matchSlow(pat, name);
            try std.testing.expectEqual(ref, fast);
        }
    }.one, &.{ "*.txt\x00notes.txt", "<.txt\x00x.y.txt", "a?c\x00abc", "\"*>\x00a.b.c", "*a*a*\x00aaaa.a", "<\"<\x00.." });
}

test "wildcardMatch is fast on backtracking patterns" {
    const pat = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
    const name: [200]u8 = @splat('a');
    try std.testing.expect(!wildcardMatch(pat, &name));
    const dos: [1000]u8 = @splat('<');
    const long: [1000]u8 = @splat('x');
    try std.testing.expect(!wildcardMatch(&dos, &long ++ "."));
}

test "fuzz: normalize never yields a path that leaves the share" {
    try fuzz.run({}, struct {
        fn one(_: void, in: []const u8) !void {
            const p = normalize(std.testing.allocator, in) catch return;
            defer std.testing.allocator.free(p);
            if (p.len == 0) return; // the share root
            var it = std.mem.splitScalar(u8, p, '/');
            while (it.next()) |comp| {
                try std.testing.expect(comp.len > 0 and !std.mem.eql(u8, comp, "..") and !std.mem.eql(u8, comp, "."));
                try std.testing.expect(std.mem.indexOfAny(u8, comp, ":\\*?\"<>|") == null);
            }
        }
    }.one, &.{ "\\dir\\sub\\file.txt", "a\\..\\b", "file::$DATA", "\\\\.\\x", "a/b" });
}

test "client offsets beyond off_t are refused, not trapped" {
    try std.testing.expectError(error.Invalid, pread(-1, &.{}, std.math.maxInt(u64)));
    try std.testing.expectError(error.Invalid, pwriteAll(-1, "x", std.math.maxInt(i64)));
    try std.testing.expectError(error.Invalid, truncate(-1, 1 << 63));
}

test "times NT can't hold saturate rather than trap" {
    try std.testing.expectEqual(@as(u64, 0), ts(std.math.minInt(i64), 0));
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), ts(std.math.maxInt(i64), 999_999_999));
    try std.testing.expectEqual(proto.nt_epoch_delta, ts(0, 0));
}

test "a name in another case resolves to the file" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "Hal.txt", .data = "hal" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const root = buf[0..try tmp.dir.realPath(std.testing.io, &buf)];
    const r = try resolve(gpa, root, "hal.TXT");
    defer r.deinit(gpa);
    try std.testing.expect(r.info != null);
    const none = try resolve(gpa, root, "art.txt");
    defer none.deinit(gpa);
    try std.testing.expect(none.info == null);
}
