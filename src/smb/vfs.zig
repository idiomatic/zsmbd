//! POSIX file system access for SMB: path resolution confined to a share root,
//! stat → SMB attribute mapping, directory listing, and errno → NTSTATUS.
//!
//! The kernel never walks a path of more than one component, so a local
//! user who swaps a directory for a symlink can't send an operation outside
//! the share. Client names are resolved beneath the share root's descriptor
//! (`resolve`), symlinks followed here, and only when they stay inside the
//! share. Host paths an open keeps (`Open.path`, `Open.link`, pending
//! deletes) are physical, symlinks resolved when they were made, so each
//! later operation on one walks it again from `/`, one directory descriptor
//! at a time, following no symlink (`entryOf`), and acts on the last
//! component through its parent's descriptor (`unlinkat`, `renameat`,
//! `fstatat`, ...).

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const Allocator = std.mem.Allocator;
const proto = @import("proto.zig");
const fold = @import("../shared/fold.zig");
const trust = @import("../shared/trust.zig");
const Status = proto.Status;

const is_linux = builtin.os.tag == .linux;
const is_darwin = builtin.os.tag.isDarwin();

extern "c" fn close(fd: c_int) c_int;
extern "c" fn fsync(fd: c_int) c_int;
extern "c" fn fpathconf(fd: c_int, name: c_int) c_long;
extern "c" fn getattrlistat(fd: c_int, path: [*:0]const u8, attrs: *const AttrList, buf: *anyopaque, size: usize, options: c_ulong) c_int;
extern "c" fn renameatx_np(fromfd: c_int, from: [*:0]const u8, tofd: c_int, to: [*:0]const u8, flags: c_uint) c_int;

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

/// The result type of C function `f`.
fn Ret(comptime f: anytype) type {
    return @typeInfo(@TypeOf(f)).@"fn".return_type.?;
}

/// Call C function `f` until a signal doesn't interrupt it (EINTR, from a
/// handler installed without SA_RESTART): every system call here goes
/// through this, but close(2), which Linux finishes even when interrupted,
/// so that a retry could close another thread's new descriptor.
fn sys(comptime f: anytype, args: anytype) Error!Ret(f) {
    while (true) {
        const rc = @call(.auto, f, args);
        if (rc >= 0) return rc;
        const e = c.errno(rc);
        if (e != .INTR) return mapErrno(e);
    }
}

/// `sys` for a call whose result is only success or failure.
fn call(comptime f: anytype, args: anytype) Error!void {
    _ = try sys(f, args);
}

pub const Kind = enum { file, dir, symlink, other };

pub const Info = struct {
    dev: u64,
    ino: u64,
    kind: Kind,
    mode: u32,
    /// The owner's user ID.
    uid: u32,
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
        .uid = @intCast(st.uid),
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
        .uid = st.uid,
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
        try call(c.statx, .{ fd, "", AT_EMPTY_PATH, statxMask(), &st });
        return fromStatx(&st);
    } else {
        var st: c.Stat = undefined;
        try call(c.fstat, .{ fd, &st });
        return fromStat(&st);
    }
}

/// `name` in `dirfd`; a final symlink is reported as one, never followed.
pub fn lstatAt(dirfd: Fd, name: [*:0]const u8) Error!Info {
    if (is_linux) {
        var st: std.os.linux.Statx = undefined;
        try call(c.statx, .{ dirfd, name, c.AT.SYMLINK_NOFOLLOW, statxMask(), &st });
        return fromStatx(&st);
    } else {
        var st: c.Stat = undefined;
        try call(c.fstatat, .{ dirfd, name, &st, @as(u32, c.AT.SYMLINK_NOFOLLOW) });
        return fromStat(&st);
    }
}

/// The file or directory `name` in `dirfd`; a symlink there is refused.
pub fn statAt(dirfd: Fd, name: [*:0]const u8) Error!Info {
    const i = try lstatAt(dirfd, name);
    if (i.kind == .symlink) return error.AccessDenied;
    return i;
}

/// The file or directory at host path `path`; a symlink there (one
/// swapped in, as host paths are physical) is refused.
pub fn statPath(path: [:0]const u8) Error!Info {
    const i = try lstatPath(path);
    if (i.kind == .symlink) return error.AccessDenied;
    return i;
}

/// The entry at host path `path`; a final symlink is reported as one.
pub fn lstatPath(path: [:0]const u8) Error!Info {
    const e = try entryOf(path);
    defer e.close();
    return lstatAt(e.dir, e.name);
}

/// Whether nothing is at `path` (a final symlink is something).
pub fn absent(path: [:0]const u8) bool {
    _ = lstatPath(path) catch |e| return e == error.NotFound;
    return false;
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
            // A terminal swapped in is refused after the open; meanwhile
            // it mustn't become the server's controlling terminal.
            .NOCTTY = true,
        };
    }
};

fn openat(dirfd: Fd, name: [*:0]const u8, o: c.O) Error!Fd {
    return sys(c.openat, .{ dirfd, name, o, @as(c_uint, 0o666) });
}

/// Open the existing file `name` in `dirfd`, never through a symlink, and
/// only a regular file: anything else (a FIFO or a device swapped in since
/// the caller looked) is AccessDenied. Opened nonblocking, so a FIFO can't
/// wait for a writer, then made blocking again.
pub fn openAt(dirfd: Fd, name: [*:0]const u8, mode: OpenMode) Error!Fd {
    var o = mode.flags();
    o.NONBLOCK = true;
    const fd = try openat(dirfd, name, o);
    errdefer closeFd(fd);
    if ((try statFd(fd)).kind != .file) return error.AccessDenied;
    const fl = try sys(c.fcntl, .{ fd, @as(c_int, c.F.GETFL) });
    const nonblock: c_int = @bitCast(@as(u32, @bitCast(c.O{ .NONBLOCK = true })));
    _ = try sys(c.fcntl, .{ fd, @as(c_int, c.F.SETFL), fl & ~nonblock });
    return fd;
}

/// Create the file `name` in `dirfd`, which must not exist yet (mode 0666
/// less the umask).
pub fn createAt(dirfd: Fd, name: [*:0]const u8, mode: OpenMode) Error!Fd {
    var o = mode.flags();
    o.CREAT = true;
    o.EXCL = true;
    return openat(dirfd, name, o);
}

/// Open the directory `name` in `dirfd` for listing, never through a symlink.
pub fn openDirAt(dirfd: Fd, name: [*:0]const u8) Error!Fd {
    return openat(dirfd, name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true });
}

pub fn mkdirAt(dirfd: Fd, name: [*:0]const u8) Error!void {
    try call(c.mkdirat, .{ dirfd, name, @as(c.mode_t, 0o777) });
}

/// Open the existing file at host path `path`.
pub fn openFile(path: [:0]const u8, mode: OpenMode) Error!Fd {
    const e = try entryOf(path);
    defer e.close();
    return openAt(e.dir, e.name, mode);
}

/// Create the file at host path `path`, which must not exist yet.
pub fn createFile(path: [:0]const u8, mode: OpenMode) Error!Fd {
    const e = try entryOf(path);
    defer e.close();
    return createAt(e.dir, e.name, mode);
}

/// Open the directory at host path `path` for listing.
pub fn openDir(path: [:0]const u8) Error!Fd {
    const e = try entryOf(path);
    defer e.close();
    return openDirAt(e.dir, e.name);
}

pub fn closeFd(fd: Fd) void {
    _ = close(fd);
}

pub fn mkdir(path: [:0]const u8) Error!void {
    const e = try entryOf(path);
    defer e.close();
    try mkdirAt(e.dir, e.name);
}

/// Remove a file or a symlink (not a directory).
pub fn unlink(path: [:0]const u8) Error!void {
    const e = try entryOf(path);
    defer e.close();
    try unlinkEntry(e);
}

/// Remove an empty directory (a final symlink is NotDir).
pub fn rmdir(path: [:0]const u8) Error!void {
    const e = try entryOf(path);
    defer e.close();
    try rmdirEntry(e);
}

/// Remove the file or symlink (not a directory) `e` names.
pub fn unlinkEntry(e: Entry) Error!void {
    try call(c.unlinkat, .{ e.dir, e.name, @as(c_uint, 0) });
}

/// Remove the empty directory `e` names (a symlink there is NotDir).
pub fn rmdirEntry(e: Entry) Error!void {
    try call(c.unlinkat, .{ e.dir, e.name, @as(c_uint, c.AT.REMOVEDIR) });
}

/// What `e` names, a final symlink itself.
pub fn lstatEntry(e: Entry) Error!Info {
    return lstatAt(e.dir, e.name);
}

pub fn rename(old: [:0]const u8, new: [:0]const u8) Error!void {
    const from = try entryOf(old);
    defer from.close();
    const to = try entryOf(new);
    defer to.close();
    try renameEntry(from, to);
}

/// Rename entry `from` to `to`, replacing what is there.
pub fn renameEntry(from: Entry, to: Entry) Error!void {
    try call(c.renameat, .{ from.dir, from.name, to.dir, to.name });
}

/// `rename` that fails with `error.Exists` rather than replace `new`, even
/// if `new` appears after the caller looked. A file system that can't do
/// that atomically gets a plain rename.
pub fn renameNew(old: [:0]const u8, new: [:0]const u8) Error!void {
    const from = try entryOf(old);
    defer from.close();
    const to = try entryOf(new);
    defer to.close();
    try renameNewEntry(from, to);
}

/// `renameNew` of entry `from` to `to`.
pub fn renameNewEntry(from: Entry, to: Entry) Error!void {
    if (is_linux) {
        const linux = std.os.linux;
        while (true) {
            const rc = linux.renameat2(from.dir, from.name, to.dir, to.name, .{ .NOREPLACE = true });
            switch (linux.errno(rc)) {
                .SUCCESS => return,
                .INTR => continue,
                .INVAL, .NOSYS => break,
                else => |e| return mapErrno(@fromBackingInt(@intCast(@backingInt(e)))),
            }
        }
    } else if (is_darwin) {
        const RENAME_EXCL: c_uint = 0x4;
        while (true) {
            if (renameatx_np(from.dir, from.name, to.dir, to.name, RENAME_EXCL) == 0) return;
            switch (c.errno(@as(c_int, -1))) {
                .INTR => continue,
                .OPNOTSUPP, .INVAL => break,
                else => |e| return mapErrno(e),
            }
        }
    }
    try call(c.renameat, .{ from.dir, from.name, to.dir, to.name });
}

/// Offsets and sizes come from clients; POSIX takes a signed 64-bit off_t.
fn checkRange(off: u64, len: u64) Error!void {
    const max: u64 = std.math.maxInt(i64);
    if (off > max or len > max - off) return error.Invalid;
}

pub fn pread(fd: Fd, buf: []u8, off: u64) Error!usize {
    try checkRange(off, buf.len);
    return @intCast(try sys(c.pread, .{ fd, buf.ptr, buf.len, @as(c.off_t, @intCast(off)) }));
}

pub fn pwriteAll(fd: Fd, buf: []const u8, off: u64) Error!void {
    try checkRange(off, buf.len);
    var done: usize = 0;
    while (done < buf.len) {
        const n = try sys(c.pwrite, .{ fd, buf[done..].ptr, buf.len - done, @as(c.off_t, @intCast(off + done)) });
        done += @intCast(n);
    }
}

pub fn truncate(fd: Fd, size: u64) Error!void {
    try checkRange(size, 0);
    try call(c.ftruncate, .{ fd, @as(c.off_t, @intCast(size)) });
}

pub fn sync(fd: Fd) Error!void {
    try call(fsync, .{fd});
}

extern "c" fn sync_file_range(fd: c_int, off: i64, n: i64, flags: c_uint) c_int;

/// Start writing `len` bytes at `off` to disk, without waiting for them
/// (Linux's `sync_file_range` with `SYNC_FILE_RANGE_WRITE`), so a later
/// fsync finds them written; elsewhere nothing. Best effort: callers
/// ignore a failure, which leaves the data to the kernel's own writeback.
pub fn startWriteback(fd: Fd, off: u64, len: u64) Error!void {
    try checkRange(off, len);
    // A length of 0 would mean "to the end of the file".
    if (!is_linux or len == 0) return;
    const sync_file_range_write = 2;
    try call(sync_file_range, .{ fd, @as(i64, @intCast(off)), @as(i64, @intCast(len)), @as(c_uint, sync_file_range_write) });
}

pub fn chmod(fd: Fd, mode: u32) Error!void {
    try call(c.fchmod, .{ fd, @as(c.mode_t, @intCast(mode & 0o7777)) });
}

/// Change the mode of the file at host path `path`, never through a
/// symlink (refused, also on macOS, where the link's own mode would
/// change). Through a descriptor when the file opens (always, as root);
/// else `fchmodat(AT_SYMLINK_NOFOLLOW)`, which glibc and musl implement
/// through fchmodat2 (Linux 6.6) or /proc. Where neither is there, the
/// change is refused: the plain call would follow a symlink swapped in
/// after the check.
pub fn chmodPath(path: [:0]const u8, mode: u32) Error!void {
    return chmodAt(path, mode, null);
}

/// A file's identity: what an open found at a name, to tell whether the
/// name still holds it.
pub const Ident = struct { dev: u64, ino: u64 };

/// `chmodPath` of the file an open found, `id`: refused when the name
/// now holds another (a hard link to a file elsewhere, say, renamed in).
pub fn chmodPathOf(path: [:0]const u8, mode: u32, id: Ident) Error!void {
    return chmodAt(path, mode, id);
}

/// Refuses `info` unless it is `id`'s file (any, without one).
fn expectIdent(info: Info, id: ?Ident) Error!void {
    const want = id orelse return;
    if (info.dev != want.dev or info.ino != want.ino) return error.AccessDenied;
}

fn chmodAt(path: [:0]const u8, mode: u32, id: ?Ident) Error!void {
    const e = try entryOf(path);
    defer e.close();
    const st = try lstatAt(e.dir, e.name);
    if (st.kind == .symlink) return error.AccessDenied;
    try expectIdent(st, id);
    const m: c.mode_t = @intCast(mode & 0o7777);
    // NONBLOCK: a FIFO swapped in would otherwise wait for a writer.
    var o = OpenMode.read.flags();
    o.NONBLOCK = true;
    if (openat(e.dir, e.name, o)) |fd| {
        defer closeFd(fd);
        // What was opened, not only what was there a moment before.
        try expectIdent(try statFd(fd), id);
        return chmod(fd, mode);
    } else |err| if (err != error.AccessDenied) return err;
    // Limit: without a descriptor, a swap between the check and the call
    // goes unseen; only files the server can't open take this way.
    call(c.fchmodat, .{ e.dir, e.name, m, @as(c_uint, c.AT.SYMLINK_NOFOLLOW) }) catch |err| {
        const unsupported = err == error.Io or err == error.NotFound;
        if (!unsupported) return err;
        // musl says ENOENT without /proc: tell that from a file gone.
        _ = try lstatAt(e.dir, e.name);
        return error.AccessDenied;
    };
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
    try call(c.futimens, .{ fd, &t });
}

/// `setTimes` on host path `path`, never through a final symlink.
pub fn setTimesPath(path: [:0]const u8, atime_nt: ?u64, mtime_nt: ?u64) Error!void {
    return setTimesAt(path, atime_nt, mtime_nt, null);
}

/// `setTimesPath` of the file an open found, `id` (see `chmodPathOf`).
pub fn setTimesPathOf(path: [:0]const u8, atime_nt: ?u64, mtime_nt: ?u64, id: Ident) Error!void {
    return setTimesAt(path, atime_nt, mtime_nt, id);
}

fn setTimesAt(path: [:0]const u8, atime_nt: ?u64, mtime_nt: ?u64, id: ?Ident) Error!void {
    const t = timespecs(atime_nt, mtime_nt);
    const e = try entryOf(path);
    defer e.close();
    // Limit: a swap between this check and the call goes unseen (no
    // descriptor: the server couldn't open the file).
    try expectIdent(try lstatAt(e.dir, e.name), id);
    try call(c.utimensat, .{ e.dir, e.name, &t, @as(u32, c.AT.SYMLINK_NOFOLLOW) });
}

pub const RootError = Error || error{
    /// The path goes through a symlink another user could have put there.
    UntrustedLink,
};

/// The physical path of a share's configured directory `path` (relative
/// to the current directory, or absolute), resolved as realpath(3) does,
/// but walked a component at a time from `/`, following a symlink only
/// where root or the server's own user put it (shared/trust.zig): one in
/// a directory another user can write is UntrustedLink, so a user who
/// can write beside a share's root can't swap the root for a link to
/// anywhere else. So is one at or beneath any of `shares` (other shares'
/// physical roots), where those shares' clients can move a link even into
/// a directory root owns. Never a client's path.
pub fn shareRoot(gpa: Allocator, path: []const u8, shares: []const []const u8) RootError![:0]u8 {
    if (path.len == 0) return error.NotFound;
    const self: u32 = @intCast(c.geteuid());
    var phys: std.ArrayList(u8) = .empty;
    defer phys.deinit(gpa);
    if (path[0] == '/') {
        try phys.append(gpa, '/');
    } else {
        var cwd: [std.fs.max_path_bytes]u8 = undefined;
        const r = c.getcwd(&cwd, cwd.len) orelse return error.Io;
        try phys.appendSlice(gpa, std.mem.sliceTo(r, 0));
    }
    var todo = try gpa.dupe(u8, path);
    defer gpa.free(todo);
    var pos: usize = 0;
    var dir = try openStrict(phys.items);
    defer closeFd(dir);
    var links: usize = 0;
    var buf: [max_name + 1]u8 = undefined;
    while (pos < todo.len) {
        const left = todo[pos..];
        const cut = std.mem.indexOfScalar(u8, left, '/');
        const comp = if (cut) |k| left[0..k] else left;
        const rest_at = if (cut) |k| pos + k + 1 else todo.len;
        pos = rest_at;
        if (comp.len == 0 or std.mem.eql(u8, comp, ".")) continue;
        if (std.mem.eql(u8, comp, "..")) {
            // `phys` is physical, so its parent is lexical.
            const slash = std.mem.lastIndexOfScalar(u8, phys.items, '/').?;
            phys.shrinkRetainingCapacity(@max(slash, 1));
            const up = try openStrict(phys.items);
            closeFd(dir);
            dir = up;
            continue;
        }
        var name = try nameZ(&buf, comp);
        const i = try lstatAt(dir, name);
        name = storedName(dir, name, &buf);
        switch (i.kind) {
            .dir => {
                const next = try step(dir, name);
                closeFd(dir);
                dir = next;
                if (phys.items.len > 1) try phys.append(gpa, '/');
                try phys.appendSlice(gpa, name);
            },
            .symlink => {
                const d = try statFd(dir);
                if (!trust.linksTrusted(d.uid, d.mode, self)) return error.UntrustedLink;
                // A share's clients can move a link there.
                for (shares) |other| if (underRoot(other, phys.items)) return error.UntrustedLink;
                links += 1;
                if (links > max_links) return error.AccessDenied;
                var target: [std.fs.max_path_bytes]u8 = undefined;
                const n: usize = @intCast(try sys(c.readlinkat, .{ dir, name, &target, target.len }));
                if (n == 0 or n == target.len) return error.NotFound;
                // The target, then what was left after the link.
                const next = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ target[0..n], todo[rest_at..] });
                gpa.free(todo);
                todo = next;
                pos = 0;
                if (target[0] == '/') {
                    phys.clearRetainingCapacity();
                    try phys.append(gpa, '/');
                    const top = try openStrict("/");
                    closeFd(dir);
                    dir = top;
                }
            },
            .file, .other => return error.NotDir,
        }
    }
    return gpa.dupeSentinel(u8, phys.items, 0);
}

// ---------------------------------------------------------------- directory listing

pub fn listDir(gpa: Allocator, dirfd: Fd) Error![][]u8 {
    const fd = try openat(dirfd, ".", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true });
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

const statfs_sys = struct {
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
        try call(statfs_sys.fstatfs, .{ fd, &s });
        return .{ .block_size = s.f_bsize, .total = s.f_blocks, .free = s.f_bfree, .avail = s.f_bavail };
    } else {
        var s: StatvfsLinux = undefined;
        try call(statfs_sys.fstatvfs, .{ fd, &s });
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

/// Longest single name a walk takes: NAME_MAX is 255 bytes on Linux, and
/// APFS allows 255 UTF-16 units, up to 765 bytes of UTF-8.
pub const max_name = 1024;

/// Symlinks one resolution follows at most, as Linux's MAXSYMLINKS; a
/// longer chain is a loop, and absent.
pub const max_links = 40;

/// Darwin's O_EXEC, which with O_DIRECTORY is O_SEARCH (no field in `c.O`).
const O_EXEC: u32 = 0x40000000;

/// Flags opening a directory only to walk through it: no read access
/// needed (Linux's O_PATH, Darwin's O_SEARCH), and never a symlink.
fn walkFlags() c.O {
    var o: c.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
    if (is_linux) o.PATH = true;
    if (is_darwin) o = @bitCast(@as(u32, @bitCast(o)) | O_EXEC);
    return o;
}

/// The directory `name` in `dirfd`, opened to walk through. A symlink
/// there is AccessDenied (whatever error the platform gives for it).
fn step(dirfd: Fd, name: [*:0]const u8) Error!Fd {
    return walkOpen(dirfd, name) catch |e| switch (e) {
        error.AccessDenied, error.NotDir => {
            const i = lstatAt(dirfd, name) catch return e;
            return if (i.kind == .symlink) error.AccessDenied else e;
        },
        else => e,
    };
}

/// `name` in `dirfd` opened with `walkFlags`; where a macOS kernel refuses
/// O_EXEC, read-only instead (which needs read permission on it).
fn walkOpen(dirfd: Fd, name: [*:0]const u8) Error!Fd {
    return openat(dirfd, name, walkFlags()) catch |e| switch (e) {
        error.Invalid => if (is_darwin) openat(dirfd, name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }) else e,
        else => e,
    };
}

/// `comp` with a NUL after it, in `buf`.
fn nameZ(buf: *[max_name + 1]u8, comp: []const u8) Error![:0]const u8 {
    if (comp.len > max_name) return error.NameTooLong;
    @memcpy(buf[0..comp.len], comp);
    buf[comp.len] = 0;
    return buf[0..comp.len :0];
}

/// Absolute directory path `path`, opened to walk through by walking it
/// from `/` a component at a time, following no symlink.
pub fn openStrict(path: []const u8) Error!Fd {
    if (path.len == 0 or path[0] != '/') return error.Invalid;
    var fd = try walkOpen(c.AT.FDCWD, "/");
    errdefer closeFd(fd);
    var buf: [max_name + 1]u8 = undefined;
    var it = std.mem.tokenizeScalar(u8, path, '/');
    while (it.next()) |comp| {
        if (std.mem.eql(u8, comp, ".") or std.mem.eql(u8, comp, "..")) return error.Invalid;
        const next = try step(fd, try nameZ(&buf, comp));
        closeFd(fd);
        fd = next;
    }
    return fd;
}

/// A directory entry named by a host path: its directory, open to walk
/// through, and its name there (`.` for `/`).
pub const Entry = struct {
    dir: Fd,
    name: [:0]const u8,

    pub fn close(e: Entry) void {
        closeFd(e.dir);
    }
};

/// The entry absolute host path `path` names, its directory reached by
/// `openStrict`. Host paths are physical, so a symlink on the way was
/// swapped in since, and fails the walk; the final component is the
/// caller's to follow or not.
pub fn entryOf(path: [:0]const u8) Error!Entry {
    if (path.len == 0 or path[0] != '/') return error.Invalid;
    var end = path.len;
    while (end > 1 and path[end - 1] == '/') end -= 1;
    if (end != path.len) return error.Invalid;
    const slash = std.mem.lastIndexOfScalar(u8, path, '/').?;
    const name = path[slash + 1 ..];
    if (name.len == 0) return .{ .dir = try openStrict("/"), .name = "." };
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.Invalid;
    if (name.len > max_name) return error.NameTooLong;
    return .{ .dir = try openStrict(path[0..@max(slash, 1)]), .name = name };
}

pub const Resolved = struct {
    /// Absolute host path, physical (symlinks inside the share resolved).
    path: [:0]u8,
    /// When the last component is a symlink, the link's own host path
    /// (`path` is then its target's): deleting or renaming the name acts
    /// on the link, as Windows and Samba do.
    link: ?[:0]u8 = null,
    info: ?Info,
    /// The directory holding `path`'s entry, open to walk through (and the
    /// caller's to act in: a later CREATE opens or makes `name` here), and
    /// `name`, the entry's name in it: `.` for the share root.
    dir: Fd,
    name: [:0]const u8,

    pub fn deinit(r: Resolved, gpa: Allocator) void {
        closeFd(r.dir);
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

/// Case-insensitive match of a single component within `dirfd`, which has
/// no exact match. It lists the directory, so creating N names in one
/// costs O(N²); a case-insensitive volume (APFS by default) has already
/// answered, and is skipped.
fn findCaseless(gpa: Allocator, dirfd: Fd, name: []const u8) Error!?[]u8 {
    if (foldsCase(dirfd)) return null;
    const names = listDir(gpa, dirfd) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return null,
    };
    defer freeList(gpa, names);
    for (names) |n| {
        if (eqlFold(n, name)) return try gpa.dupe(u8, n);
    }
    return null;
}

/// getattrlist(2)'s request: which attributes, by group.
const AttrList = extern struct {
    bitmapcount: u16 = 5,
    reserved: u16 = 0,
    commonattr: u32 = 0,
    volattr: u32 = 0,
    dirattr: u32 = 0,
    fileattr: u32 = 0,
    forkattr: u32 = 0,
};

/// The name existing entry `name` in `dirfd` has on disk, in `buf` (which
/// `name` may point into). macOS volumes find a name in either Unicode
/// normalization (APFS, HFS+), and by default in any case, so a host path
/// built from clients' spellings could name one file many ways, which
/// checks comparing paths (an open beneath a directory being renamed, a
/// pending delete's name) would miss; built from the names stored, each
/// file has one. Elsewhere, or when the volume can't say, `name`.
fn storedName(dirfd: Fd, name: [:0]const u8, buf: *[max_name + 1]u8) [:0]const u8 {
    if (!is_darwin) return name;
    const ATTR_CMN_NAME = 0x1;
    const FSOPT_NOFOLLOW = 0x1;
    // A length, an attrreference_t (offset from itself, and the length
    // with its NUL), then the name.
    var out: [12 + max_name + 1]u8 align(4) = undefined;
    const req: AttrList = .{ .commonattr = ATTR_CMN_NAME };
    _ = sys(getattrlistat, .{ dirfd, name.ptr, &req, &out, out.len, FSOPT_NOFOLLOW }) catch return name;
    const off = std.mem.readInt(i32, out[4..8], .little);
    const len = std.mem.readInt(u32, out[8..12], .little);
    if (off < 0 or len < 1 or len - 1 > max_name) return name;
    const start = 4 + @as(usize, @intCast(off));
    if (start + len > out.len) return name;
    const stored = out[start..][0 .. len - 1];
    if (stored.len == 0 or std.mem.indexOfAny(u8, stored, "/\x00") != null) return name;
    @memcpy(buf[0..stored.len], stored);
    buf[stored.len] = 0;
    return buf[0..stored.len :0];
}

/// Whether the volume holding `dirfd` is known to match names regardless
/// of case, so a lookup that missed missed every spelling (its folding,
/// with Unicode normalization, is wider than `eqlFold`'s). Only macOS
/// says so (fpathconf(2)); Linux casefolding, per directory, is listed.
fn foldsCase(dirfd: Fd) bool {
    if (!is_darwin) return false;
    const _PC_CASE_SENSITIVE = 11;
    return fpathconf(dirfd, _PC_CASE_SENSITIVE) == 0;
}

/// Whether `a` and `b` are the same name ignoring case: Unicode simple
/// case folding (fold.zig), invalid UTF-8 compared bytewise.
pub fn eqlFold(a: []const u8, b: []const u8) bool {
    return fold.eql(a, b);
}

/// Whether `path` is strictly beneath `dir`, ignoring case. Host paths
/// keep each client's spelling, which on a case-insensitive file system
/// (APFS by default, Linux casefold) names one directory many ways, so
/// checks that only cost a spurious answer when wrong compare this way.
pub fn underFold(path: []const u8, dir: []const u8) bool {
    const n = fold.prefixLen(path, dir) orelse return false;
    return n < path.len and path[n] == '/';
}

/// The share-relative path a symlink in directory `dir` (a physical host
/// path) with target `target` names; null when it leaves `root`. A `..`
/// before the target's first name pops a component of `dir`, which is
/// physical, so lexically. One after a name stays in the result for the
/// walk to take physically: that name may itself be a symlink, whose
/// `..` the kernel takes from the link's target, not lexically.
fn linkTarget(gpa: Allocator, root: []const u8, dir: []const u8, target: []const u8) Error!?[]u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(gpa);
    if (target.len == 0 or target[0] != '/') {
        var it = std.mem.tokenizeScalar(u8, dir, '/');
        while (it.next()) |p| try parts.append(gpa, p);
    }
    // Where the target's first name went into `parts`.
    var named: ?usize = null;
    // Where the first `..` kept went; the parts before it are physical.
    var kept: ?usize = null;
    var it = std.mem.tokenizeScalar(u8, target, '/');
    while (it.next()) |p| {
        if (std.mem.eql(u8, p, ".")) continue;
        if (std.mem.eql(u8, p, "..")) {
            if (named == null) {
                _ = parts.pop();
                continue;
            }
            if (kept == null) kept = parts.items.len;
        } else if (named == null) named = parts.items.len;
        try parts.append(gpa, p);
    }
    const physical = parts.items[0 .. kept orelse parts.items.len];
    var abs: std.ArrayList(u8) = .empty;
    defer abs.deinit(gpa);
    for (physical) |p| {
        try abs.append(gpa, '/');
        try abs.appendSlice(gpa, p);
    }
    if (abs.items.len == 0) try abs.append(gpa, '/');
    if (!underRoot(root, abs.items)) return null;
    for (parts.items[physical.len..]) |p| {
        try abs.append(gpa, '/');
        try abs.appendSlice(gpa, p);
    }
    const rest = std.mem.trimStart(u8, if (std.mem.eql(u8, root, "/")) abs.items[1..] else abs.items[@min(root.len + 1, abs.items.len)..], "/");
    // A `..` straight after the root's own name, a physical directory,
    // leaves the share.
    if (std.mem.eql(u8, rest, "..") or std.mem.startsWith(u8, rest, "../")) return null;
    return try gpa.dupe(u8, rest);
}

/// Resolve a normalized relative path inside `root` (an absolute, physical
/// path): beneath a descriptor for the root, one component at a time.
/// Missing final components yield `info == null`; missing intermediate
/// components yield error.PathNotFound. Symlinks are followed (by
/// readlinkat and a walk from the root, never by the kernel) only when
/// their target stays inside the share; one that leaves is AccessDenied,
/// and a dangling or looping one is absent.
pub fn resolve(gpa: Allocator, root: []const u8, rel: []const u8) Error!Resolved {
    var w: Walk = .{ .gpa = gpa, .root = root, .root_fd = try openStrict(root) };
    defer w.deinit();
    return w.run(rel);
}

/// `resolve` beneath `root_fd`, a descriptor for `root` held open since
/// the tree was connected (`Server.holdRoot`), so the root isn't walked
/// from `/` again; the walk borrows it, and a result for the root itself
/// gets a copy.
pub fn resolveAt(gpa: Allocator, root: []const u8, root_fd: Fd, rel: []const u8) Error!Resolved {
    var w: Walk = .{ .gpa = gpa, .root = root, .root_fd = root_fd, .borrowed = true };
    defer w.deinit();
    return w.run(rel);
}

/// A copy of descriptor `fd`, closed on exec.
pub fn dupFd(fd: Fd) Error!Fd {
    return sys(c.fcntl, .{ fd, c.F.DUPFD_CLOEXEC, @as(c_int, 0) });
}

/// Walks started again at the root, counted in tests only, so they can
/// check a walk's cost.
var restarts: usize = 0;

/// `resolve`'s state.
const Walk = struct {
    gpa: Allocator,
    root: []const u8,
    root_fd: Fd,
    /// `root_fd` is the caller's (`resolveAt`): never closed here.
    borrowed: bool = false,
    /// The directory reached, `root_fd` or one of its own.
    dir: Fd = -1,
    /// Its physical host path.
    phys: std.ArrayList(u8) = .empty,
    /// The device and inode of each directory below the root on `phys`,
    /// as the walk found them, so a `..` takes the kernel's parent and
    /// checks it is the one walked through (`up`).
    ids: std.ArrayList([2]u64) = .empty,
    /// The components to walk, '/'-separated, from `pos` on.
    todo: []u8 = &.{},
    pos: usize = 0,
    links: usize = 0,
    /// The final component was a symlink: what it leads to must exist.
    final_link: bool = false,
    link: ?[:0]u8 = null,

    fn deinit(w: *Walk) void {
        if (w.dir >= 0 and w.dir != w.root_fd) closeFd(w.dir);
        if (w.root_fd >= 0 and !w.borrowed) closeFd(w.root_fd);
        w.phys.deinit(w.gpa);
        w.ids.deinit(w.gpa);
        w.gpa.free(w.todo);
        if (w.link) |l| w.gpa.free(l);
    }

    /// Start (again) at the root, with `todo` left to walk, which it
    /// takes, failing or not.
    fn restart(w: *Walk, todo: []u8) !void {
        if (builtin.is_test) restarts += 1;
        w.phys.clearRetainingCapacity();
        w.ids.clearRetainingCapacity();
        w.phys.appendSlice(w.gpa, w.root) catch |e| {
            w.gpa.free(todo);
            return e;
        };
        if (w.dir >= 0 and w.dir != w.root_fd) closeFd(w.dir);
        w.dir = w.root_fd;
        w.gpa.free(w.todo);
        w.todo = todo;
        w.pos = 0;
    }

    /// The result: the entry `name` (null for the root) in `w.dir`; the
    /// walk gives up its directory and link.
    fn done(w: *Walk, name: ?[]const u8, info: ?Info) !Resolved {
        const path = if (name) |n| try joinZ(w.gpa, w.phys.items, n) else try w.gpa.dupeSentinel(u8, w.phys.items, 0);
        errdefer w.gpa.free(path);
        // The result owns its directory: a borrowed root is copied.
        const dir = if (w.dir == w.root_fd and w.borrowed) try dupFd(w.dir) else w.dir;
        if (w.dir == w.root_fd and !w.borrowed) w.root_fd = -1;
        w.dir = -1;
        const link = w.link;
        w.link = null;
        return .{
            .path = path,
            .link = link,
            .info = info,
            .dir = dir,
            .name = if (name) |n| path[path.len - n.len ..] else ".",
        };
    }

    /// The error for a missing component: intermediate, or of a final
    /// symlink's target.
    fn missing(w: *const Walk) Error {
        return if (w.final_link) error.NotFound else error.PathNotFound;
    }

    fn run(w: *Walk, rel: []const u8) Error!Resolved {
        try w.restart(try w.gpa.dupe(u8, rel));
        var buf: [max_name + 1]u8 = undefined;
        while (true) {
            const left = w.todo[w.pos..];
            if (left.len == 0) return w.done(null, try lstatAt(w.dir, "."));
            const cut = std.mem.indexOfScalar(u8, left, '/');
            const comp = if (cut) |k| left[0..k] else left;
            const rest = if (cut) |k| left[k + 1 ..] else left[left.len..];
            const last = cut == null;
            if (std.mem.eql(u8, comp, "..")) {
                try w.up(rest);
                continue;
            }
            var name = try nameZ(&buf, comp);
            var info: ?Info = lstatAt(w.dir, name) catch |e| switch (e) {
                error.NotFound => null,
                error.NotDir => return w.missing(),
                else => |x| return x,
            };
            if (info != null) name = storedName(w.dir, name, &buf);
            if (info == null) if (try findCaseless(w.gpa, w.dir, comp)) |real| {
                defer w.gpa.free(real);
                name = try nameZ(&buf, real);
                info = lstatAt(w.dir, name) catch null;
            };
            const i = info orelse {
                if (!last or w.final_link) return w.missing();
                return w.done(name, null);
            };
            if (i.kind == .symlink) {
                try w.follow(name, rest, last);
                continue;
            }
            if (last) return w.done(name, i);
            if (i.kind != .dir) return w.missing();
            const next = step(w.dir, name) catch |e| switch (e) {
                error.NotFound, error.NotDir => return w.missing(),
                else => |x| return x,
            };
            if (w.dir != w.root_fd) closeFd(w.dir);
            w.dir = next;
            if (w.phys.items.len > 1) try w.phys.append(w.gpa, '/');
            try w.phys.appendSlice(w.gpa, name);
            try w.ids.append(w.gpa, .{ i.dev, i.ino });
            w.pos = w.todo.len - rest.len;
        }
    }

    /// A `..` from a link's target, with `rest` left after it: the
    /// physical parent of the directory reached, the kernel's `..` when it
    /// is the directory the walk came through (so a chain of them costs one
    /// step each), else the walk starts again at the root with the parent's
    /// path, then `rest`. Above the share's root is AccessDenied, as for a
    /// target that leaves it.
    fn up(w: *Walk, rest: []const u8) Error!void {
        if (w.phys.items.len <= w.root.len) return error.AccessDenied;
        if (w.ids.items.len == w.physDepth()) fast: {
            const n = w.ids.items.len;
            const parent: Fd = if (n == 1) w.root_fd else p: {
                const fd = step(w.dir, "..") catch break :fast;
                const i = statFd(fd) catch {
                    closeFd(fd);
                    break :fast;
                };
                const want = w.ids.items[n - 2];
                if (i.dev != want[0] or i.ino != want[1]) {
                    closeFd(fd);
                    break :fast;
                }
                break :p fd;
            };
            if (w.dir != w.root_fd) closeFd(w.dir);
            w.dir = parent;
            w.ids.items.len = n - 1;
            const slash = std.mem.lastIndexOfScalar(u8, w.phys.items, '/').?;
            w.phys.items.len = if (n == 1) w.root.len else slash;
            w.pos = w.todo.len - rest.len;
            return;
        }
        const at = if (std.mem.eql(u8, w.root, "/")) w.phys.items[1..] else w.phys.items[w.root.len + 1 ..];
        const parent = if (std.mem.lastIndexOfScalar(u8, at, '/')) |k| at[0..k] else at[0..0];
        const todo = if (parent.len == 0)
            try w.gpa.dupe(u8, rest)
        else if (rest.len == 0)
            try w.gpa.dupe(u8, parent)
        else
            try std.fmt.allocPrint(w.gpa, "{s}/{s}", .{ parent, rest });
        try w.restart(todo);
    }

    /// How many components `phys` has below the root.
    fn physDepth(w: *const Walk) usize {
        const below = w.phys.items[w.root.len..];
        return std.mem.count(u8, below, "/") + @intFromBool(std.mem.eql(u8, w.root, "/") and below.len > 0);
    }

    /// Follow the symlink `name` in `w.dir`, with `rest` left after it:
    /// the walk starts again at the root with its target, then `rest`.
    fn follow(w: *Walk, name: [:0]const u8, rest: []const u8, last: bool) Error!void {
        if (last and !w.final_link) {
            w.final_link = true;
            w.link = try joinZ(w.gpa, w.phys.items, name);
        }
        w.links += 1;
        if (w.links > max_links) return if (w.final_link) error.NotFound else error.PathNotFound;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const n = sys(c.readlinkat, .{ w.dir, name, &buf, buf.len }) catch return w.missing();
        const len: usize = @intCast(n);
        if (len == 0 or len == buf.len) return w.missing();
        const target = try linkTarget(w.gpa, w.root, w.phys.items, buf[0..len]) orelse return error.AccessDenied;
        defer w.gpa.free(target);
        const todo = if (rest.len == 0)
            try w.gpa.dupe(u8, target)
        else if (target.len == 0)
            try w.gpa.dupe(u8, rest)
        else
            try std.fmt.allocPrint(w.gpa, "{s}/{s}", .{ target, rest });
        try w.restart(todo);
    }
};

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

/// Longest pattern or name `wildcardMatch` considers; longer ones never
/// match. A component is at most 255 UTF-16 units, so 1024 UTF-8 bytes.
pub const max_match_len = 1024;

/// Windows-style wildcard match (case-insensitive: Unicode simple case
/// folding), including DOS wildcards `<` (DOS_STAR), `>` (DOS_QM) and `"`
/// (DOS_DOT). `?` and `>` stand for one code point.
///
/// The pattern comes from the client, so this runs in O(pattern × name) time
/// with a table, never backtracking (a recursive matcher is exponential on
/// patterns like `*a*a*a*a*b`).
pub fn wildcardMatch(pat: []const u8, name: []const u8) bool {
    if (pat.len == 0 or std.mem.eql(u8, pat, "*") or std.mem.eql(u8, pat, "*.*")) return true;
    if (pat.len > max_match_len or name.len > max_match_len) return false;
    // A string has no more units than bytes.
    var pbuf: [max_match_len]fold.Unit = undefined;
    var nbuf: [max_match_len]fold.Unit = undefined;
    return matchUnits(fold.units(pat, &pbuf).?, fold.units(name, &nbuf).?);
}

fn matchUnits(pat: []const fold.Unit, name: []const fold.Unit) bool {
    const n = name.len;
    const last_dot = std.mem.lastIndexOfScalar(fold.Unit, name, '.');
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
            else => |u| for (cur, 0..) |*m, j| {
                m.* = j < n and u == name[j] and next[j + 1];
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

test "startWriteback works on a written file, and fsync follows it" {
    // docs/reference.md, Protocol, Writeback.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "art.bin", .data = "" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    buf[n] = 0;
    const dir = try openDir(buf[0..n :0]);
    defer closeFd(dir);
    const fd = try openAt(dir, "art.bin", .read_write);
    defer closeFd(fd);
    const data: [64 * 1024]u8 = @splat(0x5a);
    try pwriteAll(fd, &data, 4096);
    try startWriteback(fd, 4096, data.len);
    try sync(fd);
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
    try std.testing.expect(underFold("/srv/\u{c9}t\u{c9}/x", "/srv/\u{e9}t\u{e9}"));
    try std.testing.expect(underFold("/srv/\u{212A}/x", "/srv/k"));
}

test "wildcards" {
    try std.testing.expect(wildcardMatch("*", "abc"));
    try std.testing.expect(wildcardMatch("*.TXT", "notes.txt"));
    try std.testing.expect(!wildcardMatch("*.txt", "notes.doc"));
    try std.testing.expect(wildcardMatch("a?c", "abc"));
    try std.testing.expect(wildcardMatch("<.txt", "x.y.txt"));
    try std.testing.expect(wildcardMatch("Foo", "foo"));
    // Unicode case, and `?` as one code point however many bytes.
    try std.testing.expect(wildcardMatch("\u{c9}T\u{c9}.*", "\u{e9}t\u{e9}.txt"));
    try std.testing.expect(wildcardMatch("caf?", "caf\u{e9}"));
    try std.testing.expect(!wildcardMatch("caf??", "caf\u{e9}"));
    try std.testing.expect(wildcardMatch("*\u{212A}", "ok"));
    try std.testing.expect(!wildcardMatch("stra\u{df}e", "strasse"));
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
fn matchSlow(pat: []const fold.Unit, name: []const fold.Unit) bool {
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
                if (i < name.len and name[i] == '.' and std.mem.indexOfScalar(fold.Unit, name[i + 1 ..], '.') == null) {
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
        else => return name.len > 0 and pat[0] == name[0] and matchSlow(pat[1..], name[1..]),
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
            var pbuf: [12]fold.Unit = undefined;
            var nbuf: [16]fold.Unit = undefined;
            const pu = fold.units(pat, &pbuf).?;
            const nu = fold.units(name, &nbuf).?;
            const ref = pat.len == 0 or std.mem.eql(u8, pat, "*") or std.mem.eql(u8, pat, "*.*") or matchSlow(pu, nu);
            try std.testing.expectEqual(ref, fast);
        }
    }.one, &.{ "*.txt\x00notes.txt", "<.txt\x00x.y.txt", "a?c\x00abc", "\"*>\x00a.b.c", "*a*a*\x00aaaa.a", "<\"<\x00..", "\xc3\x89?\x00\xc3\xa9t\xc3\xa9", "?\xff\x00a\xff" });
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
    try std.testing.expectError(error.Invalid, startWriteback(-1, std.math.maxInt(i64), 1));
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

test "a name in another case, Unicode too, resolves to the file" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "\u{c9}t\u{c9}.txt", .data = "hal" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const root = buf[0..try tmp.dir.realPath(std.testing.io, &buf)];
    const r = try resolve(gpa, root, "\u{e9}T\u{e9}.TXT");
    defer r.deinit(gpa);
    try std.testing.expect(r.info != null);
}

test "a path is built from the names on disk, however a client spells them" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const nfc = "caf\u{e9}";
    const nfd = "cafe\u{301}";
    try tmp.dir.createDir(io, nfc, .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = nfc ++ "/F.txt", .data = "hal" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const root = buf[0..try tmp.dir.realPath(io, &buf)];
    // Wherever the volume finds the other spelling (macOS), the path is
    // the stored one's; elsewhere it isn't found by it at all.
    const r = resolve(gpa, root, nfd ++ "/F.txt") catch |e| switch (e) {
        error.PathNotFound => return error.SkipZigTest,
        else => return e,
    };
    defer r.deinit(gpa);
    try std.testing.expect(std.mem.endsWith(u8, r.path, "/" ++ nfc ++ "/F.txt"));
    try std.testing.expectEqualStrings("F.txt", r.name);
    // And as a share's root.
    var rbuf: [std.fs.max_path_bytes]u8 = undefined;
    const sr = try shareRoot(gpa, try std.fmt.bufPrint(&rbuf, "{s}/{s}", .{ root, nfd }), &.{});
    defer gpa.free(sr);
    try std.testing.expect(std.mem.endsWith(u8, sr, "/" ++ nfc));
    // In another case, where the volume ignores case (macOS by default).
    if (resolve(gpa, root, nfc ++ "/f.TXT")) |other| {
        defer other.deinit(gpa);
        try std.testing.expectEqualStrings("F.txt", other.name);
    } else |_| {}
}

test "sys retries a call a signal interrupted" {
    const Fake = struct {
        var calls: usize = 0;
        fn f(fail: c_int) callconv(.c) c_int {
            calls += 1;
            if (calls > 2) return 7;
            c._errno().* = @intCast(@backingInt(fail_errno(fail)));
            return -1;
        }
        fn fail_errno(fail: c_int) c.E {
            return if (fail == 0) .INTR else .ACCES;
        }
    };
    try std.testing.expectEqual(@as(c_int, 7), try sys(Fake.f, .{@as(c_int, 0)}));
    try std.testing.expectEqual(@as(usize, 3), Fake.calls);
    Fake.calls = 0;
    try std.testing.expectError(error.AccessDenied, sys(Fake.f, .{@as(c_int, 1)}));
    try std.testing.expectEqual(@as(usize, 1), Fake.calls);
}

/// A share and a directory outside it, side by side in a temporary
/// directory: `share/` and `out/`, which holds `f` ("secret", mode 0644)
/// and the directory `d`.
const Escape = struct {
    tmp: std.testing.TmpDir,
    /// Physical paths of the temporary directory, the share, and `out`.
    base: [:0]u8,
    root: [:0]u8,
    out: [:0]u8,
    out_info: Info,

    fn init(e: *Escape) !void {
        const gpa = std.testing.allocator;
        const io = std.testing.io;
        e.tmp = std.testing.tmpDir(.{});
        errdefer e.tmp.cleanup();
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        e.base = try gpa.dupeSentinel(u8, buf[0..try e.tmp.dir.realPath(io, &buf)], 0);
        e.root = try e.path("share");
        e.out = try e.path("out");
        try e.tmp.dir.createDir(io, "share", .default_dir);
        try e.tmp.dir.createDir(io, "out", .default_dir);
        try e.tmp.dir.createDir(io, "out/d", .default_dir);
        try e.tmp.dir.writeFile(io, .{ .sub_path = "out/f", .data = "secret" });
        try chmodPath(try e.tmpPath("out/f"), 0o644);
        e.out_info = try statPath(try e.tmpPath("out/f"));
    }

    fn deinit(e: *Escape) void {
        const gpa = std.testing.allocator;
        gpa.free(e.base);
        gpa.free(e.root);
        gpa.free(e.out);
        e.tmp.cleanup();
    }

    var scratch: [std.fs.max_path_bytes]u8 = undefined;

    /// `rel`'s physical path, valid until the next call.
    fn tmpPath(e: *Escape, rel: []const u8) ![:0]u8 {
        return std.fmt.bufPrintSentinel(&scratch, "{s}/{s}", .{ e.base, rel }, 0);
    }

    fn path(e: *Escape, rel: []const u8) ![:0]u8 {
        return std.testing.allocator.dupeSentinel(u8, try e.tmpPath(rel), 0);
    }

    /// Nothing outside the share was created, deleted, written, or had its
    /// mode or times changed.
    fn expectOutsideUntouched(e: *Escape) !void {
        const io = std.testing.io;
        var it = e.tmp.dir.openDir(io, "out", .{ .iterate = true }) catch unreachable;
        defer it.close(io);
        var names: usize = 0;
        var iter = it.iterate();
        while (try iter.next(io)) |_| names += 1;
        try std.testing.expectEqual(@as(usize, 2), names);
        var buf: [16]u8 = undefined;
        try std.testing.expectEqualStrings("secret", try e.tmp.dir.readFile(io, "out/f", &buf));
        const now = try lstatPath(try e.tmpPath("out/f"));
        try std.testing.expectEqual(e.out_info.mode, now.mode);
        try std.testing.expectEqual(e.out_info.mtime, now.mtime);
        try std.testing.expectEqual(e.out_info.ino, now.ino);
        try std.testing.expect((try lstatPath(try e.tmpPath("out/d"))).isDir());
    }
};

test "a directory swapped for a symlink sends no host path operation outside the share" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    // Paths resolved while share/a was a directory: physical, as an open
    // keeps them.
    try e.tmp.dir.createDir(io, "share/a", .default_dir);
    try e.tmp.dir.createDir(io, "share/a/d", .default_dir);
    try e.tmp.dir.writeFile(io, .{ .sub_path = "share/a/f", .data = "inside" });
    try e.tmp.dir.writeFile(io, .{ .sub_path = "share/x", .data = "x" });
    const f = try e.path("share/a/f");
    defer gpa.free(f);
    const d = try e.path("share/a/d");
    defer gpa.free(d);
    const new = try e.path("share/a/new");
    defer gpa.free(new);
    const ax = try e.path("share/a/x");
    defer gpa.free(ax);
    const x = try e.path("share/x");
    defer gpa.free(x);
    const g = try e.path("share/g");
    defer gpa.free(g);
    const a = try e.path("share/a");
    defer gpa.free(a);
    // Then a local user swaps share/a for a symlink to out.
    try e.tmp.dir.rename("share/a", e.tmp.dir, "share/a.old", io);
    try e.tmp.dir.symLink(io, e.out, "share/a", .{ .is_directory = true });

    try std.testing.expectError(error.AccessDenied, openFile(f, .read));
    try std.testing.expectError(error.AccessDenied, openFile(f, .read_write));
    try std.testing.expectError(error.AccessDenied, createFile(new, .read_write));
    try std.testing.expectError(error.AccessDenied, openDir(d));
    try std.testing.expectError(error.AccessDenied, openStrict(a));
    try std.testing.expectError(error.AccessDenied, mkdir(new));
    try std.testing.expectError(error.AccessDenied, unlink(f));
    try std.testing.expectError(error.AccessDenied, rmdir(d));
    try std.testing.expectError(error.AccessDenied, rename(f, g));
    try std.testing.expectError(error.AccessDenied, renameNew(f, g));
    try std.testing.expectError(error.AccessDenied, rename(x, ax));
    try std.testing.expectError(error.AccessDenied, renameNew(x, ax));
    try std.testing.expectError(error.AccessDenied, chmodPath(f, 0o400));
    try std.testing.expectError(error.AccessDenied, setTimesPath(f, proto.nt_epoch_delta, proto.nt_epoch_delta));
    try std.testing.expectError(error.AccessDenied, statPath(f));
    try std.testing.expectError(error.AccessDenied, lstatPath(f));
    try std.testing.expect(!absent(f));
    // A client's name through it is refused too.
    try std.testing.expectError(error.AccessDenied, resolve(gpa, e.root, "a/f"));
    try std.testing.expectError(error.AccessDenied, resolve(gpa, e.root, "a/new"));
    try e.expectOutsideUntouched();
    try std.testing.expect(!absent(x));
    try std.testing.expect(absent(g));
}

test "a final name swapped for a symlink is acted on as the link, or refused" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    const out_f = try e.path("out/f");
    defer gpa.free(out_f);
    try e.tmp.dir.symLink(io, out_f, "share/f", .{});
    const f = try e.path("share/f");
    defer gpa.free(f);
    try std.testing.expectError(error.AccessDenied, openFile(f, .read));
    try std.testing.expectError(error.AccessDenied, openFile(f, .read_write));
    try std.testing.expectError(error.Exists, createFile(f, .read_write));
    // ELOOP on Linux, ENOTDIR on macOS.
    if (openDir(f)) |fd| {
        closeFd(fd);
        return error.TestUnexpectedResult;
    } else |_| {}
    try std.testing.expectError(error.AccessDenied, statPath(f));
    try std.testing.expectError(error.AccessDenied, chmodPath(f, 0o400));
    try std.testing.expectError(error.NotDir, rmdir(f));
    // Times change on the link itself.
    try setTimesPath(f, null, proto.nt_epoch_delta);
    try e.expectOutsideUntouched();
    // A rename moves the link, and a delete removes it.
    const g = try e.path("share/g");
    defer gpa.free(g);
    try renameNew(f, g);
    try unlink(g);
    try e.expectOutsideUntouched();
}

test "an entry resolved, then swapped, is reached through the descriptor resolve kept" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    try e.tmp.dir.createDir(io, "share/a", .default_dir);
    try e.tmp.dir.writeFile(io, .{ .sub_path = "share/a/f", .data = "inside" });
    const r = try resolve(gpa, e.root, "a/f");
    defer r.deinit(gpa);
    const m = try resolve(gpa, e.root, "a/m");
    defer m.deinit(gpa);
    try std.testing.expect(m.info == null);
    try e.tmp.dir.rename("share/a", e.tmp.dir, "share/a.old", io);
    try e.tmp.dir.symLink(io, e.out, "share/a", .{ .is_directory = true });
    // The open reaches the file it resolved, now in share/a.old.
    const fd = try openAt(r.dir, r.name, .read);
    defer closeFd(fd);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("inside", buf[0..try pread(fd, &buf, 0)]);
    // A name made through it is made there too.
    const made = try createAt(m.dir, m.name, .read_write);
    closeFd(made);
    try mkdirAt(r.dir, "dir");
    var old = try e.tmp.dir.openDir(io, "share/a.old", .{});
    defer old.close(io);
    try old.access(io, "m", .{});
    try old.access(io, "dir", .{});
    // A final name swapped for a link out is refused, not followed.
    const out_f = try e.path("out/f");
    defer gpa.free(out_f);
    try old.deleteFile(io, "f");
    try old.symLink(io, out_f, "f", .{});
    try std.testing.expectError(error.AccessDenied, openAt(r.dir, r.name, .read));
    try std.testing.expectError(error.Exists, createAt(r.dir, r.name, .read_write));
    try e.expectOutsideUntouched();
}

test "a final name swapped for a FIFO is refused at once, not waited on" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    try e.tmp.dir.writeFile(io, .{ .sub_path = "share/f", .data = "hal" });
    const r = try resolve(gpa, e.root, "f");
    defer r.deinit(gpa);
    try std.testing.expectEqual(Kind.file, r.info.?.kind);
    // A local user swaps it for a FIFO no one writes to.
    try e.tmp.dir.deleteFile(io, "share/f");
    const fifo = try e.path("share/f");
    defer gpa.free(fifo);
    const posix = struct {
        extern "c" fn mkfifo(path: [*:0]const u8, mode: c.mode_t) c_int;
    };
    try std.testing.expectEqual(@as(c_int, 0), posix.mkfifo(fifo, 0o666));
    try std.testing.expectError(error.AccessDenied, openAt(r.dir, r.name, .read));
    try std.testing.expectError(error.AccessDenied, openAt(r.dir, r.name, .read_write));
    // A regular file opened comes back blocking.
    try e.tmp.dir.deleteFile(io, "share/f");
    try e.tmp.dir.writeFile(io, .{ .sub_path = "share/f", .data = "hal" });
    const fd = try openAt(r.dir, r.name, .read);
    defer closeFd(fd);
    const fl = try sys(c.fcntl, .{ fd, @as(c_int, c.F.GETFL) });
    const nonblock: c_int = @bitCast(@as(u32, @bitCast(c.O{ .NONBLOCK = true })));
    try std.testing.expectEqual(@as(c_int, 0), fl & nonblock);
}

test "a share's root follows only symlinks root or the server put there" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    const dir = e.tmp.dir;
    try dir.createDir(io, "share/d", .default_dir);
    // Whatever the umask (002 makes it group-writable).
    try chmodPath(e.base, 0o755);
    // In a directory only this process's user can write: followed, and
    // resolved physically (`..` after a link leaves its target).
    try dir.symLink(io, "share/d", "mine", .{ .is_directory = true });
    for ([_][]const u8{ "mine", "mine/", "./mine/../d", "share/./d/" }) |rel| {
        const r = try shareRoot(gpa, try e.tmpPath(rel), &.{});
        defer gpa.free(r);
        const want = try gpa.dupe(u8, try e.tmpPath("share/d"));
        defer gpa.free(want);
        try std.testing.expectEqualStrings(want, r);
    }
    {
        const r = try shareRoot(gpa, try e.tmpPath("mine/.."), &.{});
        defer gpa.free(r);
        try std.testing.expectEqualStrings(e.root, r);
    }
    // Swapped in where another user could write (a nested share's
    // parent, mode 0777 here): refused, wherever it leads.
    try dir.createDir(io, "open", .default_dir);
    try chmodPath(try e.tmpPath("open"), 0o777);
    try dir.symLink(io, e.out, "open/pub", .{ .is_directory = true });
    try std.testing.expectError(error.UntrustedLink, shareRoot(gpa, try e.tmpPath("open/pub"), &.{}));
    try std.testing.expectError(error.UntrustedLink, shareRoot(gpa, try e.tmpPath("mine/../../open/pub/d"), &.{}));
    // A real directory there is still a share root.
    try dir.createDir(io, "open/real", .default_dir);
    {
        const r = try shareRoot(gpa, try e.tmpPath("open/real"), &.{});
        defer gpa.free(r);
        try std.testing.expectEqualStrings(try e.tmpPath("open/real"), r);
    }
    // Not a directory, missing, or a loop.
    try std.testing.expectError(error.NotDir, shareRoot(gpa, try e.tmpPath("out/f"), &.{}));
    try std.testing.expectError(error.NotFound, shareRoot(gpa, try e.tmpPath("nope"), &.{}));
    try dir.symLink(io, "loop", "loop", .{});
    try std.testing.expectError(error.AccessDenied, shareRoot(gpa, try e.tmpPath("loop"), &.{}));
    try std.testing.expectError(error.NotFound, shareRoot(gpa, "", &.{}));
}

test "a target's .. costs one step, not a walk from the root" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    const dir = e.tmp.dir;
    // `s` leads 30 directories deep; `x` climbs back out of it, a
    // physical `..` at a time, to the root's `f`.
    var at: std.ArrayList(u8) = .empty;
    defer at.deinit(gpa);
    try at.appendSlice(gpa, "share");
    var x: std.ArrayList(u8) = .empty;
    defer x.deinit(gpa);
    try x.appendSlice(gpa, "s/");
    for (0..30) |_| {
        try at.appendSlice(gpa, "/d");
        try dir.createDir(io, at.items, .default_dir);
        try x.appendSlice(gpa, "../");
    }
    try x.appendSlice(gpa, "f");
    try dir.writeFile(io, .{ .sub_path = "share/f", .data = "f" });
    try dir.symLink(io, at.items["share/".len..], "share/s", .{ .is_directory = true });
    try dir.symLink(io, x.items, "share/x", .{});
    restarts = 0;
    const r = try resolve(gpa, e.root, "x");
    defer r.deinit(gpa);
    const want = try e.path("share/f");
    defer gpa.free(want);
    try std.testing.expectEqualStrings(want, r.path);
    // The walk's start, then each link's; none for each `..`.
    try std.testing.expectEqual(@as(usize, 3), restarts);
}

test "a target's .. after a symlinked name is taken physically, as the kernel does" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    const dir = e.tmp.dir;
    try dir.createDir(io, "share/d", .default_dir);
    try dir.createDir(io, "share/e", .default_dir);
    try dir.createDir(io, "share/e/g", .default_dir);
    try dir.writeFile(io, .{ .sub_path = "share/d/f", .data = "d-f" });
    try dir.writeFile(io, .{ .sub_path = "share/e/f", .data = "e-f" });
    try dir.symLink(io, "../e/g", "share/d/s", .{ .is_directory = true });
    try dir.symLink(io, "s/../f", "share/d/link", .{});
    // A real directory's `..` is its parent, too.
    try dir.symLink(io, "../e/g/../f", "share/d/real", .{});
    // One above the root leaves the share, even after a name.
    try dir.symLink(io, "s/../../..", "share/d/out", .{ .is_directory = true });
    try dir.symLink(io, "../../share/..", "share/d/root_up", .{ .is_directory = true });
    var buf: [16]u8 = undefined;
    const kernel = try dir.readFile(io, "share/d/link", &buf);
    try std.testing.expectEqualStrings("e-f", kernel);
    const want = try e.path("share/e/f");
    defer gpa.free(want);
    for ([_][]const u8{ "d/link", "d/real" }) |name| {
        const r = try resolve(gpa, e.root, name);
        defer r.deinit(gpa);
        try std.testing.expectEqualStrings(want, r.path);
        try std.testing.expectEqualStrings("f", r.name);
    }
    // Beneath it, the walk goes on from there.
    try dir.symLink(io, "s/..", "share/d/up", .{ .is_directory = true });
    const g = try resolve(gpa, e.root, "d/up/g");
    defer g.deinit(gpa);
    const want_g = try e.path("share/e/g");
    defer gpa.free(want_g);
    try std.testing.expectEqualStrings(want_g, g.path);
    try std.testing.expectError(error.AccessDenied, resolve(gpa, e.root, "d/out"));
    try std.testing.expectError(error.AccessDenied, resolve(gpa, e.root, "d/root_up"));
}

test "resolveAt resolves beneath a held root, which it borrows" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    try e.tmp.dir.createDir(io, "share/d", .default_dir);
    try e.tmp.dir.writeFile(io, .{ .sub_path = "share/d/f", .data = "hal" });
    try e.tmp.dir.symLink(io, "d", "share/l", .{ .is_directory = true });
    try e.tmp.dir.symLink(io, "../out/f", "share/escape", .{});
    const root_fd = try openStrict(e.root);
    defer closeFd(root_fd);
    for ([_][]const u8{ "d/f", "l/f", "", "d", "missing" }) |rel| {
        const a = try resolve(gpa, e.root, rel);
        defer a.deinit(gpa);
        const b = try resolveAt(gpa, e.root, root_fd, rel);
        defer b.deinit(gpa);
        try std.testing.expectEqualStrings(a.path, b.path);
        try std.testing.expectEqualStrings(a.name, b.name);
        try std.testing.expectEqual(a.info == null, b.info == null);
        // The result's directory is its own, never the held root.
        try std.testing.expect(b.dir != root_fd);
    }
    try std.testing.expectError(error.AccessDenied, resolveAt(gpa, e.root, root_fd, "escape"));
    // Still open, after all of that.
    _ = try statFd(root_fd);
    // The root swapped for a link out of the share: names still resolve in
    // the directory held, never through the link.
    try e.tmp.dir.rename("share", e.tmp.dir, "share.moved", io);
    try e.tmp.dir.symLink(io, e.out, "share", .{ .is_directory = true });
    const r = try resolveAt(gpa, e.root, root_fd, "d/f");
    defer r.deinit(gpa);
    const st = try lstatAt(r.dir, r.name);
    try std.testing.expect(r.info != null);
    try std.testing.expect(st.ino != e.out_info.ino);
    const missing = try resolveAt(gpa, e.root, root_fd, "f");
    defer missing.deinit(gpa);
    try std.testing.expectEqual(null, missing.info);
    try e.expectOutsideUntouched();
}

test "resolve follows symlinks that stay in the share, and only those" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    const dir = e.tmp.dir;
    try dir.createDir(io, "share/d", .default_dir);
    try dir.writeFile(io, .{ .sub_path = "share/d/f", .data = "hal" });
    try dir.symLink(io, "d", "share/rel", .{ .is_directory = true });
    try dir.symLink(io, "../d/f", "share/d/up", .{});
    const abs_d = try e.path("share/d");
    defer gpa.free(abs_d);
    try dir.symLink(io, abs_d, "share/abs", .{ .is_directory = true });
    try dir.symLink(io, "rel/up", "share/chain", .{});
    try dir.symLink(io, ".", "share/self", .{ .is_directory = true });
    try dir.symLink(io, "../out/f", "share/escape", .{});
    try dir.symLink(io, "../share/d/f", "share/outandback", .{});
    try dir.symLink(io, "missing", "share/dangling", .{});
    try dir.symLink(io, "loop", "share/loop", .{});

    const f = try e.path("share/d/f");
    defer gpa.free(f);
    const f_info = try statPath(f);
    for ([_][]const u8{ "rel/f", "abs/f", "d/up", "chain", "self/d/f", "self/self/rel/up", "outandback" }) |name| {
        const r = try resolve(gpa, e.root, name);
        defer r.deinit(gpa);
        try std.testing.expectEqualStrings(f, r.path);
        try std.testing.expectEqual(f_info.ino, r.info.?.ino);
        try std.testing.expectEqualStrings("f", r.name);
    }
    // The last component's link is kept, by its own physical path.
    const chain = try resolve(gpa, e.root, "chain");
    defer chain.deinit(gpa);
    const chain_path = try e.path("share/chain");
    defer gpa.free(chain_path);
    try std.testing.expectEqualStrings(chain_path, chain.link.?);
    // A link to the root names the root.
    const self = try resolve(gpa, e.root, "self");
    defer self.deinit(gpa);
    try std.testing.expectEqualStrings(e.root, self.path);
    try std.testing.expectEqualStrings(".", self.name);
    // A name beneath a link names a new entry in its target.
    const new = try resolve(gpa, e.root, "rel/new");
    defer new.deinit(gpa);
    try std.testing.expect(new.info == null);
    const want = try e.path("share/d/new");
    defer gpa.free(want);
    try std.testing.expectEqualStrings(want, new.path);

    try std.testing.expectError(error.AccessDenied, resolve(gpa, e.root, "escape"));
    try std.testing.expectError(error.NotFound, resolve(gpa, e.root, "dangling"));
    try std.testing.expectError(error.PathNotFound, resolve(gpa, e.root, "dangling/x"));
    try std.testing.expectError(error.NotFound, resolve(gpa, e.root, "loop"));
    try std.testing.expectError(error.PathNotFound, resolve(gpa, e.root, "loop/x"));
    try std.testing.expectError(error.PathNotFound, resolve(gpa, e.root, "missing/x"));
    try e.expectOutsideUntouched();
}

test "fuzz: a symlink's target never leads out of the share" {
    try fuzz.run({}, struct {
        fn one(_: void, in: []const u8) !void {
            const gpa = std.testing.allocator;
            const rel = try linkTarget(gpa, "/srv/share", "/srv/share/d", in) orelse return;
            defer gpa.free(rel);
            if (rel.len == 0) return; // the share root
            try std.testing.expect(rel[0] != '/');
            // A `..` is left only after a name, for the walk to take
            // physically (which refuses one above the root).
            var it = std.mem.splitScalar(u8, rel, '/');
            var first = true;
            while (it.next()) |comp| : (first = false) {
                try std.testing.expect(comp.len > 0 and !std.mem.eql(u8, comp, "."));
                if (first) try std.testing.expect(!std.mem.eql(u8, comp, ".."));
            }
        }
    }.one, &.{ "../x", "/srv/share/../share/y", "/srv/shared/z", "../../../etc/passwd", "./a//b/", "/", "..", "/srv/share", "s/../f", "../../share/..", "a/../../.." });
}

test "resolve survives running out of memory at every allocation" {
    const io = std.testing.io;
    var e: Escape = undefined;
    try e.init();
    defer e.deinit();
    try e.tmp.dir.createDir(io, "share/d", .default_dir);
    try e.tmp.dir.writeFile(io, .{ .sub_path = "share/d/f", .data = "hal" });
    try e.tmp.dir.symLink(io, "d", "share/rel", .{ .is_directory = true });
    try e.tmp.dir.symLink(io, "../d/f", "share/d/up", .{});
    try e.tmp.dir.symLink(io, "rel/up", "share/chain", .{});
    for ([_][]const u8{ "chain", "rel/new", "Rel/F" }) |name| {
        var i: usize = 0;
        while (true) : (i += 1) {
            var fa: std.testing.FailingAllocator = .init(std.testing.allocator, .{ .fail_index = i });
            const r = resolve(fa.allocator(), e.root, name) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            r.deinit(fa.allocator());
            if (!fa.has_induced_failure) break;
        }
    }
}

test "chmodPath changes the mode of a file it can't open" {
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "wo", .data = "hal" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(std.testing.io, &buf)];
    const path = try std.fmt.allocPrintSentinel(gpa, "{s}/wo", .{dir}, 0);
    defer gpa.free(path);
    // Write-only: a server not running as root can't open it to read.
    try chmodPath(path, 0o200);
    try chmodPath(path, 0o000);
    try std.testing.expectEqual(@as(u32, 0o000), (try lstatPath(path)).mode & 0o7777);
    try chmodPath(path, 0o644);
    try std.testing.expectEqual(@as(u32, 0o644), (try lstatPath(path)).mode & 0o7777);
}

test "chmodPathOf and setTimesPathOf refuse a name that now holds another file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "a", .data = "a" });
    try tmp.dir.writeFile(io, .{ .sub_path = "elsewhere", .data = "e" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPathFile(io, "a", &buf);
    const a = try std.testing.allocator.dupeSentinel(u8, buf[0..n], 0);
    defer std.testing.allocator.free(a);
    const was = try lstatPath(a);
    const id: Ident = .{ .dev = was.dev, .ino = was.ino };
    try chmodPathOf(a, 0o600, id);
    try setTimesPathOf(a, null, proto.nt_epoch_delta, id);
    // Then `elsewhere` (a hard link to it, as an outsider would make) is
    // renamed over the name.
    try tmp.dir.rename("elsewhere", tmp.dir, "a", io);
    try std.testing.expectError(error.AccessDenied, chmodPathOf(a, 0o600, id));
    try std.testing.expectError(error.AccessDenied, setTimesPathOf(a, null, proto.nt_epoch_delta, id));
    try std.testing.expect((try lstatPath(a)).mode & 0o777 != 0o600);
}
