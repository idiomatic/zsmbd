//! A plain-text file that zsmbd keeps and that may also be edited by hand
//! (the config file, textconf.zig): change detection, reading, and atomic
//! replacement.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const trust = @import("../shared/trust.zig");

pub const max_file = 16 * 1024 * 1024;

/// Symbolic links a write follows at most, as Linux's MAXSYMLINKS.
const max_links = 40;

/// `Canceled` passes through, so a stopping task isn't held up as if a
/// file had failed.
pub const Error = error{ Store, OutOfMemory, Canceled };

/// File identity used to notice outside edits.
const Stamp = struct { inode: u64 = 0, size: u64 = 0, mtime: i96 = 0, exists: bool = false };

/// The mode a rewrite gives its file: a new file gets `create`; an
/// existing one keeps its own, less any bit outside `max`, so a rewrite
/// never loosens it.
pub const Mode = struct {
    create: std.posix.mode_t,
    max: std.posix.mode_t,
};

/// One text file: change detection, reading, and atomic replacement.
pub const File = struct {
    gpa: Allocator,
    io: Io,
    /// The directory holding the file; null while it doesn't exist, which
    /// reads as a missing file. Only a write creates it.
    dir: ?Io.Dir,
    /// The path as given, for messages.
    path: []u8,
    /// The directory part of `path` ("." for none).
    dir_path: []const u8,
    name: []const u8,
    stamp: Stamp = .{},
    health: Health = .good,
    /// Where every problem with this file is reported (the store's).
    report: ?*Problem,
    /// Why the file is `broken`, with its line, for each refused change.
    parse_error: Problem = .{},

    /// Whether changes may be written. Unless `good`, lookups use the last
    /// good contents, and changes are refused so they can't overwrite a
    /// hand edit.
    pub const Health = union(enum) {
        good,
        /// The file doesn't parse, or its read was refused: `parse_error`
        /// says why.
        broken,
        /// The last look for a change failed with `err`, and was reported;
        /// `was` is the health before, which a look finding the file as
        /// `stamp` says it was restores.
        unchecked: struct { err: anyerror, was: enum { good, broken } },
    };

    /// Opens the file's directory if it exists; a missing one is created
    /// by the first write, so a mistyped path read by a command that
    /// changes nothing leaves nothing behind.
    pub fn open(gpa: Allocator, io: Io, path: []const u8, report: ?*Problem) Error!File {
        const base = std.fs.path.basename(path);
        if (base.len == 0) return fail(report, "{s}: expected a file name", .{path});
        const p = try gpa.dupe(u8, path);
        errdefer gpa.free(p);
        var f: File = .{ .gpa = gpa, .io = io, .dir = null, .path = p, .dir_path = std.fs.path.dirname(p) orelse ".", .name = p[p.len - base.len ..], .report = report };
        _ = try f.existingDir();
        return f;
    }

    /// The directory, opened now if it has appeared since; null while it
    /// doesn't exist.
    fn existingDir(f: *File) Error!?Io.Dir {
        return f.dirNow() catch |e| ioFail(f.report, e, "cannot open", f.dir_path);
    }

    /// `existingDir`, its failure unreported.
    fn dirNow(f: *File) Io.Dir.OpenError!?Io.Dir {
        if (f.dir) |d| return d;
        f.dir = Io.Dir.cwd().openDir(f.io, f.dir_path, .{}) catch |e| switch (e) {
            error.FileNotFound => return null,
            else => |x| return x,
        };
        return f.dir;
    }

    /// The directory, created if missing (for a write).
    fn madeDir(f: *File) Error!Io.Dir {
        if (try f.existingDir()) |d| return d;
        Io.Dir.cwd().createDirPath(f.io, f.dir_path) catch |e| return ioFail(f.report, e, "cannot create", f.dir_path);
        return try f.existingDir() orelse fail(f.report, "cannot open {s}: it vanished", .{f.dir_path});
    }

    /// The file's canonical absolute path (symbolic links resolved; for a
    /// file not yet written, its nearest existing directory's, then the
    /// rest as given), allocated with `gpa`, so two processes naming it
    /// differently (`./c.conf`, `/etc/c.conf`) can tell they mean the
    /// same file.
    pub fn canonical(f: *File, gpa: Allocator) Error![]u8 {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        if (try f.existingDir()) |d| {
            if (d.realPathFile(f.io, f.name, &buf)) |n| return gpa.dupe(u8, buf[0..n]) else |e| switch (e) {
                error.FileNotFound => {},
                else => return ioFail(f.report, e, "cannot resolve", f.path),
            }
        }
        // The path made absolute, then its longest existing prefix resolved.
        var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
        const cwd = std.c.getcwd(&cwd_buf, cwd_buf.len) orelse return fail(f.report, "cannot resolve {s}: no current directory", .{f.path});
        const abs = try std.fs.path.resolve(gpa, &.{ std.mem.sliceTo(cwd, 0), f.path });
        defer gpa.free(abs);
        var head: []const u8 = std.fs.path.dirname(abs) orelse "/";
        while (true) {
            if (Io.Dir.realPathFileAbsolute(f.io, head, &buf)) |n| {
                const rest = std.mem.trimStart(u8, abs[head.len..], "/");
                const sep: []const u8 = if (n > 0 and buf[n - 1] == '/') "" else "/";
                return std.fmt.allocPrint(gpa, "{s}{s}{s}", .{ buf[0..n], sep, rest });
            } else |e| switch (e) {
                error.FileNotFound => head = std.fs.path.dirname(head) orelse return fail(f.report, "cannot resolve {s}", .{f.path}),
                else => return ioFail(f.report, e, "cannot resolve", f.path),
            }
        }
    }

    /// Reports an I/O failure on `what`, passing `Canceled` through.
    fn ioFail(to: ?*Problem, e: anyerror, comptime verb: []const u8, what: []const u8) Error {
        if (e == error.Canceled) return error.Canceled;
        return fail(to, verb ++ " {s}: {s}", .{ what, describe(e) });
    }

    /// Notes that the file doesn't parse, for `writable` to repeat; the
    /// message is already in `parse_error`.
    pub fn markBroken(f: *File) void {
        f.health = .broken;
        if (f.report) |r| r.* = f.parse_error;
    }

    pub fn close(f: *File) void {
        if (f.dir) |d| d.close(f.io);
        f.gpa.free(f.path);
    }

    /// The file's stamp now, through the directory held, reopened first
    /// if the path's directory was replaced since (removed and made again,
    /// or a link to it moved), so a change there is still seen. A failure
    /// is returned unreported; `changed` reports it.
    fn current(f: *File) !Stamp {
        try f.dropReplacedDir();
        const d = try f.dirNow() orelse return .{};
        const st = d.statFile(f.io, f.name, .{}) catch |e| switch (e) {
            error.FileNotFound => return .{},
            else => |x| return x,
        };
        return .{ .inode = @intCast(st.inode), .size = st.size, .mtime = st.mtime.nanoseconds, .exists = true };
    }

    /// Closes the directory held when `dir_path` no longer names it (by
    /// inode and change time, as an inode may be reused), for
    /// `existingDir` to open the one there now.
    fn dropReplacedDir(f: *File) !void {
        const d = f.dir orelse return;
        const held = try d.stat(f.io);
        const there = Io.Dir.cwd().statFile(f.io, f.dir_path, .{}) catch |e| switch (e) {
            error.FileNotFound => null,
            else => |x| return x,
        };
        if (there) |t| if (t.inode == held.inode and t.ctime.nanoseconds == held.ctime.nanoseconds) return;
        d.close(f.io);
        f.dir = null;
    }

    /// The file's new contents when it changed since the last look, else
    /// null. Read as `write` finds it (`target`), so never through a link
    /// another user could have put there; only a regular file, opened
    /// without waiting (a FIFO would hang); and in a directory another
    /// user owns or can write, not one with another hard link, which that
    /// user could have made to a file only root may read. A read refused
    /// is reported once, as a file that doesn't parse is (`markBroken`):
    /// lookups keep the last good contents, and changes are refused, until
    /// the file changes again. So is a failed look for a change, until a
    /// look succeeds: then a file as it was before keeps its health, and
    /// isn't read or reported again; a changed one is read.
    pub fn changed(f: *File) Error!?[]u8 {
        const s = f.current() catch |e| {
            if (e == error.Canceled) return error.Canceled;
            if (f.health != .unchecked) {
                warn(f.report, "cannot check {s} for changes: {s}", .{ f.path, describe(e) });
                const was: @FieldType(@FieldType(Health, "unchecked"), "was") = if (f.health == .good) .good else .broken;
                f.health = .{ .unchecked = .{ .err = e, .was = was } };
            }
            return null;
        };
        switch (f.health) {
            .unchecked => |u| f.health = if (u.was == .good) .good else .broken,
            .good, .broken => {},
        }
        if (std.meta.eql(s, f.stamp)) return null;
        if (!s.exists) {
            f.stamp = s;
            return try f.gpa.alloc(u8, 0);
        }
        return f.readNow(&f.parse_error) catch |e| switch (e) {
            error.Store => {
                f.stamp = s;
                f.markBroken();
                return null;
            },
            else => return e,
        };
    }

    /// The file's contents, read as `changed` describes; its stamp, as
    /// read, becomes `stamp`.
    fn readNow(f: *File, to: ?*Problem) Error![]u8 {
        var name_buf: [std.fs.max_path_bytes]u8 = undefined;
        const t = try f.target(to, "cannot read", &name_buf);
        defer t.dir.close(f.io);
        const file = try f.openRegular(to, t.dir, t.name) orelse
            return fail(to, "cannot read {s}: it vanished while being read; try again", .{f.path});
        defer file.close(f.io);
        const st = file.stat(f.io) catch |e| return ioFail(to, e, "cannot stat", f.path);
        if (st.kind != .file) return fail(to, "cannot read {s}: it isn't a regular file", .{f.path});
        if (st.nlink > 1 and !trust.linksTrusted(t.dir_owner.uid, t.dir_owner.mode, std.c.geteuid()))
            return fail(to, "cannot read {s}: it has another hard link, and another user can write its directory", .{f.path});
        if (st.size > max_file) return fail(to, "cannot read {s}: it is over {d} bytes", .{ f.path, max_file });
        // In one buffer of the file's size, read straight into: it holds
        // hashes, and a buffer that grew would leave copies behind.
        const text = try f.gpa.alloc(u8, @intCast(st.size));
        errdefer wipeFree(f.gpa, text);
        const n = file.readPositionalAll(f.io, text, 0) catch |e| return ioFail(to, e, "cannot read", f.path);
        // Cut short, or written to, since the stat: changed while read,
        // as a later look will see. A file that grew would otherwise
        // load a prefix (a share line without its `ro`, say).
        const after = file.stat(f.io) catch |e| return ioFail(to, e, "cannot stat", f.path);
        if (n != text.len or after.size != st.size or after.mtime.nanoseconds != st.mtime.nanoseconds)
            return fail(to, "cannot read {s}: it changed while being read; try again", .{f.path});
        // The file read, which a write must still find there.
        f.stamp = .{ .inode = @intCast(st.inode), .size = st.size, .mtime = st.mtime.nanoseconds, .exists = true };
        return text;
    }

    /// `name` in `dir` opened for reading, never through a symbolic link,
    /// without waiting for a FIFO's writer or taking a terminal; null if
    /// it is gone. Not through `Io`, which can't open without waiting.
    fn openRegular(f: *File, to: ?*Problem, dir: Io.Dir, name: []const u8) Error!?Io.File {
        var z: [std.fs.max_path_bytes:0]u8 = undefined;
        if (name.len >= z.len) return fail(to, "cannot read {s}: name too long", .{f.path});
        @memcpy(z[0..name.len], name);
        z[name.len] = 0;
        const fd = while (true) {
            const r = std.c.openat(dir.handle, &z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true, .NOCTTY = true }, @as(std.c.mode_t, 0));
            if (r >= 0) break r;
            switch (std.c.errno(r)) {
                .INTR => continue,
                .NOENT => return null,
                .LOOP => return fail(to, "cannot read {s}: it changed to a symbolic link while being read", .{f.path}),
                else => |e| return fail(to, "cannot read {s}: {s}", .{ f.path, @tagName(e) }),
            }
        };
        const file: Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
        // Blocking again for the read, which `Io` expects.
        const fl = std.c.fcntl(fd, std.c.F.GETFL);
        const nonblock: c_int = @bitCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
        if (fl < 0 or std.c.fcntl(fd, std.c.F.SETFL, fl & ~nonblock) < 0) {
            file.close(f.io);
            return fail(to, "cannot read {s}: it can't be read", .{f.path});
        }
        return file;
    }

    pub fn writable(f: *File) Error!void {
        switch (f.health) {
            .good => {},
            .broken => return fail(f.report, "{s}; fix it before making changes", .{f.parse_error.text()}),
            .unchecked => |u| return fail(f.report, "cannot check {s} for changes: {s}; fix that before making changes", .{ f.path, describe(u.err) }),
        }
    }

    /// Replaces the file with `data`, atomically, if it is still the file
    /// `changed` last read (or still missing). A symbolic link is
    /// followed, so the file it names is replaced and the link stays (one
    /// to a missing file is refused), but only one root or this process's
    /// user put there (shared/trust.zig): the path is walked from `/` a
    /// component at a time, and a link in a directory another user can
    /// write is refused, so that user can't swap one in to have root
    /// write elsewhere. An existing file keeps its mode, within
    /// `mode.max`. Run as root (the only user who can give a file to
    /// another), an existing file keeps its owner; but in a directory
    /// another user owns or can write, where that user could have swapped
    /// in any file, the file goes to the directory's owner, new or not,
    /// and no group or others may write it: so the store directory of
    /// `serve --run-as NAME` keeps files NAME can read.
    pub fn write(f: *File, data: []const u8, mode: Mode) Error!void {
        const read = f.stamp;
        // On failure, the next lookup rereads the file.
        f.stamp = .{};
        _ = try f.madeDir();
        var name_buf: [std.fs.max_path_bytes]u8 = undefined;
        const t = try f.target(f.report, "cannot write", &name_buf);
        defer t.dir.close(f.io);
        // The change was made to what was read: replacing anything else
        // would put its lines (as root, perhaps another file's) here.
        const now: Stamp = if (t.dir.statFile(f.io, t.name, .{ .follow_symlinks = false })) |st|
            .{ .inode = @intCast(st.inode), .size = st.size, .mtime = st.mtime.nanoseconds, .exists = true }
        else |e| switch (e) {
            error.FileNotFound => .{},
            else => return ioFail(f.report, e, "cannot stat", f.path),
        };
        // Its inode, size, and modification time, as inodes are reused.
        if (!std.meta.eql(now, read))
            return fail(f.report, "cannot write {s}: it changed while being edited; try again", .{f.path});
        const euid = std.c.geteuid();
        const own_dir = trust.linksTrusted(t.dir_owner.uid, t.dir_owner.mode, euid);
        const old = try ownerAndMode(f, t.dir, t.name);
        var new_mode = if (old) |o| o.mode & mode.max else mode.create;
        if (!own_dir) new_mode &= ~@as(std.posix.mode_t, 0o022);
        const owner: ?Owned = if (euid != 0) null else if (!own_dir) t.dir_owner else old;
        var af = t.dir.createFileAtomic(f.io, t.name, .{ .replace = true, .permissions = .fromMode(new_mode) }) catch |e|
            return ioFail(f.report, e, "cannot write", f.path);
        defer af.deinit(f.io);
        // Exactly, whatever the umask.
        af.file.setPermissions(f.io, .fromMode(new_mode)) catch |e| return ioFail(f.report, e, "cannot set the mode of", f.path);
        if (owner) |o| {
            af.file.setOwner(f.io, o.uid, o.gid) catch |e| return ioFail(f.report, e, "cannot set the owner of", f.path);
        }
        af.file.writeStreamingAll(f.io, data) catch |e| return ioFail(f.report, e, "cannot write", f.path);
        // On disk before it takes the old file's place, or a crash could
        // leave an empty or cut-short file there.
        af.file.sync(f.io) catch |e| return ioFail(f.report, e, "cannot write", f.path);
        // What was written, which the next look must find to see no change:
        // its own descriptor's stamp, not whatever another writer put there
        // since.
        const wrote = af.file.stat(f.io) catch |e| return ioFail(f.report, e, "cannot stat", f.path);
        af.replace(f.io) catch |e| return ioFail(f.report, e, "cannot replace", f.path);
        // And the rename, or a crash could bring the old file back.
        if (!syncDir(t.dir)) return fail(f.report, "cannot sync the directory of {s}; the change is written but may not survive a crash", .{f.path});
        f.stamp = .{ .inode = @intCast(wrote.inode), .size = wrote.size, .mtime = wrote.mtime.nanoseconds, .exists = true };
    }

    /// Makes a rename in `dir` durable: false when the sync fails. Some
    /// file systems refuse to sync a directory (EINVAL, ENOTSUP, or EBADF
    /// for one opened read-only), which counts as done. Not through `Io`,
    /// whose sync takes those refusals for bugs.
    fn syncDir(dir: Io.Dir) bool {
        while (true) {
            if (std.c.fsync(dir.handle) == 0) return true;
            switch (std.c.errno(@as(c_int, -1))) {
                .INTR => continue,
                .INVAL, .BADF, .OPNOTSUPP, .ROFS => return true,
                else => return false,
            }
        }
    }

    /// Where a write goes: the directory to replace a name in, and the
    /// name, with the directory's owner and mode.
    const Target = struct { dir: Io.Dir, name: []const u8, dir_owner: Owned };

    /// The file `write` replaces, and `changed` reads: `path` (from the current directory, if
    /// relative) walked from `/` a component at a time, never through a
    /// symbolic link by the kernel, as realpath(3) resolves it, but
    /// following a link only where root or this process's user put it.
    /// The name is kept in `buf`.
    fn target(f: *File, to: ?*Problem, comptime verb: []const u8, buf: *[std.fs.max_path_bytes]u8) Error!Target {
        const io = f.io;
        const self = std.c.geteuid();
        var phys: std.ArrayList(u8) = .empty;
        defer phys.deinit(f.gpa);
        if (std.fs.path.isAbsolute(f.path)) {
            try phys.append(f.gpa, '/');
        } else {
            var cwd: [std.fs.max_path_bytes]u8 = undefined;
            const r = std.c.getcwd(&cwd, cwd.len) orelse return fail(to, "cannot resolve {s}: no current directory", .{f.path});
            try phys.appendSlice(f.gpa, std.mem.sliceTo(r, 0));
        }
        var todo = try f.gpa.dupe(u8, f.path);
        defer f.gpa.free(todo);
        var pos: usize = 0;
        var dir = try f.openPhysical(to, phys.items);
        errdefer dir.close(io);
        var links: usize = 0;
        var via_link = false;
        while (true) {
            const left = todo[pos..];
            const cut = std.mem.indexOfScalar(u8, left, '/');
            const comp = if (cut) |k| left[0..k] else left;
            const rest_at = if (cut) |k| pos + k + 1 else todo.len;
            const last = std.mem.trim(u8, todo[rest_at..], "/").len == 0;
            pos = rest_at;
            if (comp.len == 0 or std.mem.eql(u8, comp, ".")) {
                if (last) return fail(to, verb ++ " {s}: expected a file name", .{f.path});
                continue;
            }
            if (std.mem.eql(u8, comp, "..")) {
                if (last) return fail(to, verb ++ " {s}: expected a file name", .{f.path});
                // `phys` is physical, so its parent is lexical.
                const slash = std.mem.lastIndexOfScalar(u8, phys.items, '/').?;
                phys.shrinkRetainingCapacity(@max(slash, 1));
                const up = try f.openPhysical(to, phys.items);
                dir.close(io);
                dir = up;
                continue;
            }
            const st = dir.statFile(io, comp, .{ .follow_symlinks = false }) catch |e| switch (e) {
                error.FileNotFound => {
                    // A new file, unless a link led here: replacing a
                    // link to nothing would quietly make it a file.
                    if (!last) return fail(to, verb ++ " {s}: {s}/{s} doesn't exist", .{ f.path, phys.items, comp });
                    if (via_link) return fail(to, verb ++ " {s}: it is a symbolic link to a missing file", .{f.path});
                    return f.found(to, dir, comp, buf);
                },
                else => return ioFail(to, e, "cannot resolve", f.path),
            };
            switch (st.kind) {
                .sym_link => {
                    const d = try f.dirOwner(to, dir);
                    if (!trust.linksTrusted(d.uid, d.mode, self))
                        return fail(to, verb ++ " {s}: it goes through a symbolic link in {s}, which another user can write", .{ f.path, phys.items });
                    links += 1;
                    if (links > max_links) return fail(to, verb ++ " {s}: too many symbolic links", .{f.path});
                    var t: [std.fs.max_path_bytes]u8 = undefined;
                    const n = dir.readLink(io, comp, &t) catch |e| return ioFail(to, e, "cannot resolve", f.path);
                    if (n == 0) return fail(to, verb ++ " {s}: it is a symbolic link to a missing file", .{f.path});
                    if (last) via_link = true;
                    // The target, then what was left after the link.
                    const next = try std.fmt.allocPrint(f.gpa, "{s}/{s}", .{ t[0..n], todo[rest_at..] });
                    f.gpa.free(todo);
                    todo = next;
                    pos = 0;
                    if (t[0] == '/') {
                        phys.clearRetainingCapacity();
                        try phys.append(f.gpa, '/');
                        const top = try f.openPhysical(to, "/");
                        dir.close(io);
                        dir = top;
                    }
                },
                .directory => {
                    if (last) return fail(to, verb ++ " {s}: it is a directory", .{f.path});
                    const next = dir.openDir(io, comp, .{ .follow_symlinks = false }) catch |e| return ioFail(to, e, "cannot open", f.path);
                    dir.close(io);
                    dir = next;
                    if (phys.items.len > 1) try phys.append(f.gpa, '/');
                    try phys.appendSlice(f.gpa, comp);
                },
                else => {
                    if (!last) return fail(to, verb ++ " {s}: {s}/{s} isn't a directory", .{ f.path, phys.items, comp });
                    return f.found(to, dir, comp, buf);
                },
            }
        }
    }

    /// `target`'s result: `name` in `dir`, copied to `buf`.
    fn found(f: *File, to: ?*Problem, dir: Io.Dir, name: []const u8, buf: *[std.fs.max_path_bytes]u8) Error!Target {
        @memcpy(buf[0..name.len], name);
        return .{ .dir = dir, .name = buf[0..name.len], .dir_owner = try f.dirOwner(to, dir) };
    }

    /// Absolute physical path `p`, opened a component at a time from `/`,
    /// following no symbolic link.
    fn openPhysical(f: *File, to: ?*Problem, p: []const u8) Error!Io.Dir {
        var dir = Io.Dir.openDirAbsolute(f.io, "/", .{}) catch |e| return ioFail(to, e, "cannot open", "/");
        errdefer dir.close(f.io);
        var it = std.mem.tokenizeScalar(u8, p, '/');
        while (it.next()) |comp| {
            const next = dir.openDir(f.io, comp, .{ .follow_symlinks = false }) catch |e| return ioFail(to, e, "cannot open", p);
            dir.close(f.io);
            dir = next;
        }
        return dir;
    }

    fn dirOwner(f: *File, to: ?*Problem, dir: Io.Dir) Error!Owned {
        return statOwner(dir.handle, ".") catch fail(to, "cannot stat the directory of {s}", .{f.path});
    }

    pub const Owned = struct { uid: std.posix.uid_t, gid: std.posix.gid_t, mode: std.posix.mode_t };

    /// The owner and permission bits of `name` in `dir` (a symbolic link
    /// itself, not followed); null if it doesn't exist. From the OS
    /// directly, because `Io`'s stat has no owner.
    fn ownerAndMode(f: *File, dir: Io.Dir, name: []const u8) Error!?Owned {
        var z: [std.fs.max_path_bytes:0]u8 = undefined;
        if (name.len >= z.len) return fail(f.report, "cannot stat {s}: name too long", .{f.path});
        @memcpy(z[0..name.len], name);
        z[name.len] = 0;
        return statOwner(dir.handle, &z) catch |e| switch (e) {
            error.FileNotFound => null,
            error.StatFailed => fail(f.report, "cannot stat {s}: its owner is unreadable", .{f.path}),
        };
    }

    /// statx(2) on Linux, where Zig's libc bindings have no `fstatat`;
    /// fstatat(2) elsewhere; a final symbolic link isn't followed.
    pub fn statOwner(dir: std.posix.fd_t, name: [*:0]const u8) error{ FileNotFound, StatFailed }!Owned {
        if (@import("builtin").os.tag == .linux) {
            const linux = std.os.linux;
            var st: linux.Statx = undefined;
            return switch (linux.errno(linux.statx(dir, name, linux.AT.SYMLINK_NOFOLLOW, .{ .UID = true, .GID = true, .MODE = true }, &st))) {
                .SUCCESS => .{ .uid = st.uid, .gid = st.gid, .mode = st.mode & 0o7777 },
                .NOENT => error.FileNotFound,
                else => error.StatFailed,
            };
        }
        var st: std.c.Stat = undefined;
        if (std.c.fstatat(dir, name, &st, std.c.AT.SYMLINK_NOFOLLOW) == 0) return .{ .uid = st.uid, .gid = st.gid, .mode = @intCast(st.mode & 0o7777) };
        return if (std.c.errno(-1) == .NOENT) error.FileNotFound else error.StatFailed;
    }

    pub fn checkPrivate(f: *File) void {
        const d = f.dir orelse return;
        const st = d.statFile(f.io, f.name, .{}) catch return;
        if (@hasDecl(Io.File.Permissions, "toMode") and st.permissions.toMode() & 0o077 != 0)
            std.log.warn("{s} is readable by other users; it holds password hashes (chmod 600)", .{f.path});
    }
};

/// An I/O failure's cause in everyday words, where it's a common one.
fn describe(e: anyerror) []const u8 {
    return switch (e) {
        error.FileNotFound => "no such file or directory",
        error.NotDir => "not a directory",
        error.AccessDenied, error.PermissionDenied => "permission denied",
        error.NoSpaceLeft => "no space left on the disk",
        error.ReadOnlyFileSystem => "the disk is read-only",
        error.NameTooLong => "the name is too long",
        error.SymLinkLoop => "too many symbolic links",
        else => @errorName(e),
    };
}

/// Longest problem message kept; a longer one is cut.
pub const max_problem = 512;

/// The message of a store problem, kept for a caller that can't see the
/// log (the web console's page) as well as logged.
pub const Problem = struct {
    pub const max = max_problem;

    buf: [max_problem]u8 = undefined,
    len: usize = 0,

    pub fn text(p: *const Problem) []const u8 {
        return p.buf[0..p.len];
    }
};

/// Reports a store problem, as `warn` does, and returns `error.Store`.
pub fn fail(p: ?*Problem, comptime fmt: []const u8, args: anytype) error{Store} {
    warn(p, fmt, args);
    return error.Store;
}

/// Reports a store problem: logged, and kept in `p` if given. A warning,
/// because a running server keeps working with the last good contents;
/// callers that can't go on log errors.
fn warn(p: ?*Problem, comptime fmt: []const u8, args: anytype) void {
    std.log.warn(fmt, args);
    if (p) |x| {
        var w: Io.Writer = .fixed(&x.buf);
        w.print(fmt, args) catch {
            // Cut between characters.
            while (w.end > 0 and x.buf[w.end - 1] & 0xC0 == 0x80) w.end -= 1;
            if (w.end > 0 and x.buf[w.end - 1] >= 0xC0) w.end -= 1;
        };
        x.len = w.end;
    }
}

/// Frees `b`, wiped first: a store file's text holds hashes.
pub fn wipeFree(gpa: Allocator, b: []u8) void {
    std.crypto.secureZero(u8, b);
    gpa.free(b);
}

// ---------------------------------------------------------------- test helpers

const testing = std.testing;

pub fn tmpPath(tmp: *testing.TmpDir, buf: []u8, name: []const u8) ![]const u8 {
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(testing.io, &dir_buf);
    return std.fmt.bufPrint(buf, "{s}/{s}", .{ dir_buf[0..n], name });
}

pub fn readBack(tmp: *testing.TmpDir, name: []const u8) ![]u8 {
    return tmp.dir.readFileAlloc(testing.io, name, testing.allocator, .limited(max_file));
}

/// Read `f` as a change does before writing it.
fn readFirst(f: *File) !void {
    const text = try f.changed() orelse return;
    testing.allocator.free(text);
}

fn modeOf(tmp: *testing.TmpDir, name: []const u8) !std.posix.mode_t {
    const st = try tmp.dir.statFile(testing.io, name, .{ .follow_symlinks = false });
    return st.permissions.toMode() & 0o7777;
}

test "a rewrite keeps the file's mode within its maximum, and its owner" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "c"), null);
    defer f.close();
    const private: Mode = .{ .create = 0o600, .max = 0o600 };
    // New: the create mode, whatever the umask.
    try f.write("a\n", private);
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), try modeOf(&tmp, "c"));
    // Tighter by hand: kept.
    try tmp.dir.setFilePermissions(testing.io, "c", .fromMode(0o400), .{});
    try f.write("b\n", private);
    try testing.expectEqual(@as(std.posix.mode_t, 0o400), try modeOf(&tmp, "c"));
    // Looser by hand: brought back within the maximum, never loosened.
    try tmp.dir.setFilePermissions(testing.io, "c", .fromMode(0o644), .{});
    try f.write("c\n", private);
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), try modeOf(&tmp, "c"));
    // A file without secrets keeps a hand-set mode.
    try tmp.dir.setFilePermissions(testing.io, "c", .fromMode(0o640), .{});
    try f.write("d\n", .{ .create = 0o644, .max = 0o777 });
    try testing.expectEqual(@as(std.posix.mode_t, 0o640), try modeOf(&tmp, "c"));
    // Its owner and group stay (as root, a file of another user's too).
    const owned = try File.statOwner(tmp.dir.handle, "c");
    try testing.expect(owned.uid == std.c.geteuid());
    try testing.expectEqual(@as(std.posix.mode_t, 0o640), owned.mode);
}

test "a rewrite through a symbolic link replaces the file it names, and the link stays" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testing.io, "etc/real");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "etc/real/users", .data = "old\n" });
    try tmp.dir.setFilePermissions(testing.io, "etc/real/users", .fromMode(0o400), .{});
    try tmp.dir.symLink(testing.io, "real/users", "etc/users", .{});
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "etc/users"), null);
    defer f.close();
    try readFirst(&f);
    try f.write("new\n", .{ .create = 0o600, .max = 0o600 });
    const st = try tmp.dir.statFile(testing.io, "etc/users", .{ .follow_symlinks = false });
    try testing.expectEqual(Io.File.Kind.sym_link, st.kind);
    const text = try readBack(&tmp, "etc/real/users");
    defer testing.allocator.free(text);
    try testing.expectEqualStrings("new\n", text);
    try testing.expectEqual(@as(std.posix.mode_t, 0o400), try modeOf(&tmp, "etc/real/users"));
    // A link to nothing is refused rather than replaced by a file.
    const saved = testing.log_level;
    testing.log_level = .err;
    defer testing.log_level = saved;
    try tmp.dir.symLink(testing.io, "real/gone", "etc/dangling", .{});
    var g = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "etc/dangling"), null);
    defer g.close();
    try testing.expectError(error.Store, g.write("x\n", .{ .create = 0o600, .max = 0o600 }));
    const kept = try tmp.dir.statFile(testing.io, "etc/dangling", .{ .follow_symlinks = false });
    try testing.expectEqual(Io.File.Kind.sym_link, kept.kind);
}

/// A read of `f` refused, saying `why`: reported once, as a file that
/// doesn't parse is, so a second look reads nothing, and changes refused.
fn expectRefused(f: *File, why: []const u8) !void {
    try testing.expectEqual(null, try f.changed());
    try testing.expect(f.health == .broken);
    try testing.expect(std.mem.indexOf(u8, f.parse_error.text(), why) != null);
    try testing.expectEqual(null, try f.changed());
    try testing.expectError(error.Store, f.writable());
}

test "a read takes only the file a write would replace, and a write only the file read" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const saved = testing.log_level;
    testing.log_level = .err;
    defer testing.log_level = saved;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    // By name: on Linux the test directory is an O_PATH descriptor,
    // which glibc's fchmod refuses (EBADF).
    try tmp.dir.setFilePermissions(testing.io, ".", .fromMode(0o755), .{});
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "secret", .data = "hal:0123\n" });
    // A store directory others can write (as NAME's is to root).
    try tmp.dir.createDir(testing.io, "open", .default_dir);
    try tmp.dir.setFilePermissions(testing.io, "open", .fromMode(0o777), .{});
    // A link there to another file isn't read...
    try tmp.dir.symLink(testing.io, "../secret", "open/link", .{});
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "open/link"), null);
    defer f.close();
    try expectRefused(&f, "symbolic link");
    // ...nor a hard link to one...
    try tmp.dir.hardLink("secret", tmp.dir, "open/hard", testing.io, .{});
    var g = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "open/hard"), null);
    defer g.close();
    try expectRefused(&g, "hard link");
    // ...nor a FIFO, which would wait for a writer.
    const posix = struct {
        extern "c" fn mkfifo(path: [*:0]const u8, mode: std.c.mode_t) c_int;
    };
    var fbuf: [std.fs.max_path_bytes]u8 = undefined;
    const fifo = try std.fmt.bufPrintSentinel(&fbuf, "{s}", .{try tmpPath(&tmp, &buf, "open/fifo")}, 0);
    try testing.expectEqual(@as(c_int, 0), posix.mkfifo(fifo, 0o600));
    var h = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "open/fifo"), null);
    defer h.close();
    try expectRefused(&h, "regular file");
    // A file swapped in after the read isn't replaced by its edit.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "open/users", .data = "a\n" });
    var k = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "open/users"), null);
    defer k.close();
    try readFirst(&k);
    try tmp.dir.rename("open/users", tmp.dir, "open/old", testing.io);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "open/users", .data = "b\n" });
    try testing.expectError(error.Store, k.write("c\n", .{ .create = 0o600, .max = 0o600 }));
    const kept = try readBack(&tmp, "open/users");
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("b\n", kept);
    // Read again, it is written.
    try readFirst(&k);
    try k.write("c\n", .{ .create = 0o600, .max = 0o600 });
}

test "a rewrite follows no symbolic link another user could have put there" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const saved = testing.log_level;
    testing.log_level = .err;
    defer testing.log_level = saved;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    // Whatever the umask.
    // By name: on Linux the test directory is an O_PATH descriptor,
    // which glibc's fchmod refuses (EBADF).
    try tmp.dir.setFilePermissions(testing.io, ".", .fromMode(0o755), .{});
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "victim", .data = "keep\n" });
    // A store directory others can write (as NAME's is to root): a link
    // swapped in for the file is refused, and what it names is kept.
    try tmp.dir.createDir(testing.io, "open", .default_dir);
    try tmp.dir.setFilePermissions(testing.io, "open", .fromMode(0o777), .{});
    try tmp.dir.symLink(testing.io, "../victim", "open/users", .{});
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "open/users"), null);
    defer f.close();
    try testing.expectError(error.Store, f.write("x\n", .{ .create = 0o600, .max = 0o600 }));
    // So is one on the way to it.
    try tmp.dir.createDir(testing.io, "real", .default_dir);
    try tmp.dir.symLink(testing.io, "../real", "open/dir", .{ .is_directory = true });
    var g = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "open/dir/users"), null);
    defer g.close();
    try testing.expectError(error.Store, g.write("x\n", .{ .create = 0o600, .max = 0o600 }));
    const kept = try readBack(&tmp, "victim");
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("keep\n", kept);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, "real/users", .{}));
    // A file there is written, and no group or others may write it.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "open/c", .data = "a\n" });
    try tmp.dir.setFilePermissions(testing.io, "open/c", .fromMode(0o666), .{});
    var h = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "open/c"), null);
    defer h.close();
    try readFirst(&h);
    try h.write("b\n", .{ .create = 0o644, .max = 0o777 });
    try testing.expectEqual(@as(std.posix.mode_t, 0o644), try modeOf(&tmp, "open/c"));
    // `..` after a link leaves where the link leads, as the kernel does.
    try tmp.dir.createDirPath(testing.io, "a/b");
    try tmp.dir.symLink(testing.io, "a/b", "ab", .{ .is_directory = true });
    var k = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "ab/../c"), null);
    defer k.close();
    try k.write("c\n", .{ .create = 0o644, .max = 0o777 });
    const c = try readBack(&tmp, "a/c");
    defer testing.allocator.free(c);
    try testing.expectEqualStrings("c\n", c);
}

test "as root, a file in a directory another user owns goes to that user" {
    if (std.c.geteuid() != 0) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    // By name: on Linux the test directory is an O_PATH descriptor,
    // which glibc's fchmod refuses (EBADF).
    try tmp.dir.setFilePermissions(testing.io, ".", .fromMode(0o755), .{});
    const nobody = 65534;
    // NAME's store directory, as `serve --run-as NAME` needs it.
    try tmp.dir.createDir(testing.io, "name", .default_dir);
    // By name, as the directory's own descriptor would be O_PATH on Linux
    // (glibc's fchown refuses it), and `Dir.setFileOwner` isn't written yet.
    try testing.expectEqual(@as(c_int, 0), std.c.fchownat(tmp.dir.handle, "name", nobody, nobody, 0));
    try tmp.dir.setFilePermissions(testing.io, "name", .fromMode(0o700), .{});
    // A new file, and one root owns (as NAME could swap in).
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "name/users"), null);
    defer f.close();
    try f.write("hal:\n", .{ .create = 0o600, .max = 0o600 });
    var o = try File.statOwner(tmp.dir.handle, "name/users");
    try testing.expectEqual(@as(std.posix.uid_t, nobody), o.uid);
    try testing.expectEqual(@as(std.posix.gid_t, nobody), o.gid);
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), o.mode);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "name/c", .data = "a\n" });
    var g = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "name/c"), null);
    defer g.close();
    try readFirst(&g);
    try g.write("b\n", .{ .create = 0o644, .max = 0o777 });
    o = try File.statOwner(tmp.dir.handle, "name/c");
    try testing.expectEqual(@as(std.posix.uid_t, nobody), o.uid);
    // In root's own directory, a file keeps whatever owner it has.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "kept", .data = "a\n" });
    var kf = try tmp.dir.openFile(testing.io, "kept", .{});
    try kf.setOwner(testing.io, nobody, nobody);
    kf.close(testing.io);
    var h = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "kept"), null);
    defer h.close();
    try readFirst(&h);
    try h.write("b\n", .{ .create = 0o600, .max = 0o600 });
    o = try File.statOwner(tmp.dir.handle, "kept");
    try testing.expectEqual(@as(std.posix.uid_t, nobody), o.uid);
    try testing.expectEqual(@as(std.posix.gid_t, nobody), o.gid);
}

test "reading a file in a missing directory creates nothing; writing creates it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "no/such/users"), null);
    defer f.close();
    // Missing, as it was: no change.
    try testing.expectEqual(null, try f.changed());
    try testing.expect((try f.current()).exists == false);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, "no", .{}));
    // Its canonical path still names it, through the directory that exists.
    const canon = try f.canonical(testing.allocator);
    defer testing.allocator.free(canon);
    try testing.expectStringEndsWith(canon, "/no/such/users");
    try testing.expect(canon[0] == '/');
    try f.write("hal:\n", .{ .create = 0o600, .max = 0o600 });
    const back = try readBack(&tmp, "no/such/users");
    defer testing.allocator.free(back);
    try testing.expectEqualStrings("hal:\n", back);
    // The same, once written, by its real path.
    const again = try f.canonical(testing.allocator);
    defer testing.allocator.free(again);
    try testing.expectEqualStrings(canon, again);
}

test "a canceled read is Canceled, not a failed file" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "c"), null);
    defer f.close();
    const spin = struct {
        fn run(file: *File) anyerror!void {
            while (true) _ = try file.current();
        }
    }.run;
    var task = testing.io.concurrent(spin, .{&f}) catch return error.SkipZigTest;
    try testing.expectError(error.Canceled, task.cancel(testing.io));
}

test "a replaced directory's file is still seen, and written" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    try tmp.dir.createDir(testing.io, "d", .default_dir);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "d/c", .data = "a\n" });
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "d/c"), null);
    defer f.close();
    try readFirst(&f);
    // Moved away and made again, as `rm -rf; mkdir` or a restore does.
    try tmp.dir.rename("d", tmp.dir, "old", testing.io);
    try tmp.dir.createDir(testing.io, "d", .default_dir);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "d/c", .data = "b\n" });
    const text = (try f.changed()).?;
    defer testing.allocator.free(text);
    try testing.expectEqualStrings("b\n", text);
    // What was read is what a write finds, so it goes ahead, and its own
    // write is no change to the next look.
    try f.write("c\n", .{ .create = 0o600, .max = 0o600 });
    try testing.expectEqual(null, try f.changed());
    const kept = try readBack(&tmp, "d/c");
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("c\n", kept);
}

test "a failed look for a change is reported once, and recovery keeps the health before" {
    // Root may stat through a directory it can't search.
    if (std.c.geteuid() == 0) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const saved = testing.log_level;
    testing.log_level = .err;
    defer testing.log_level = saved;
    try tmp.dir.createDirPath(testing.io, "p/d");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "p/d/c", .data = "a\n" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var problem: Problem = .{};
    var f = try File.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "p/d/c"), &problem);
    defer f.close();
    try readFirst(&f);
    // Good, then broken (as a file that doesn't parse is marked).
    for ([_]bool{ false, true }) |broken| {
        if (broken) {
            warn(&f.parse_error, "c:1: bad line", .{});
            f.markBroken();
        }
        const before = f.health;
        // By name: on Linux the test directory is an O_PATH descriptor.
        try tmp.dir.setFilePermissions(testing.io, "p", .fromMode(0o000), .{});
        try testing.expectEqual(null, try f.changed());
        try testing.expect(f.health == .unchecked);
        try testing.expect(std.mem.indexOf(u8, problem.text(), "cannot check") != null);
        try testing.expect(std.mem.indexOf(u8, problem.text(), "permission denied") != null);
        try testing.expectError(error.Store, f.writable());
        problem.len = 0;
        try testing.expectEqual(null, try f.changed());
        try testing.expectEqual(0, problem.len);
        try tmp.dir.setFilePermissions(testing.io, "p", .fromMode(0o755), .{});
        // Found as it was: not read or reported again.
        try testing.expectEqual(null, try f.changed());
        try testing.expectEqual(std.meta.activeTag(before), std.meta.activeTag(f.health));
        if (broken) try testing.expectEqualStrings("c:1: bad line", f.parse_error.text());
        try testing.expectEqual(0, problem.len);
    }
    // A change since is read.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "p/d/c", .data = "bb\n" });
    const text = (try f.changed()).?;
    defer testing.allocator.free(text);
    try testing.expectEqualStrings("bb\n", text);
}
