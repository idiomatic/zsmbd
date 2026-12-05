//! A plain-text file that zsmbd keeps and that may also be edited by hand:
//! change detection, reading, and atomic replacement. Shared by
//! textconf.zig and textusers.zig.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const max_file = 16 * 1024 * 1024;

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
    /// The file on disk doesn't parse: lookups use the last good contents,
    /// and changes are refused so they can't overwrite the hand edit.
    broken: bool = false,
    /// Where every problem with this file is reported (the store's).
    report: ?*Problem,
    /// Why the file is `broken`, with its line, for each refused change.
    parse_error: Problem = .{},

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
        if (f.dir) |d| return d;
        f.dir = Io.Dir.cwd().openDir(f.io, f.dir_path, .{}) catch |e| switch (e) {
            error.FileNotFound => return null,
            error.Canceled => return error.Canceled,
            else => return fail(f.report, "cannot open {s}: {s}", .{ f.dir_path, @errorName(e) }),
        };
        return f.dir;
    }

    /// The directory, created if missing (for a write).
    fn madeDir(f: *File) Error!Io.Dir {
        if (try f.existingDir()) |d| return d;
        Io.Dir.cwd().createDirPath(f.io, f.dir_path) catch |e| return f.ioFail(e, "cannot create", f.dir_path);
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
                else => return f.ioFail(e, "cannot resolve", f.path),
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
                else => return f.ioFail(e, "cannot resolve", f.path),
            }
        }
    }

    /// Reports an I/O failure on `what`, passing `Canceled` through.
    fn ioFail(f: *File, e: anyerror, comptime verb: []const u8, what: []const u8) Error {
        if (e == error.Canceled) return error.Canceled;
        return fail(f.report, verb ++ " {s}: {s}", .{ what, @errorName(e) });
    }

    /// Notes that the file doesn't parse, for `writable` to repeat; the
    /// message is already in `parse_error`.
    pub fn markBroken(f: *File) void {
        f.broken = true;
        if (f.report) |r| r.* = f.parse_error;
    }

    pub fn close(f: *File) void {
        if (f.dir) |d| d.close(f.io);
        f.gpa.free(f.path);
    }

    pub fn current(f: *File) Error!Stamp {
        const d = try f.existingDir() orelse return .{};
        const st = d.statFile(f.io, f.name, .{}) catch |e| switch (e) {
            error.FileNotFound => return .{},
            else => return f.ioFail(e, "cannot stat", f.path),
        };
        return .{ .inode = @intCast(st.inode), .size = st.size, .mtime = st.mtime.nanoseconds, .exists = true };
    }

    /// The file's new contents when it changed since the last look, else null.
    pub fn changed(f: *File) Error!?[]u8 {
        const s = try f.current();
        if (std.meta.eql(s, f.stamp)) return null;
        const text = if (!s.exists) try f.gpa.alloc(u8, 0) else f.dir.?.readFileAlloc(f.io, f.name, f.gpa, .limited(max_file)) catch |e| switch (e) {
            error.FileNotFound => try f.gpa.alloc(u8, 0),
            error.OutOfMemory => return error.OutOfMemory,
            else => return f.ioFail(e, "cannot read", f.path),
        };
        f.stamp = s;
        return text;
    }

    pub fn writable(f: *File) Error!void {
        if (f.broken) return fail(f.report, "{s}; fix it before making changes", .{f.parse_error.text()});
    }

    /// Replaces the file with `data`, atomically. A symbolic link is
    /// followed, so the file it names is replaced and the link stays (one
    /// to a missing file is refused). An existing file keeps its owner
    /// (when running as root, the only user who can give a file to
    /// another) and its mode, within `mode.max`.
    pub fn write(f: *File, data: []const u8, mode: Mode) Error!void {
        // On failure, the next lookup rereads the file.
        f.stamp = .{};
        const dir = try f.madeDir();
        var real_buf: [std.fs.max_path_bytes]u8 = undefined;
        // Where the data goes: the file, or the one its link names.
        var target_dir = dir;
        var target: []const u8 = f.name;
        var link_dir: ?Io.Dir = null;
        defer if (link_dir) |d| d.close(f.io);
        if (dir.realPathFile(f.io, f.name, &real_buf)) |n| {
            const real = real_buf[0..n];
            target = std.fs.path.basename(real);
            const parent = std.fs.path.dirname(real) orelse "/";
            link_dir = Io.Dir.openDirAbsolute(f.io, parent, .{}) catch |e| return f.ioFail(e, "cannot open", parent);
            target_dir = link_dir.?;
        } else |e| switch (e) {
            error.FileNotFound => {
                // Missing, or a link to something missing, which a
                // replacement would quietly turn into a file.
                if (dir.statFile(f.io, f.name, .{ .follow_symlinks = false })) |st| {
                    if (st.kind == .sym_link) return fail(f.report, "cannot write {s}: it is a symbolic link to a missing file", .{f.path});
                } else |_| {}
            },
            else => return f.ioFail(e, "cannot resolve", f.path),
        }
        const old = try ownerAndMode(f, target_dir, target);
        const new_mode = if (old) |o| o.mode & mode.max else mode.create;
        var af = target_dir.createFileAtomic(f.io, target, .{ .replace = true, .permissions = .fromMode(new_mode) }) catch |e|
            return f.ioFail(e, "cannot write", f.path);
        defer af.deinit(f.io);
        // Exactly, whatever the umask.
        af.file.setPermissions(f.io, .fromMode(new_mode)) catch |e| return f.ioFail(e, "cannot set the mode of", f.path);
        if (old) |o| if (std.c.geteuid() == 0) {
            af.file.setOwner(f.io, o.uid, o.gid) catch |e| return f.ioFail(e, "cannot keep the owner of", f.path);
        };
        af.file.writeStreamingAll(f.io, data) catch |e| return f.ioFail(e, "cannot write", f.path);
        af.file.sync(f.io) catch |e| if (e == error.Canceled) return error.Canceled;
        af.replace(f.io) catch |e| return f.ioFail(e, "cannot replace", f.path);
        f.stamp = try f.current();
    }

    const Owned = struct { uid: std.posix.uid_t, gid: std.posix.gid_t, mode: std.posix.mode_t };

    /// The owner and permission bits of `name` in `dir`; null if it doesn't
    /// exist. From the OS directly, because `Io`'s stat has no owner.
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
    /// fstatat(2) elsewhere.
    fn statOwner(dir: std.posix.fd_t, name: [*:0]const u8) error{ FileNotFound, StatFailed }!Owned {
        if (@import("builtin").os.tag == .linux) {
            const linux = std.os.linux;
            var st: linux.Statx = undefined;
            return switch (linux.errno(linux.statx(dir, name, 0, .{ .UID = true, .GID = true, .MODE = true }, &st))) {
                .SUCCESS => .{ .uid = st.uid, .gid = st.gid, .mode = st.mode & 0o7777 },
                .NOENT => error.FileNotFound,
                else => error.StatFailed,
            };
        }
        var st: std.c.Stat = undefined;
        if (std.c.fstatat(dir, name, &st, 0) == 0) return .{ .uid = st.uid, .gid = st.gid, .mode = @intCast(st.mode & 0o7777) };
        return if (std.c.errno(-1) == .NOENT) error.FileNotFound else error.StatFailed;
    }

    pub fn checkPrivate(f: *File) void {
        const d = f.dir orelse return;
        const st = d.statFile(f.io, f.name, .{}) catch return;
        if (@hasDecl(Io.File.Permissions, "toMode") and st.permissions.toMode() & 0o077 != 0)
            std.log.warn("{s} is readable by other users; it holds password hashes (chmod 600)", .{f.path});
    }
};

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

/// Report a store problem: logged, and kept in `p` if given. A warning,
/// because a running server keeps working with the last good contents;
/// callers that can't go on log errors.
pub fn fail(p: ?*Problem, comptime fmt: []const u8, args: anytype) error{Store} {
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
    return error.Store;
}

pub fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r");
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
        fn run(file: *File) Error!void {
            while (true) _ = try file.current();
        }
    }.run;
    var task = testing.io.concurrent(spin, .{&f}) catch return error.SkipZigTest;
    try testing.expectError(error.Canceled, task.cancel(testing.io));
}
