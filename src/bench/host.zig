//! The facts bench reports about a host, each a `PREFIXNAME VALUE` line:
//! its build, OS, and CPU on both sides; the share's file system for
//! `seed`; and, on Linux, `run`'s mount and session. Facts a platform
//! can't give are left out. No host, user, or path names, since results
//! are shared.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const linux = @import("linux.zig");

const os = builtin.os.tag;

/// `build PROGRAM TARGET MODE, hardware|software AES`; PROGRAM names
/// the tool and its version.
pub fn writeBuild(w: *Io.Writer, prefix: []const u8, program: []const u8) !void {
    try w.print("{s}build {s} {t}-{t}-{t} {t}, {s} AES\n", .{
        prefix,                                                                   program,
        builtin.cpu.arch,                                                         os,
        builtin.abi,                                                              builtin.mode,
        if (std.crypto.core.aes.has_hardware_support) "hardware" else "software",
    });
}

/// `os SYSTEM RELEASE MACHINE`, from uname; Windows names only itself.
pub fn writeOs(w: *Io.Writer, prefix: []const u8) !void {
    if (os == .windows) return w.print("{s}os Windows {t}\n", .{ prefix, builtin.cpu.arch });
    const u = std.posix.uname();
    try w.print("{s}os {s} {s} {s}\n", .{ prefix, std.mem.sliceTo(&u.sysname, 0), std.mem.sliceTo(&u.release, 0), std.mem.sliceTo(&u.machine, 0) });
}

/// `cpu [MODEL, ]N threads`.
pub fn writeCpu(gpa: Allocator, io: Io, w: *Io.Writer, prefix: []const u8) !void {
    try w.print("{s}cpu ", .{prefix});
    var mb: [256]u8 = undefined;
    if (cpuModel(gpa, io, &mb)) |m| try w.print("{s}, ", .{m});
    const n = std.Thread.getCpuCount() catch 0;
    try w.print("{d} threads\n", .{n});
}

fn cpuModel(gpa: Allocator, io: Io, buf: []u8) ?[]const u8 {
    switch (os) {
        .linux => {
            const text = readProc(gpa, io, "/proc/cpuinfo") catch return null;
            defer gpa.free(text);
            const m = linux.cpuModel(text) orelse return null;
            const n = @min(m.len, buf.len);
            @memcpy(buf[0..n], m[0..n]);
            return buf[0..n];
        },
        .macos => {
            var len: usize = buf.len;
            if (std.c.sysctlbyname("machdep.cpu.brand_string", buf.ptr, &len, null, 0) != 0) return null;
            return std.mem.sliceTo(buf[0..len], 0);
        },
        else => return null,
    }
}

/// A `/proc` file, at most 4 MiB; read to its end, since it reports no
/// size.
fn readProc(gpa: Allocator, io: Io, path: []const u8) ![]u8 {
    const f = try Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    var buf: [4096]u8 = undefined;
    var r = f.readerStreaming(io, &buf);
    return r.interface.allocRemaining(gpa, .limited(4 << 20));
}

/// A file system's type and free space.
pub const Fs = struct {
    /// The type's name, or its number in hex.
    name: []const u8,
    free: u64,
    in_memory: bool,
};

/// `fs TYPE, N GiB free` for the file system holding `path`; returns
/// what it found, or null where it can't tell.
pub fn writeFs(w: *Io.Writer, prefix: []const u8, path: [:0]const u8) !?Fs {
    var nb: [24]u8 = undefined;
    const fs = statFs(path, &nb) orelse return null;
    try w.print("{s}fs {s}, {d:.1} GiB free\n", .{ prefix, fs.name, @as(f64, @floatFromInt(fs.free)) / (1 << 30) });
    return fs;
}

const LinuxStatfs = extern struct {
    type: isize,
    bsize: isize,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [2]i32,
    namelen: isize,
    frsize: isize,
    flags: isize,
    spare: [4]isize,
};

const MacStatfs = extern struct {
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

fn statFs(path: [:0]const u8, buf: *[24]u8) ?Fs {
    switch (os) {
        .linux => {
            var s: LinuxStatfs = undefined;
            const rc = std.os.linux.syscall2(.statfs, @intFromPtr(path.ptr), @intFromPtr(&s));
            if (std.os.linux.errno(rc) != .SUCCESS) return null;
            const magic: u64 = @bitCast(@as(i64, s.type));
            const name = linux.fsName(magic) orelse (std.fmt.bufPrint(buf, "0x{x}", .{magic}) catch return null);
            const unit: u64 = @intCast(if (s.frsize > 0) s.frsize else s.bsize);
            return .{ .name = name, .free = s.bavail * unit, .in_memory = linux.inMemory(magic) };
        },
        .macos => {
            // x86_64's plain symbol fills the old 32-bit layout.
            const statfs = @extern(*const fn ([*:0]const u8, *MacStatfs) callconv(.c) c_int, .{
                .name = if (builtin.cpu.arch == .x86_64) "statfs$INODE64" else "statfs",
            });
            var s: MacStatfs = undefined;
            if (statfs(path.ptr, &s) != 0) return null;
            const name = std.mem.sliceTo(&s.fstypename, 0);
            const n = @min(name.len, buf.len);
            @memcpy(buf[0..n], name[0..n]);
            return .{ .name = buf[0..n], .free = s.bavail * s.bsize, .in_memory = false };
        },
        else => return null,
    }
}

/// `at YYYY-MM-DDTHH:MM:SSZ`, now.
pub fn writeTime(io: Io, w: *Io.Writer, prefix: []const u8, name: []const u8) !void {
    const ns = Io.Clock.real.now(io).nanoseconds;
    const secs: u64 = @intCast(@max(0, @divFloor(ns, std.time.ns_per_s)));
    const es: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    try w.print("{s}{s} {d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z\n", .{
        prefix,                  name,
        yd.year,                 md.month.numeric(),
        md.day_index + 1,        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
    });
}

/// `mount TYPE OPTION...` and `session SMB DIALECT, signed|unsigned|
/// encrypted (CIPHER)` for the mount holding `root`, on Linux; on
/// macOS, `mount TYPE` only.
pub fn writeMount(gpa: Allocator, io: Io, w: *Io.Writer, prefix: []const u8, root: [:0]const u8) !void {
    switch (os) {
        .linux => {},
        .macos => {
            var nb: [24]u8 = undefined;
            if (statFs(root, &nb)) |fs| try w.print("{s}mount {s}\n", .{ prefix, fs.name });
            return;
        },
        else => return,
    }
    var rb: [std.fs.max_path_bytes]u8 = undefined;
    const real = rb[0 .. Io.Dir.cwd().realPathFile(io, root, &rb) catch return];
    const info = readProc(gpa, io, "/proc/self/mountinfo") catch return;
    defer gpa.free(info);
    var pb: [std.fs.max_path_bytes]u8 = undefined;
    const m = linux.findMount(info, real, &pb) orelse return;
    try w.print("{s}mount {s}", .{ prefix, m.fstype });
    for (linux.reported_options) |want| {
        var it = std.mem.splitScalar(u8, m.options, ',');
        while (it.next()) |opt| {
            const key = opt[0 .. std.mem.indexOfScalar(u8, opt, '=') orelse opt.len];
            if (std.mem.eql(u8, key, want)) try w.print(" {s}", .{opt});
        }
    }
    try w.writeByte('\n');
    if (!std.mem.eql(u8, m.fstype, "cifs") and !std.mem.eql(u8, m.fstype, "smb3")) return;
    var ub: [512]u8 = undefined;
    const unc = linux.uncOf(m.source, &ub) orelse return;
    const data = readProc(gpa, io, "/proc/fs/cifs/DebugData") catch return;
    defer gpa.free(data);
    const s = linux.session(data, unc) orelse return;
    try w.print("{s}session SMB {s}, ", .{ prefix, s.dialect });
    if (s.encrypted)
        try w.print("encrypted ({s})\n", .{s.cipher orelse "?"})
    else
        try w.writeAll(if (s.signed) "signed\n" else "unsigned\n");
}
