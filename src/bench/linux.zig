//! Linux's descriptions of a host and its SMB mounts, as the kernel
//! writes them: `/proc/cpuinfo`, `/proc/self/mountinfo`, and
//! `/proc/fs/cifs/DebugData`. Pure text functions, so they're tested on
//! any host; the kernel is trusted, and a format they don't recognize
//! yields nothing.

const std = @import("std");

/// The first `model name` in `/proc/cpuinfo` (x86; ARM's has none).
pub fn cpuModel(cpuinfo: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, cpuinfo, '\n');
    while (it.next()) |line| {
        if (!std.mem.startsWith(u8, line, "model name")) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (v.len > 0) return v;
    }
    return null;
}

/// The `f_type`s of the file systems that keep their files in memory.
const tmpfs_magic = 0x01021994;
const ramfs_magic = 0x858458F6;

/// The name of a `statfs` `f_type`, for the ones a share is likely on.
pub fn fsName(magic: u64) ?[]const u8 {
    return switch (magic) {
        0xEF53 => "ext4",
        0x58465342 => "xfs",
        0x9123683E => "btrfs",
        0x2FC12FC1 => "zfs",
        0xCA451A4E => "bcachefs",
        0xF2F52010 => "f2fs",
        tmpfs_magic => "tmpfs",
        ramfs_magic => "ramfs",
        0x794C7630 => "overlayfs",
        0x6969 => "nfs",
        0xFE534D42 => "smb2",
        0xFF534D42 => "cifs",
        0x65735546 => "fuse",
        0x4D44 => "vfat",
        0x2011BAB0 => "exfat",
        0x7366746E => "ntfs3",
        else => null,
    };
}

/// Whether a file system of that `f_type` keeps its files in memory.
pub fn inMemory(magic: u64) bool {
    return magic == tmpfs_magic or magic == ramfs_magic;
}

/// One line of `/proc/self/mountinfo`, its mount point unescaped.
pub const Mount = struct {
    point: []const u8,
    fstype: []const u8,
    source: []const u8,
    options: []const u8,
};

/// The mount holding `path` (absolute, with no links): the one whose
/// mount point is its longest prefix, whole components only; the last
/// such line wins, as the kernel lists mounts in order. `buf` holds the
/// unescaped mount point.
pub fn findMount(mountinfo: []const u8, path: []const u8, buf: []u8) ?Mount {
    var best: ?Mount = null;
    var best_len: usize = 0;
    var it = std.mem.splitScalar(u8, mountinfo, '\n');
    var scratch: [std.fs.max_path_bytes]u8 = undefined;
    while (it.next()) |line| {
        const m = parseMount(line, &scratch) orelse continue;
        if (!within(path, m.point) or m.point.len < best_len) continue;
        if (m.point.len > buf.len) continue;
        @memcpy(buf[0..m.point.len], m.point);
        best = m;
        best.?.point = buf[0..m.point.len];
        best_len = m.point.len;
    }
    return best;
}

fn within(path: []const u8, point: []const u8) bool {
    if (!std.mem.startsWith(u8, path, point)) return false;
    return path.len == point.len or std.mem.eql(u8, point, "/") or path[point.len] == '/';
}

/// `ID PARENT MAJ:MIN ROOT POINT OPTIONS [OPTIONAL...] - TYPE SOURCE SUPER`.
fn parseMount(line: []const u8, buf: []u8) ?Mount {
    var f = std.mem.tokenizeScalar(u8, line, ' ');
    for (0..4) |_| _ = f.next() orelse return null;
    const point = unescape(f.next() orelse return null, buf) orelse return null;
    _ = f.next() orelse return null;
    while (f.next()) |x| if (std.mem.eql(u8, x, "-")) break;
    const fstype = f.next() orelse return null;
    const source = f.next() orelse return null;
    const options = f.next() orelse "";
    return .{ .point = point, .fstype = fstype, .source = source, .options = options };
}

/// Undoes mountinfo's octal escapes (`\040` for a space).
fn unescape(s: []const u8, buf: []u8) ?[]const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (n += 1) {
        if (n >= buf.len) return null;
        if (s[i] == '\\' and i + 4 <= s.len) {
            if (std.fmt.parseInt(u8, s[i + 1 .. i + 4], 8)) |b| {
                buf[n] = b;
                i += 4;
                continue;
            } else |_| {}
        }
        buf[n] = s[i];
        i += 1;
    }
    return buf[0..n];
}

/// The mount options worth reporting, in this order.
const reported_options = [_][]const u8{ "vers", "seal", "sign", "cache", "actimeo", "rsize", "wsize", "rasize" };

/// Each of mountinfo's comma-separated `options` that's worth
/// reporting, as ` OPTION`, in `reported_options`' order.
pub fn writeOptions(w: *std.Io.Writer, options: []const u8) std.Io.Writer.Error!void {
    for (reported_options) |want| {
        var it = std.mem.splitScalar(u8, options, ',');
        while (it.next()) |opt| {
            const key = opt[0 .. std.mem.indexOfScalar(u8, opt, '=') orelse opt.len];
            if (std.mem.eql(u8, key, want)) try w.print(" {s}", .{opt});
        }
    }
}

/// How a session's messages are protected, weakest first.
pub const Protection = enum { unsigned, signed, encrypted };

/// What a CIFS session negotiated, from `DebugData`.
pub const Session = struct {
    dialect: []const u8 = "",
    protection: Protection = .unsigned,
    cipher: ?[]const u8 = null,

    /// Raises the protection to `p`, never lowering it.
    fn atLeast(s: *Session, p: Protection) void {
        if (@backingInt(p) > @backingInt(s.protection)) s.protection = p;
    }
};

/// The session of the connection that has the share `unc`
/// (`\\HOST\SHARE`, compared without case), from `DebugData`'s server
/// blocks (each opens with `N) ConnectionId:`).
pub fn session(debugdata: []const u8, unc: []const u8) ?Session {
    var it = std.mem.splitScalar(u8, debugdata, '\n');
    var cur: Session = .{};
    var in_server = false;
    var found = false;
    // Lines of the share's entry, until a blank one, may say "encrypted".
    var in_share = false;
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (startsNumbered(line, "ConnectionId:")) {
            if (found) return cur;
            cur = .{};
            in_server = true;
            continue;
        }
        if (!in_server) continue;
        if (line.len == 0) {
            in_share = false;
            continue;
        }
        if (std.mem.indexOf(u8, line, "Dialect 0x")) |d| {
            const hex = line[d + "Dialect 0x".len ..];
            const end = std.mem.indexOfScalar(u8, hex, ' ') orelse hex.len;
            cur.dialect = dialectName(hex[0..end]);
            if (std.mem.indexOf(u8, hex[end..], "signed") != null) cur.atLeast(.signed);
        } else if (std.mem.startsWith(u8, line, "Encryption: Negotiated cipher (")) {
            const v = line["Encryption: Negotiated cipher (".len..];
            if (std.mem.indexOfScalar(u8, v, ')')) |e| cur.cipher = v[0..e];
        } else if (std.mem.startsWith(u8, line, "Security type:") and std.mem.endsWith(u8, line, " encrypted")) {
            cur.atLeast(.encrypted);
        } else if (numbered(line)) |rest| {
            in_share = std.ascii.startsWithIgnoreCase(rest, unc) and rest.len > unc.len and rest[unc.len] == ' ';
            if (in_share) found = true;
        }
        if (in_share and std.mem.endsWith(u8, line, " encrypted")) cur.atLeast(.encrypted);
    }
    return if (found) cur else null;
}

/// `N) REST`: REST, else null.
fn numbered(line: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < line.len and std.ascii.isDigit(line[i])) i += 1;
    if (i == 0 or i + 1 >= line.len or line[i] != ')' or line[i + 1] != ' ') return null;
    return line[i + 2 ..];
}

fn startsNumbered(line: []const u8, word: []const u8) bool {
    const rest = numbered(line) orelse return false;
    return std.mem.startsWith(u8, rest, word);
}

fn dialectName(hex: []const u8) []const u8 {
    const names = [_]struct { []const u8, []const u8 }{
        .{ "311", "3.1.1" },
        .{ "302", "3.0.2" },
        .{ "300", "3.0" },
        .{ "210", "2.1" },
        .{ "202", "2.0.2" },
    };
    for (names) |n| if (std.mem.eql(u8, hex, n[0])) return n[1];
    return hex;
}

/// `//HOST/SHARE[/...]` as `\\HOST\SHARE` in `buf`.
pub fn uncOf(source: []const u8, buf: []u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, source, "//")) return null;
    var it = std.mem.splitScalar(u8, source[2..], '/');
    const host = it.next() orelse return null;
    const share = it.next() orelse return null;
    if (host.len == 0 or share.len == 0) return null;
    return std.fmt.bufPrint(buf, "\\\\{s}\\{s}", .{ host, share }) catch null;
}

// Captured 2026-12-24 from Alpine 3.24's kernel (CIFS 2.57), mounting
// zsmbd 0.5.0, once signed and once with `seal`.
const signed_data =
    \\Servers: 
    \\1) ConnectionId: 0x1 Hostname: 192.168.64.1 
    \\Number of credits: 527,1,1 Dialect 0x311 signed
    \\Encryption: Negotiated cipher (AES128-GCM)
    \\
    \\    Sessions: 
    \\    1) Address: 192.168.64.1 Uses: 1 Capability: 0x300044    Session Status: 1 
    \\    Security type: RawNTLMSSP  SessionId: 0x2
    \\
    \\    Shares: 
    \\    0) IPC: \\192.168.64.1\IPC$ Mounts: 1 DevInfo: 0x0 Attributes: 0x0
    \\    PathComponentMax: 0 Status: 1 type: 0 Serial Number: 0x0
    \\
    \\    1) \\192.168.64.1\bench Mounts: 1 DevInfo: 0x0 Attributes: 0x6
    \\    PathComponentMax: 255 Status: 1 type: DISK Serial Number: 0x66d8e325
    \\
;
const sealed_data =
    \\1) ConnectionId: 0x1 Hostname: 10.0.0.9 
    \\Number of credits: 1,1,1 Dialect 0x300
    \\
    \\    Shares: 
    \\    0) \\10.0.0.9\other Mounts: 1 DevInfo: 0x0 Attributes: 0x6
    \\
    \\2) ConnectionId: 0x2 Hostname: 192.168.64.1 
    \\Number of credits: 527,1,1 Dialect 0x311 signed
    \\Encryption: Negotiated cipher (AES128-GCM)
    \\
    \\    Shares: 
    \\    1) \\192.168.64.1\bench Mounts: 1 DevInfo: 0x0 Attributes: 0x6
    \\    PathComponentMax: 255 Status: 1 type: DISK Serial Number: 0x66d8e325 encrypted
    \\
;

// Not captured: `signed_data` with the session's own " encrypted", as
// the kernel's cifs_debug.c appends it when the server encrypts the
// whole session, rather than one share.
const session_sealed_data =
    \\1) ConnectionId: 0x1 Hostname: 192.168.64.1 
    \\Number of credits: 527,1,1 Dialect 0x311 signed
    \\Encryption: Negotiated cipher (AES256-GCM)
    \\
    \\    Sessions: 
    \\    1) Address: 192.168.64.1 Uses: 1 Capability: 0x300044    Session Status: 1 
    \\    Security type: RawNTLMSSP  SessionId: 0x2 encrypted
    \\
    \\    Shares: 
    \\    1) \\192.168.64.1\bench Mounts: 1 DevInfo: 0x0 Attributes: 0x6
    \\
;

// docs/reference.md, bench, Client session.
test "the session of a mount's share, signed or encrypted" {
    const t = std.testing;
    const s = session(signed_data, "\\\\192.168.64.1\\BENCH").?;
    try t.expectEqualStrings("3.1.1", s.dialect);
    try t.expectEqual(Protection.signed, s.protection);
    try t.expectEqualStrings("AES128-GCM", s.cipher.?);
    const e = session(sealed_data, "\\\\192.168.64.1\\bench").?;
    try t.expectEqual(Protection.encrypted, e.protection);
    try t.expectEqualStrings("3.1.1", e.dialect);
    const o = session(sealed_data, "\\\\10.0.0.9\\other").?;
    try t.expect(o.protection == .unsigned and o.cipher == null);
    try t.expectEqualStrings("3.0", o.dialect);
    try t.expect(session(signed_data, "\\\\192.168.64.1\\ben") == null);
    const whole = session(session_sealed_data, "\\\\192.168.64.1\\bench").?;
    try t.expectEqual(Protection.encrypted, whole.protection);
    try t.expectEqualStrings("AES256-GCM", whole.cipher.?);
}

// docs/reference.md, bench, Client mount.
test "the mount options worth reporting, in their order" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeOptions(&w, "rw,relatime,rsize=4194304,vers=3.1.1,cache=strict,username=hal,seal,sign,actimeo=0,versx=1,wsize=65536,rasize=8388608");
    try std.testing.expectEqualStrings(" vers=3.1.1 seal sign cache=strict actimeo=0 rsize=4194304 wsize=65536 rasize=8388608", w.buffered());
    w = .fixed(&buf);
    try writeOptions(&w, "rw,relatime");
    try std.testing.expectEqualStrings("", w.buffered());
}

test "a path's mount, its point unescaped" {
    const t = std.testing;
    const info =
        \\22 1 0:21 / / rw - ext4 /dev/vda rw
        \\42 22 0:35 / /tmp/my\040bench rw,relatime - cifs //192.168.64.1/bench rw,vers=3.1.1,cache=strict,seal,rsize=4194304
        \\43 22 0:36 / /tmp/my rw - tmpfs tmpfs rw
    ;
    var buf: [256]u8 = undefined;
    const m = findMount(info, "/tmp/my bench/sub", &buf).?;
    try t.expectEqualStrings("/tmp/my bench", m.point);
    try t.expectEqualStrings("cifs", m.fstype);
    try t.expectEqualStrings("//192.168.64.1/bench", m.source);
    try t.expectEqualStrings("ext4", findMount(info, "/tmp/mybench", &buf).?.fstype);
    try t.expectEqualStrings("tmpfs", findMount(info, "/tmp/my", &buf).?.fstype);
    var ub: [64]u8 = undefined;
    try t.expectEqualStrings("\\\\192.168.64.1\\bench", uncOf("//192.168.64.1/bench/sub", &ub).?);
    try t.expectEqual(null, uncOf("/dev/vda", &ub));
}

test "cpuinfo's model, where it has one" {
    try std.testing.expectEqualStrings("AMD Ryzen 7 5800U", cpuModel("processor\t: 0\nmodel name\t: AMD Ryzen 7 5800U\n").?);
    try std.testing.expectEqual(null, cpuModel("processor\t: 0\nCPU part\t: 0xd0c\n"));
}
