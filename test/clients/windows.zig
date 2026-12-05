//! Windows: CopyFileW (a server-side copy), GetDiskFreeSpaceExW, and the
//! steps only Windows runs (the read-only attribute, share modes, byte-
//! range locks, named streams, and renames under open files), through
//! kernel32 so each checks the exact Win32 error.

const std = @import("std");
const windows = std.os.windows;
const steps = @import("steps.zig");
const Ctx = steps.Ctx;
const Error = steps.Error;

const HANDLE = windows.HANDLE;
const BOOL = c_int;
const Path = [*:0]const u16;

const Overlapped = extern struct {
    internal: usize = 0,
    internal_high: usize = 0,
    offset: u32 = 0,
    offset_high: u32 = 0,
    event: ?HANDLE = null,
};

extern "kernel32" fn GetLastError() callconv(.winapi) u32;
extern "kernel32" fn CreateFileW(name: Path, access: u32, share: u32, security: ?*anyopaque, disposition: u32, flags: u32, template: ?HANDLE) callconv(.winapi) HANDLE;
extern "kernel32" fn CloseHandle(h: HANDLE) callconv(.winapi) BOOL;
extern "kernel32" fn DeleteFileW(name: Path) callconv(.winapi) BOOL;
extern "kernel32" fn CopyFileW(from: Path, to: Path, fail_if_exists: BOOL) callconv(.winapi) BOOL;
extern "kernel32" fn MoveFileExW(from: Path, to: Path, flags: u32) callconv(.winapi) BOOL;
extern "kernel32" fn GetFileAttributesW(name: Path) callconv(.winapi) u32;
extern "kernel32" fn SetFileAttributesW(name: Path, attributes: u32) callconv(.winapi) BOOL;
extern "kernel32" fn LockFileEx(h: HANDLE, flags: u32, reserved: u32, low: u32, high: u32, overlapped: *Overlapped) callconv(.winapi) BOOL;
extern "kernel32" fn UnlockFileEx(h: HANDLE, reserved: u32, low: u32, high: u32, overlapped: *Overlapped) callconv(.winapi) BOOL;
extern "kernel32" fn GetDiskFreeSpaceExW(dir: Path, available: ?*u64, total: ?*u64, free: ?*u64) callconv(.winapi) BOOL;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const FILE_SHARE_DELETE: u32 = 4;
const share_rw = FILE_SHARE_READ | FILE_SHARE_WRITE;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const INVALID_FILE_ATTRIBUTES: u32 = 0xffff_ffff;
const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_SHARING_VIOLATION: u32 = 32;
const ERROR_LOCK_VIOLATION: u32 = 33;
const ERROR_INVALID_NAME: u32 = 123;

/// "ERROR_NAME (N)" for a Win32 error code.
const Code = struct {
    code: u32,
    pub fn format(self: Code, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const name = std.enums.tagName(windows.Win32Error, @fromBackingInt(@intCast(self.code))) orelse "an unknown error";
        try w.print("ERROR_{s} ({d})", .{ name, self.code });
    }
};

fn lastError() Code {
    return .{ .code = GetLastError() };
}

/// Fails the step: CALL WHAT gave GetLastError's code.
fn failCall(c: *Ctx, call: []const u8, what: []const u8) error{Failed} {
    return c.fail("{s} {s}: {f}", .{ call, what, lastError() });
}

/// Expects the call just made to have failed with WANT.
fn expectError(c: *Ctx, call: []const u8, what: []const u8, want: u32) Error!void {
    const got = GetLastError();
    if (got != want) return c.fail("{s} {s}: {f}, not {f}", .{ call, what, Code{ .code = got }, Code{ .code = want } });
}

/// The step's file SUB as a UTF-16 path.
fn wide(c: *Ctx, sub: []const u8) Error![:0]u16 {
    return wideOf(c, try c.stepPath(sub));
}

fn wideOf(c: *Ctx, path: []const u8) Error![:0]u16 {
    return std.unicode.wtf8ToWtf16LeAllocZ(c.arena, path) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidWtf8 => c.fail("path {s}: not WTF-8", .{path}),
    };
}

fn open(c: *Ctx, sub: []const u8, access: u32, share: u32) Error!HANDLE {
    const h = CreateFileW(try wide(c, sub), access, share, null, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, null);
    if (h == windows.INVALID_HANDLE_VALUE) return failCall(c, "CreateFileW", sub);
    return h;
}

fn close(h: HANDLE) void {
    _ = CloseHandle(h);
}

pub fn copy(c: *Ctx, from: [:0]const u8, to: [:0]const u8) Error![]const u8 {
    if (CopyFileW(try wideOf(c, from), try wideOf(c, to), 1) == 0) return failCall(c, "CopyFileW to", to);
    return "CopyFileW";
}

pub fn freeSpace(c: *Ctx) Error!steps.FreeSpace {
    var available: u64 = 0;
    if (GetDiskFreeSpaceExW(try wideOf(c, c.rw_root), &available, null, null) == 0)
        return failCall(c, "GetDiskFreeSpaceExW", c.rw_root);
    return .{ .bytes = available, .fs = null };
}

/// Opened with FILE_SHARE_DELETE, deleted, closed: gone.
pub fn deleteOpenFile(c: *Ctx) Error!void {
    try c.create(c.dir, "open.txt", "open\n");
    const h = try open(c, "open.txt", GENERIC_READ, share_rw | FILE_SHARE_DELETE);
    const deleted = DeleteFileW(try wide(c, "open.txt"));
    const code = lastError();
    close(h);
    if (deleted == 0) return c.fail("DeleteFileW open.txt while open: {f}", .{code});
    if (GetFileAttributesW(try wide(c, "open.txt")) != INVALID_FILE_ATTRIBUTES)
        return c.fail("GetFileAttributesW open.txt after close: still there", .{});
    try expectError(c, "GetFileAttributesW", "open.txt", ERROR_FILE_NOT_FOUND);
}

/// FILE_ATTRIBUTE_READONLY refuses overwriting and deleting, with
/// ERROR_ACCESS_DENIED, until cleared.
pub fn readonlyAttr(c: *Ctx) Error!void {
    try c.create(c.dir, "ro.txt", "keep\n");
    const path = try wide(c, "ro.txt");
    if (SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY) == 0) return failCall(c, "SetFileAttributesW READONLY", "ro.txt");
    const attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return failCall(c, "GetFileAttributesW", "ro.txt");
    if (attrs & FILE_ATTRIBUTE_READONLY == 0) return c.fail("GetFileAttributesW ro.txt: 0x{x}, not read-only", .{attrs});

    const h = CreateFileW(path, GENERIC_WRITE, share_rw, null, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, null);
    if (h != windows.INVALID_HANDLE_VALUE) {
        close(h);
        return c.fail("CreateFileW ro.txt CREATE_ALWAYS: overwrote a read-only file", .{});
    }
    try expectError(c, "CreateFileW CREATE_ALWAYS", "ro.txt", ERROR_ACCESS_DENIED);
    if (DeleteFileW(path) != 0) return c.fail("DeleteFileW ro.txt: deleted a read-only file", .{});
    try expectError(c, "DeleteFileW", "ro.txt", ERROR_ACCESS_DENIED);
    try c.expectContent(c.dir, "ro.txt", "keep\n");

    if (SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL) == 0) return failCall(c, "SetFileAttributesW NORMAL", "ro.txt");
    if (DeleteFileW(path) == 0) return failCall(c, "DeleteFileW", "ro.txt");
}

/// A handle opened with no sharing refuses a second open,
/// ERROR_SHARING_VIOLATION.
pub fn sharingViolation(c: *Ctx) Error!void {
    try c.create(c.dir, "s.txt", "share\n");
    {
        const a = try open(c, "s.txt", GENERIC_READ | GENERIC_WRITE, 0);
        defer close(a);
        const b = CreateFileW(try wide(c, "s.txt"), GENERIC_READ, share_rw, null, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, null);
        if (b != windows.INVALID_HANDLE_VALUE) {
            close(b);
            return c.fail("CreateFileW s.txt: opened a file held with no sharing", .{});
        }
        try expectError(c, "CreateFileW", "s.txt", ERROR_SHARING_VIOLATION);
    }
    try c.delete(c.dir, "s.txt");
}

/// LockFileEx on one handle refuses an overlapping lock on another,
/// ERROR_LOCK_VIOLATION, and grants it once unlocked.
pub fn byteRangeLock(c: *Ctx) Error!void {
    try c.create(c.dir, "lk.txt", "lock\n");
    {
        const a = try open(c, "lk.txt", GENERIC_READ | GENERIC_WRITE, share_rw);
        defer close(a);
        const b = try open(c, "lk.txt", GENERIC_READ | GENERIC_WRITE, share_rw);
        defer close(b);
        const flags = LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY;
        var ov_a: Overlapped = .{};
        if (LockFileEx(a, flags, 0, 4, 0, &ov_a) == 0) return failCall(c, "LockFileEx 0-3 on the first handle", "lk.txt");
        var ov_b: Overlapped = .{ .offset = 2 };
        if (LockFileEx(b, flags, 0, 4, 0, &ov_b) != 0) return c.fail("LockFileEx 2-5 on the second handle: granted over 0-3", .{});
        try expectError(c, "LockFileEx 2-5 on the second handle", "lk.txt", ERROR_LOCK_VIOLATION);
        if (UnlockFileEx(a, 0, 4, 0, &ov_a) == 0) return failCall(c, "UnlockFileEx 0-3", "lk.txt");
        if (LockFileEx(b, flags, 0, 4, 0, &ov_b) == 0) return failCall(c, "LockFileEx 2-5 after the unlock", "lk.txt");
        if (UnlockFileEx(b, 0, 4, 0, &ov_b) == 0) return failCall(c, "UnlockFileEx 2-5", "lk.txt");
    }
    try c.delete(c.dir, "lk.txt");
}

/// Creating s.txt:extra fails, ERROR_INVALID_NAME (zsmbd answers
/// STATUS_OBJECT_NAME_INVALID: no named streams).
pub fn namedStreamRefused(c: *Ctx) Error!void {
    try c.create(c.dir, "s.txt", "x\n");
    const h = CreateFileW(try wide(c, "s.txt:extra"), GENERIC_WRITE, share_rw, null, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, null);
    if (h != windows.INVALID_HANDLE_VALUE) {
        close(h);
        return c.fail("CreateFileW s.txt:extra: created a named stream", .{});
    }
    try expectError(c, "CreateFileW", "s.txt:extra", ERROR_INVALID_NAME);
    try c.delete(c.dir, "s.txt");
}

/// A directory holding an open file can't be renamed, ERROR_ACCESS_DENIED.
pub fn renameDirWithOpenFileRefused(c: *Ctx) Error!void {
    c.dir.createDir(c.io, "d", .default_dir) catch |e| return c.failed("mkdir", "d", e);
    try c.create(c.dir, "d/x.txt", "x\n");
    {
        const h = try open(c, "d/x.txt", GENERIC_READ, share_rw | FILE_SHARE_DELETE);
        defer close(h);
        if (MoveFileExW(try wide(c, "d"), try wide(c, "d2"), 0) != 0) {
            _ = MoveFileExW(try wide(c, "d2"), try wide(c, "d"), 0);
            return c.fail("MoveFileExW d d2: renamed a directory holding an open file", .{});
        }
        try expectError(c, "MoveFileExW", "d d2", ERROR_ACCESS_DENIED);
    }
    try c.delete(c.dir, "d/x.txt");
    c.dir.deleteDir(c.io, "d") catch |e| return c.failed("rmdir", "d", e);
}

// ----------------------------------------------------------------- client

const Io = std.Io;
const Dir = Io.Dir;
const cl = @import("client.zig");
const trees = @import("trees.zig");

extern "kernel32" fn GetConsoleMode(h: HANDLE, mode: *u32) callconv(.winapi) BOOL;
extern "kernel32" fn SetConsoleMode(h: HANDLE, mode: u32) callconv(.winapi) BOOL;
extern "kernel32" fn GetLogicalDrives() callconv(.winapi) u32;
const ENABLE_ECHO_INPUT: u32 = 0x4;

pub const Saved = u32;

/// Turns off the console's echo, returning the mode to restore.
pub fn quietStdin(f: Io.File) ?Saved {
    var mode: u32 = 0;
    if (GetConsoleMode(f.handle, &mode) == 0) return null;
    if (SetConsoleMode(f.handle, mode & ~ENABLE_ECHO_INPUT) == 0) return null;
    return mode;
}

pub fn restoreStdin(f: Io.File, mode: Saved) void {
    _ = SetConsoleMode(f.handle, mode);
}

/// S as a single-quoted PowerShell string: each quote character
/// (', and its typographic forms, which PowerShell also reads as quotes)
/// doubled.
fn quoted(out: *std.ArrayList(u8), arena: std.mem.Allocator, s: []const u8) !void {
    try out.append(arena, '\'');
    var it = (std.unicode.Utf8View.init(s) catch return error.InvalidUtf8).iterator();
    while (it.nextCodepointSlice()) |cp| {
        const q = std.mem.eql(u8, cp, "'") or std.mem.eql(u8, cp, "\u{2018}") or
            std.mem.eql(u8, cp, "\u{2019}") or std.mem.eql(u8, cp, "\u{201a}") or std.mem.eql(u8, cp, "\u{201b}");
        try out.appendSlice(arena, cp);
        if (q) try out.appendSlice(arena, cp);
    }
    try out.append(arena, '\'');
}

/// Runs SCRIPT in Windows PowerShell, given on stdin (so nothing in it,
/// the password included, is in any process's arguments). Each statement
/// is one line, as `-Command -` reads them.
fn powershell(e: *cl.Env, script: []const u8) !cl.Ran {
    return cl.runTool(e.arena, e.io, &.{ "powershell", "-NoProfile", "-NonInteractive", "-Command", "-" }, script);
}

/// A PowerShell line catching any error as "TAG message".
const catch_tail = " }} catch {{ '{s} ' + ($_.Exception.Message -replace '\\s+', ' ') }}\n";

const Share = struct { name: []const u8, drive: [2]u8, mapped: bool = false };

/// Maps pub and ro to free drive letters with New-SmbMapping, checks
/// Get-SmbConnection, runs robocopy, then the steps, and unmaps.
pub fn client(e: *cl.Env) !void {
    const r = e.report;
    var shares = [_]Share{ .{ .name = "pub", .drive = undefined }, .{ .name = "ro", .drive = undefined } };
    {
        // Free letters from Z: down, past A: to C:.
        const used = GetLogicalDrives();
        var next: u8 = 'Z';
        for (&shares) |*s| {
            while (next > 'C' and used & (@as(u32, 1) << @intCast(next - 'A')) != 0) next -= 1;
            if (next <= 'C') return r.fail("setup", "no free drive letter", .{});
            s.drive = .{ next, ':' };
            next -= 1;
        }
    }

    const o = e.options;
    var script: std.ArrayList(u8) = .empty;
    defer std.crypto.secureZero(u8, script.items);
    try script.appendSlice(e.arena, "$ErrorActionPreference = 'Stop'\n$pw = ");
    try quoted(&script, e.arena, e.password);
    try script.append(e.arena, '\n');
    for (shares) |s| {
        try script.appendSlice(e.arena, "try { $null = New-SmbMapping -LocalPath ");
        try quoted(&script, e.arena, &s.drive);
        try script.appendSlice(e.arena, " -RemotePath ");
        try quoted(&script, e.arena, try std.fmt.allocPrint(e.arena, "\\\\{s}\\{s}", .{ o.host, s.name }));
        try script.appendSlice(e.arena, " -UserName ");
        try quoted(&script, e.arena, o.user);
        try script.appendSlice(e.arena, " -Password $pw -Persistent $false");
        if (o.port != 445) try script.print(e.arena, " -TcpPort {d}", .{o.port});
        try script.print(e.arena, "; 'MAP {s} OK'" ++ catch_tail, .{ &s.drive, try std.fmt.allocPrint(e.arena, "MAP {s}", .{&s.drive}) });
    }
    try script.appendSlice(e.arena, "Remove-Variable pw\ntry { Get-SmbConnection -ServerName ");
    try quoted(&script, e.arena, o.host);
    try script.print(e.arena, " | ForEach-Object {{ 'CONN ' + $_.ShareName + ' ' + $_.Dialect + ' ' + $_.Signed + ' ' + $_.Encrypted }}" ++ catch_tail, .{"CONNERR"});

    const ran = try powershell(e, script.items);
    defer unmap(e, &shares);
    var conns: std.ArrayList([]const u8) = .empty;
    var conn_err: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, ran.stdout, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \r");
        if (std.mem.startsWith(u8, line, "CONN ")) try conns.append(e.arena, line["CONN ".len..]);
        if (std.mem.startsWith(u8, line, "CONNERR ")) conn_err = line["CONNERR ".len..];
        for (&shares) |*s| {
            const tag = try std.fmt.allocPrint(e.arena, "MAP {s} ", .{&s.drive});
            if (!std.mem.startsWith(u8, line, tag)) continue;
            const step = try std.fmt.allocPrint(e.arena, "map-{s}", .{s.name});
            const rest = line[tag.len..];
            if (std.mem.eql(u8, rest, "OK")) {
                s.mapped = true;
                r.pass(step, &s.drive);
            } else r.fail(step, "New-SmbMapping {s}: {s}", .{ &s.drive, rest });
        }
    }
    for (shares) |s| {
        if (s.mapped or std.mem.indexOf(u8, ran.stdout, try std.fmt.allocPrint(e.arena, "MAP {s} ", .{&s.drive})) != null) continue;
        r.fail(try std.fmt.allocPrint(e.arena, "map-{s}", .{s.name}), "powershell: {f}", .{cl.fmtRan(ran)});
    }
    if (!shares[0].mapped or !shares[1].mapped) return;
    checkConnections(e, conns.items, conn_err);

    const rw_root = try std.fmt.allocPrint(e.arena, "{s}\\", .{&shares[0].drive});
    const ro_root = try std.fmt.allocPrint(e.arena, "{s}\\", .{&shares[1].drive});
    try robocopy(e, rw_root);
    try e.runSteps(e.gpa, e.io, rw_root, ro_root, r);
}

/// Get-SmbConnection's rows for pub and ro (`SHARE DIALECT SIGNED
/// ENCRYPTED`): dialect 3.1.1, and Signed or Encrypted True.
fn checkConnections(e: *cl.Env, rows: []const []const u8, err: ?[]const u8) void {
    const r = e.report;
    const expect = @tagName(e.options.expect);
    if (err) |why| {
        r.fail("dialect", "Get-SmbConnection: {s}", .{why});
        return r.fail(expect, "Get-SmbConnection: {s}", .{why});
    }
    var dialect_bad: ?[]const u8 = null;
    var expect_bad: ?[]const u8 = null;
    var count: usize = 0;
    for (rows) |row| {
        var it = std.mem.tokenizeScalar(u8, row, ' ');
        const share = it.next() orelse continue;
        if (!std.ascii.eqlIgnoreCase(share, "pub") and !std.ascii.eqlIgnoreCase(share, "ro")) continue;
        count += 1;
        const dialect = it.next() orelse "";
        const signed = it.next() orelse "";
        const encrypted = it.next() orelse "";
        if (!std.mem.eql(u8, dialect, "3.1.1")) dialect_bad = row;
        const flag = switch (e.options.expect) {
            .signed => signed,
            .encrypted => encrypted,
        };
        if (!std.mem.eql(u8, flag, "True")) expect_bad = row;
    }
    if (count == 0) {
        r.fail("dialect", "Get-SmbConnection lists neither pub nor ro ({d} rows)", .{rows.len});
        return r.fail(expect, "Get-SmbConnection lists neither pub nor ro", .{});
    }
    if (dialect_bad) |row| r.fail("dialect", "share, dialect, signed, encrypted: {s}", .{row}) else r.pass("dialect", "3.1.1");
    if (expect_bad) |row| r.fail(expect, "share, dialect, signed, encrypted: {s}", .{row}) else r.pass(expect, "");
}

fn unmap(e: *cl.Env, shares: []Share) void {
    var script: std.ArrayList(u8) = .empty;
    var any = false;
    for (shares) |s| {
        if (!s.mapped) continue;
        any = true;
        script.print(e.arena, "try {{ Remove-SmbMapping -LocalPath '{s}' -Force -Confirm:$false -ErrorAction Stop; 'UNMAP {s} OK'" ++ catch_tail, .{ &s.drive, &s.drive, "UNMAP" }) catch return;
    }
    if (!any) return;
    const ran = powershell(e, script.items) catch |err| return e.report.fail("unmap", "powershell: {s}", .{@errorName(err)});
    var oks: usize = 0;
    var lines = std.mem.splitScalar(u8, ran.stdout, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \r");
        if (std.mem.startsWith(u8, line, "UNMAP ") and std.mem.endsWith(u8, line, " OK")) oks += 1;
    }
    var mapped: usize = 0;
    for (shares) |s| mapped += @intFromBool(s.mapped);
    if (oks == mapped) e.report.pass("unmap", "") else e.report.fail("unmap", "Remove-SmbMapping: {f}", .{cl.fmtRan(ran)});
}

/// robocopy /E of the 50-file tree: exit below 8, then compared.
fn robocopy(e: *cl.Env, rw_root: []const u8) !void {
    const r = e.report;
    const tree_dir = try cl.tempDir(e);
    Dir.cwd().createDirPath(e.io, tree_dir) catch |err| return r.fail("robocopy", "mkdir {s}: {s}", .{ tree_dir, @errorName(err) });
    defer Dir.cwd().deleteTree(e.io, tree_dir) catch {};
    {
        const tree = Dir.cwd().openDir(e.io, tree_dir, .{}) catch |err| return r.fail("robocopy", "open {s}: {s}", .{ tree_dir, @errorName(err) });
        defer tree.close(e.io);
        if (try trees.make(e.io, e.arena, tree)) |why| return r.fail("robocopy", "{s}", .{why});
    }
    const root = Dir.cwd().openDir(e.io, rw_root, .{}) catch |err| return r.fail("robocopy", "open {s}: {s}", .{ rw_root, @errorName(err) });
    defer root.close(e.io);
    const dst = try std.fmt.allocPrint(e.arena, "{s}zsmbw-robocopy", .{rw_root});
    const ran = try cl.runTool(e.arena, e.io, &.{ "robocopy", tree_dir, dst, "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP" }, null);
    // robocopy's exit status is a bit set; 8 and above mean failures.
    if (ran.term != .exited or ran.term.exited >= 8) {
        root.deleteTree(e.io, "zsmbw-robocopy") catch {};
        return r.fail("robocopy", "robocopy: {f}", .{cl.fmtRan(ran)});
    }
    cl.checkCopy(e, "robocopy", tree_dir, root, "zsmbw-robocopy");
}

test "PowerShell quoting doubles every quote character" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var out: std.ArrayList(u8) = .empty;
    try quoted(&out, arena_state.allocator(), "it's \u{2019}x\u{2019} $pw");
    try std.testing.expectEqualStrings("'it''s \u{2019}\u{2019}x\u{2019}\u{2019} $pw'", out.items);
}
