//! `zsmbw client`: what the guest needs around `run`, in one program
//! (agentic's Guest tools rule: no shell or PowerShell scripts). It mounts
//! the two shares, checks the connection, runs the OS's copy tools, runs
//! the steps, and unmounts, also after a failure. The OS's part is
//! `os.client` in macos.zig and windows.zig.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Report = @import("report.zig").Report;

pub const Expect = enum { signed, encrypted };

pub const Options = struct {
    host: []const u8,
    expect: Expect = .signed,
    user: []const u8 = "hal",
    port: u16 = 4450,
};

/// What the OS's part gets.
pub const Env = struct {
    gpa: Allocator,
    /// Lives for the whole run.
    arena: Allocator,
    io: Io,
    environ: *const std.process.Environ.Map,
    report: *Report,
    options: Options,
    password: []const u8,
    /// Runs the steps against the mounted roots.
    runSteps: *const fn (gpa: Allocator, io: Io, rw_root: []const u8, ro_root: []const u8, r: *Report) anyerror!void,
};

/// One line of stdin, without its line ending, unechoed at a terminal;
/// PasswordNotUtf8 unless it is UTF-8.
pub fn readPassword(gpa: Allocator, io: Io, os: type) ![]u8 {
    const stdin = Io.File.stdin();
    const tty = stdin.isTty(io) catch false;
    const saved = if (tty) os.quietStdin(stdin) else null;
    defer if (saved) |s| os.restoreStdin(stdin, s);
    if (tty) std.debug.print("SMB password: ", .{});
    var buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var r = stdin.readerStreaming(io, &buf);
    const line = r.interface.takeDelimiter('\n') catch |e| switch (e) {
        error.StreamTooLong => return error.PasswordTooLong,
        else => |other| return other,
    } orelse return error.NoPassword;
    if (tty) std.debug.print("\n", .{});
    const pw = std.mem.trimEnd(u8, line, "\r");
    if (pw.len == 0) return error.NoPassword;
    if (!std.unicode.utf8ValidateSlice(pw)) return error.PasswordNotUtf8;
    return gpa.dupe(u8, pw);
}

pub const Ran = struct {
    term: std.process.Child.Term,
    stdout: []const u8,
    stderr: []const u8,

    pub fn ok(r: Ran) bool {
        return r.term == .exited and r.term.exited == 0;
    }
};

/// Runs ARGV, writing INPUT (if any) to its stdin, and collects its
/// output. Nothing secret goes in ARGV: secrets go in INPUT.
pub fn runTool(arena: Allocator, io: Io, argv: []const []const u8, input: ?[]const u8) !Ran {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = if (input == null) .ignore else .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
        .create_no_window = true,
    });
    defer child.kill(io);
    if (input) |bytes| {
        // Small (a script of a few kilobytes), so it fits the pipe before
        // the child's output needs reading.
        child.stdin.?.writeStreamingAll(io, bytes) catch {};
        child.stdin.?.close(io);
        child.stdin = null;
    }
    var mr_buf: Io.File.MultiReader.Buffer(2) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(arena, io, mr_buf.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer mr.deinit();
    while (mr.fill(64, .none)) |_| {} else |err| switch (err) {
        error.EndOfStream => {},
        else => |e| return e,
    }
    try mr.checkAnyError();
    const term = try child.wait(io);
    return .{ .term = term, .stdout = try mr.toOwnedSlice(0), .stderr = try mr.toOwnedSlice(1) };
}

/// Runs ARGV for STEP (no input); if it can't be run (missing, or its
/// output unreadable), STEP fails, saying why, and the run goes on.
pub fn runStepTool(e: *Env, step: []const u8, argv: []const []const u8) ?Ran {
    return runTool(e.arena, e.io, argv, null) catch |err| {
        e.report.fail(step, "can't run {s}: {s}", .{ argv[0], @errorName(err) });
        return null;
    };
}

/// A tool's exit and the last lines of its output, for a FAIL line.
pub fn fmtRan(r: Ran) std.fmt.Alt(Ran, formatRan) {
    return .{ .data = r };
}

fn formatRan(r: Ran, w: *Io.Writer) Io.Writer.Error!void {
    switch (r.term) {
        .exited => |code| try w.print("exit {d}", .{code}),
        .signal => |sig| try w.print("signal {t}", .{sig}),
        .stopped => |sig| try w.print("stopped by {t}", .{sig}),
        .unknown => |code| try w.print("ended with {d}", .{code}),
    }
    const text = std.mem.trim(u8, if (r.stderr.len > 0) r.stderr else r.stdout, " \t\r\n");
    if (text.len == 0) return;
    // The last three lines, joined.
    var start = text.len;
    var lines: usize = 0;
    while (start > 0 and lines < 3) {
        start -= 1;
        if (text[start] == '\n') lines += 1;
    }
    if (text[start] == '\n') start += 1;
    try w.writeAll(": ");
    for (text[start..]) |ch| try w.writeByte(if (ch == '\n') '|' else if (ch == '\r' or ch < 0x20) ' ' else ch);
}

/// Lowercase hex of 4 random bytes, for scratch names.
pub fn randomTag(io: Io) [8]u8 {
    var b: [4]u8 = undefined;
    io.random(&b);
    return std.fmt.bytesToHex(b, .lower);
}

/// A scratch directory under the OS's temporary directory.
pub fn tempDir(e: *Env) ![]const u8 {
    const base = switch (builtin.os.tag) {
        .windows => e.environ.get("TEMP") orelse "C:\\Windows\\Temp",
        else => e.environ.get("TMPDIR") orelse "/tmp",
    };
    const tag = randomTag(e.io);
    return std.fs.path.join(e.arena, &.{ base, "zsmbw-" ++ tag });
}

/// Copies made by a tool: compares DST (relative to ROOT) with the tree
/// at SRC, then removes DST, reporting STEP.
pub fn checkCopy(e: *Env, step: []const u8, src_path: []const u8, root: Io.Dir, dst: []const u8) void {
    defer root.deleteTree(e.io, dst) catch {};
    const why = compareAt(e, src_path, root, dst) catch |err| {
        e.report.fail(step, "compare: {s}", .{@errorName(err)});
        return;
    };
    if (why) |w| return e.report.fail(step, "{s}", .{w});
    root.deleteTree(e.io, dst) catch |err| return e.report.fail(step, "rm -r {s}: {s}", .{ dst, @errorName(err) });
    e.report.pass(step, "");
}

test "a tool that can't start is a FAIL line, and the run goes on" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var r: Report = .{ .out = &w };
    var env: Env = .{
        .gpa = std.testing.allocator,
        .arena = arena_state.allocator(),
        .io = std.testing.io,
        .environ = undefined,
        .report = &r,
        .options = .{ .host = "hal" },
        .password = "",
        .runSteps = undefined,
    };
    try std.testing.expect(runStepTool(&env, "rsync", &.{"zsmbw-no-such-tool"}) == null);
    try std.testing.expectEqual(@as(usize, 1), r.failed);
    try std.testing.expectStringStartsWith(w.buffered(), "FAIL rsync: can't run zsmbw-no-such-tool: ");
}

fn compareAt(e: *Env, src_path: []const u8, root: Io.Dir, dst: []const u8) !?[]const u8 {
    const trees = @import("trees.zig");
    const src = try Io.Dir.cwd().openDir(e.io, src_path, .{ .iterate = true });
    defer src.close(e.io);
    const d = root.openDir(e.io, dst, .{ .iterate = true }) catch |err|
        return try std.fmt.allocPrint(e.arena, "open {s}: {s}", .{ dst, @errorName(err) });
    defer d.close(e.io);
    return trees.compare(e.io, e.arena, src, d);
}
