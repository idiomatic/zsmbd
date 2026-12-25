//! zsmbw, the client workload: run in a macOS or Windows guest, it
//! exercises the OS's own SMB client through file APIs against shares
//! mounted from zsmbd, one line per step. `client` mounts the shares,
//! checks the connection, and runs the OS's copy tools around the steps;
//! `run` takes shares already mounted; `seed`, on the server host, makes
//! the fixture the steps expect.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;
const fixture = @import("fixture.zig");
const steps = @import("steps.zig");
const client = @import("client.zig");
const Report = @import("report.zig").Report;
const macos = @import("macos.zig");
const windows = @import("windows.zig");
const bench = @import("bench");

const version = @import("build_options").version;

const usage =
    \\usage: zsmbw client HOST [--expect signed|encrypted] [--user NAME]
    \\                         [--port N] < password
    \\       zsmbw run RW_ROOT RO_ROOT
    \\       zsmbw seed RW_DIR RO_DIR
    \\       zsmbw bench run ROOT [OPTION...]
    \\       zsmbw --help | --version
    \\
    \\  client  (macOS and Windows) mount HOST's shares pub and ro, check
    \\          the dialect and signing or encryption, run the OS's copy
    \\          tools, run the steps, and unmount; the password is one
    \\          line of stdin (defaults: signed, hal, 4450)
    \\  run     run the steps against the two shares, mounted already
    \\  seed    make the fixture, on the server host, in two empty or
    \\          missing directories: the read-write share's and the
    \\          read-only one's
    \\  bench   zsmbd bench run, for Windows, which zsmbd doesn't run on
    \\          (see `zsmbd help`)
    \\
    \\Prints PASS, FAIL, or SKIP per step. Exit status: 0 if no step
    \\failed, 1 if any did (or seed failed), 2 for a usage error.
    \\
;

const is_macos = builtin.os.tag == .macos;
const is_windows = builtin.os.tag == .windows;

/// The OS a step needs, if not any.
const Only = enum { any, macos, windows };

const Step = struct {
    name: []const u8,
    only: Only = .any,
    /// Null where `only` names another OS.
    run: ?steps.Run,
};

const all_steps = [_]Step{
    .{ .name = "list", .run = steps.list },
    .{ .name = "stat-deep", .run = steps.statDeep },
    .{ .name = "read-big", .run = steps.readBig },
    .{ .name = "write-big", .run = steps.writeBig },
    .{ .name = "copy", .run = steps.copy },
    .{ .name = "mkdir", .run = steps.mkdir },
    .{ .name = "write-append", .run = steps.writeAppend },
    .{ .name = "rename", .run = steps.rename },
    .{ .name = "case-rename", .run = steps.caseRename },
    .{ .name = "case-lookup", .run = steps.caseLookup },
    .{ .name = "rmdir-nonempty", .run = steps.rmdirNonempty },
    .{ .name = "rm", .run = steps.rm },
    .{ .name = "rmdir", .run = steps.rmdir },
    .{ .name = "unicode", .run = steps.unicode },
    .{ .name = "unicode-listing", .run = steps.unicodeListing },
    .{ .name = "longname", .run = steps.longname },
    .{ .name = "tree", .run = steps.tree },
    .{ .name = "timestamps", .run = steps.timestamps },
    .{ .name = "delete-open-file", .run = steps.os.deleteOpenFile },
    .{ .name = "dir-rename", .run = steps.dirRename },
    .{ .name = "big-move", .run = steps.bigMove },
    .{ .name = "ro-read", .run = steps.roRead },
    .{ .name = "ro-write-refused", .run = steps.roWriteRefused },
    .{ .name = "free-space", .run = steps.freeSpace },
    .{ .name = "readonly-attr", .only = .windows, .run = if (is_windows) windows.readonlyAttr else null },
    .{ .name = "sharing-violation", .only = .windows, .run = if (is_windows) windows.sharingViolation else null },
    .{ .name = "byte-range-lock", .only = .windows, .run = if (is_windows) windows.byteRangeLock else null },
    .{ .name = "named-stream-refused", .only = .windows, .run = if (is_windows) windows.namedStreamRefused else null },
    .{ .name = "rename-dir-with-open-file-refused", .only = .windows, .run = if (is_windows) windows.renameDirWithOpenFileRefused else null },
    .{ .name = "flock", .only = .macos, .run = if (is_macos) macos.flock else null },
    .{ .name = "xattr", .only = .macos, .run = if (is_macos) macos.xattr else null },
    .{ .name = "tags", .only = .macos, .run = if (is_macos) macos.tags else null },
    .{ .name = "fcntl-lock", .only = .macos, .run = if (is_macos) macos.fcntlLock else null },
};

const Command = enum { client, run, seed, bench };

fn usageExit(msg: ?[]const u8) noreturn {
    if (msg) |m| std.debug.print("zsmbw: {s}\n", .{m});
    std.debug.print("{s}", .{usage});
    std.process.exit(2);
}

/// A panic can't be caught, so it ends the run; first it names the step
/// it ended, on stdout, so the run's lines say what happened.
pub const panic = std.debug.FullPanic(onPanic);

var panic_report: ?*Report = null;

fn onPanic(msg: []const u8, first_trace_addr: ?usize) noreturn {
    if (panic_report) |r| if (Report.current) |name| {
        panic_report = null;
        r.fail(name, "panic: {s}; the run stopped here, leaving zsmbw-work behind", .{msg});
    };
    std.debug.defaultPanic(msg, first_trace_addr);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 2 and std.mem.eql(u8, args[1], "--help")) {
        try Io.File.stdout().writeStreamingAll(init.io, usage);
        return;
    }
    if (args.len == 2 and std.mem.eql(u8, args[1], "--version")) {
        try Io.File.stdout().writeStreamingAll(init.io, "zsmbw " ++ version ++ "\n");
        return;
    }
    if (args.len < 2) usageExit(null);
    // Internal, for the flock step; not in the usage.
    if (is_macos and args.len == 3 and std.mem.eql(u8, args[1], "flock-probe")) std.process.exit(macos.flockProbe(init.io, args[2]));
    const command = std.meta.stringToEnum(Command, args[1]) orelse usageExit("unknown command");
    const code: u8 = switch (command) {
        .seed => blk: {
            if (args.len != 4) usageExit("seed takes two directories");
            break :blk try seed(init.gpa, init.io, args[2], args[3]);
        },
        .run => blk: {
            if (args.len != 4) usageExit("run takes two directories");
            var r = try startReport(init.io);
            runSteps(init.gpa, init.io, args[2], args[3], &r.report) catch |e| r.report.fail("run", "stopped: {s}", .{@errorName(e)});
            r.report.summary();
            break :blk r.report.status();
        },
        .client => try clientCommand(init, args[2..]),
        .bench => blk: {
            var refusal: bench.Refusal = .{};
            const o = bench.Options.parse(args[2..], &refusal) catch
                usageExit(std.fmt.allocPrint(init.arena.allocator(), "bench: {s}", .{refusal.msg}) catch "bench: bad arguments");
            if (o.mode != .run) usageExit("bench: seed is zsmbd's, on the server");
            var buf: [256]u8 = undefined;
            var w = Io.File.stdout().writerStreaming(init.io, &buf);
            var why: bench.Failure = .{};
            bench.run(init.gpa, init.io, o, .{ .name = "zsmbw", .version = version }, &w.interface, &why) catch |e| {
                std.debug.print("zsmbw: bench: {s}: {s}\n", .{ why.step, bench.describe(e) });
                break :blk 1;
            };
            break :blk 0;
        },
    };
    if (code != 0) std.process.exit(code);
}

/// A report writing to stdout, with its buffer.
const Stdout = struct {
    buf: [4096]u8,
    w: Io.File.Writer,
    report: Report,
};

fn startReport(io: Io) !*Stdout {
    const s = try std.heap.page_allocator.create(Stdout);
    s.w = Io.File.stdout().writerStreaming(io, &s.buf);
    s.report = .{ .out = &s.w.interface };
    panic_report = &s.report;
    return s;
}

fn clientCommand(init: std.process.Init, args: []const []const u8) !u8 {
    const os = switch (builtin.os.tag) {
        .macos => macos,
        .windows => windows,
        else => usageExit("client runs on macOS and Windows; elsewhere, mount the shares and use run"),
    };
    if (args.len == 0) usageExit("client needs a HOST");
    const arena = init.arena.allocator();
    var o: client.Options = .{ .host = args[0] };
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        const flag = std.meta.stringToEnum(Flag, args[i]) orelse
            usageExit(std.fmt.allocPrint(arena, "unknown option {s}", .{args[i]}) catch "unknown option");
        if (i + 1 >= args.len) usageExit(std.fmt.allocPrint(arena, "{s} needs a value", .{args[i]}) catch "an option needs a value");
        const value = args[i + 1];
        switch (flag) {
            .@"--expect" => o.expect = std.meta.stringToEnum(client.Expect, value) orelse usageExit("--expect is signed or encrypted"),
            .@"--user" => o.user = value,
            .@"--port" => o.port = std.fmt.parseInt(u16, value, 10) catch usageExit("bad --port"),
        }
    }
    // Windows passes them to PowerShell as UTF-8; other bytes would
    // silently become other characters, and a logon failure.
    if (!std.unicode.utf8ValidateSlice(o.host) or !std.unicode.utf8ValidateSlice(o.user)) usageExit("HOST and --user must be UTF-8");
    const password = client.readPassword(init.gpa, init.io, os) catch |e| {
        const why = switch (e) {
            error.PasswordNotUtf8 => "it isn't UTF-8 (set the console to UTF-8, chcp 65001, or use ASCII)",
            else => @errorName(e),
        };
        std.debug.print("zsmbw: reading the password from stdin: {s}\n", .{why});
        return 1;
    };
    defer {
        std.crypto.secureZero(u8, password);
        init.gpa.free(password);
    }
    var arena_state: std.heap.ArenaAllocator = .init(init.gpa);
    defer arena_state.deinit();
    var r = try startReport(init.io);
    var env: client.Env = .{
        .gpa = init.gpa,
        .arena = arena_state.allocator(),
        .io = init.io,
        .environ = init.environ_map,
        .report = &r.report,
        .options = o,
        .password = password,
        .runSteps = runSteps,
    };
    runClient(os, &env);
    r.report.summary();
    return r.report.status();
}

/// `client`'s options, each taking a value.
const Flag = enum { @"--expect", @"--user", @"--port" };

/// Runs OS's client; an error it couldn't report as a step's FAIL (out
/// of memory, an unreadable directory) ends it as a FAIL of `client`, so
/// the summary still follows.
fn runClient(comptime os: type, env: *client.Env) void {
    os.client(env) catch |err| env.report.fail("client", "stopped: {s}", .{@errorName(err)});
}

// ------------------------------------------------------------------- seed

fn failedCall(what: []const u8, path: []const u8, err: anyerror) u8 {
    std.debug.print("zsmbw: {s} {s}: {s}\n", .{ what, path, @errorName(err) });
    return 1;
}

fn failedOpen(path: []const u8, err: anyerror) u8 {
    if (err == error.DirNotEmpty) {
        std.debug.print("zsmbw: {s} is not empty\n", .{path});
        return 1;
    }
    return failedCall("open", path, err);
}

/// Opens PATH, made if missing, refusing it unless empty.
fn openEmpty(io: Io, path: []const u8) !Dir {
    Dir.cwd().createDirPath(io, path) catch |e| return e;
    const d = try Dir.cwd().openDir(io, path, .{ .iterate = true });
    errdefer d.close(io);
    var it = d.iterate();
    if (try it.next(io) != null) return error.DirNotEmpty;
    return d;
}

fn seed(gpa: Allocator, io: Io, rw_path: []const u8, ro_path: []const u8) !u8 {
    const rw = openEmpty(io, rw_path) catch |e| return failedOpen(rw_path, e);
    defer rw.close(io);
    const ro = openEmpty(io, ro_path) catch |e| return failedOpen(ro_path, e);
    defer ro.close(io);

    for (1..fixture.small_count + 1) |n| {
        var name_buf: [16]u8 = undefined;
        var data_buf: [16]u8 = undefined;
        const name = fixture.smallName(&name_buf, n);
        rw.writeFile(io, .{ .sub_path = name, .data = fixture.smallContent(&data_buf, n) }) catch |e| return failedCall("write", name, e);
    }
    rw.createDirPath(io, "sub/deep") catch |e| return failedCall("mkdir", "sub/deep", e);
    rw.writeFile(io, .{ .sub_path = fixture.deep_path, .data = fixture.deep_content }) catch |e| return failedCall("write", fixture.deep_path, e);
    ro.writeFile(io, .{ .sub_path = fixture.ro_name, .data = fixture.ro_content }) catch |e| return failedCall("write", fixture.ro_name, e);

    const buf = try gpa.alloc(u8, fixture.chunk);
    defer gpa.free(buf);
    const f = rw.createFile(io, fixture.big_name, .{}) catch |e| return failedCall("create", fixture.big_name, e);
    defer f.close(io);
    var s: fixture.Stream = .init(fixture.big_seed);
    var left: usize = fixture.big_size;
    while (left > 0) {
        const n = @min(left, buf.len);
        s.fill(buf[0..n]);
        f.writeStreamingAll(io, buf[0..n]) catch |e| return failedCall("write", fixture.big_name, e);
        left -= n;
    }
    var out_buf: [256]u8 = undefined;
    var out_w = Io.File.stdout().writerStreaming(io, &out_buf);
    try out_w.interface.print("seeded {s} and {s}\n", .{ rw_path, ro_path });
    try out_w.interface.flush();
    return 0;
}

// -------------------------------------------------------------------- run

/// Runs every step against the two roots, reporting each; a root that
/// can't be opened or prepared is a FAIL of `setup`.
fn runSteps(gpa: Allocator, io: Io, rw_root: []const u8, ro_root: []const u8, r: *Report) anyerror!void {
    const rw = Dir.cwd().openDir(io, rw_root, .{ .iterate = true }) catch |e| return r.fail("setup", "open {s}: {s}", .{ rw_root, @errorName(e) });
    defer rw.close(io);
    const ro = Dir.cwd().openDir(io, ro_root, .{ .iterate = true }) catch |e| return r.fail("setup", "open {s}: {s}", .{ ro_root, @errorName(e) });
    defer ro.close(io);

    // A run stopped midway left these; the steps need them gone.
    rw.deleteTree(io, steps.work_name) catch |e| return r.fail("setup", "remove {s}: {s}", .{ steps.work_name, @errorName(e) });
    rw.deleteFile(io, steps.moved_name) catch |e| switch (e) {
        error.FileNotFound => {},
        else => return r.fail("setup", "remove {s}: {s}", .{ steps.moved_name, @errorName(e) }),
    };
    rw.createDir(io, steps.work_name, .default_dir) catch |e| return r.fail("setup", "mkdir {s}: {s}", .{ steps.work_name, @errorName(e) });
    const work = rw.openDir(io, steps.work_name, .{ .iterate = true }) catch |e| return r.fail("setup", "open {s}: {s}", .{ steps.work_name, @errorName(e) });
    var work_open = true;
    defer if (work_open) work.close(io);

    const buf = try gpa.alloc(u8, fixture.chunk);
    defer gpa.free(buf);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();

    var c: steps.Ctx = .{
        .io = io,
        .arena = arena_state.allocator(),
        .rw = rw,
        .ro = ro,
        .rw_root = rw_root,
        .ro_root = ro_root,
        .work = work,
        .dir = undefined,
        .name = undefined,
        .buf = buf,
    };
    for (all_steps) |step| {
        _ = arena_state.reset(.retain_capacity);
        c.msg = "";
        c.name = step.name;
        Report.current = step.name;
        defer Report.current = null;
        switch (runStep(&c, step)) {
            .pass => r.pass(step.name, c.msg),
            .fail => r.fail(step.name, "{s}", .{c.msg}),
            .skip => r.skip(step.name, c.msg),
        }
    }

    // Leave the share as seeded.
    work.close(io);
    work_open = false;
    rw.deleteTree(io, steps.work_name) catch |e| r.fail("cleanup", "remove {s}: {s}", .{ steps.work_name, @errorName(e) });
    rw.deleteFile(io, steps.moved_name) catch |e| switch (e) {
        error.FileNotFound => {},
        else => r.fail("cleanup", "remove {s}: {s}", .{ steps.moved_name, @errorName(e) }),
    };
}

const Result = enum { pass, fail, skip };

/// Runs STEP in a directory of its own, which it must leave empty; a
/// failed step's leftovers are removed.
fn runStep(c: *steps.Ctx, step: Step) Result {
    const run_fn = step.run orelse {
        c.msg = switch (step.only) {
            .any => unreachable,
            .macos => "macOS only",
            .windows => "Windows only",
        };
        return .skip;
    };
    c.work.createDir(c.io, step.name, .default_dir) catch |e| {
        c.describe("mkdir", step.name, e);
        return .fail;
    };
    c.dir = c.work.openDir(c.io, step.name, .{ .iterate = true }) catch |e| {
        c.describe("open", step.name, e);
        return .fail;
    };
    const outcome: Result = if (run_fn(c)) |_| .pass else |e| switch (e) {
        error.Failed => .fail,
        error.Skipped => .skip,
        error.OutOfMemory => blk: {
            c.msg = "out of memory";
            break :blk .fail;
        },
    };
    c.dir.close(c.io);
    if (outcome == .fail) {
        c.work.deleteTree(c.io, step.name) catch {};
        return .fail;
    }
    // A passing step that left files behind fails, naming them.
    c.work.deleteDir(c.io, step.name) catch |e| {
        const left = c.list(c.work, step.name) catch {
            c.msg = std.fmt.bufPrint(&c.msg_buf, "rmdir {s}: {s}", .{ step.name, @errorName(e) }) catch "rmdir failed";
            c.work.deleteTree(c.io, step.name) catch {};
            return .fail;
        };
        c.msg = std.fmt.bufPrint(&c.msg_buf, "left behind: {f}", .{fmtList(left)}) catch "left files behind";
        c.work.deleteTree(c.io, step.name) catch {};
        return .fail;
    };
    return outcome;
}

fn fmtList(names: []const []const u8) std.fmt.Alt([]const []const u8, formatList) {
    return .{ .data = names };
}

fn formatList(names: []const []const u8, w: *Io.Writer) Io.Writer.Error!void {
    for (names, 0..) |n, i| try w.print("{s}{f}", .{ if (i == 0) "" else " ", std.zig.fmtString(n) });
}

const Env = client.Env;

test "an error from client is a FAIL line" {
    const Failing = struct {
        fn client(_: *Env) !void {
            return error.FileNotFound;
        }
    };
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var r: Report = .{ .out = &w };
    var env: client.Env = .{
        .gpa = std.testing.allocator,
        .arena = std.testing.allocator,
        .io = std.testing.io,
        .environ = undefined,
        .report = &r,
        .options = .{ .host = "hal" },
        .password = "",
        .runSteps = runSteps,
    };
    runClient(Failing, &env);
    try std.testing.expectEqual(@as(u8, 1), r.status());
    try std.testing.expectEqualStrings("FAIL client: stopped: FileNotFound\n", w.buffered());
}

test {
    _ = client;
    _ = fixture;
    _ = macos;
    _ = windows;
}
