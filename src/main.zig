//! zsmbd entry point: global flags, the store, then the command (cli.zig).

const std = @import("std");
const Io = std.Io;
const Db = @import("store/store.zig").Db;
const auth = @import("policy/auth.zig");
const cli = @import("cli.zig");
const control = @import("control/control.zig");
const usage = cli.usage;
pub const version = @import("build_options").version;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var out_buf: [4096]u8 = undefined;
    var out_w = Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &out_w.interface;
    defer out.flush() catch {};

    var loc: Db.Location = .{};
    var socket_arg: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len and std.mem.startsWith(u8, args[i], "--")) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--config") and i + 1 < args.len) {
            i += 1;
            loc.config = args[i];
        } else if (std.mem.eql(u8, args[i], "--users") and i + 1 < args.len) {
            i += 1;
            // Later `--users` wins: a file, or `-` for stdin (serve only).
            loc.users_stdin = std.mem.eql(u8, args[i], "-");
            loc.users = if (loc.users_stdin) null else args[i];
        } else if (std.mem.eql(u8, args[i], "--socket") and i + 1 < args.len) {
            i += 1;
            socket_arg = args[i];
        } else if (std.mem.eql(u8, args[i], "--version")) {
            try out.print("zsmbd {s}\n", .{version});
            return;
        } else if (std.mem.eql(u8, args[i], "--help")) {
            try out.writeAll(usage);
            return;
        } else break;
    }
    if (i >= args.len) {
        try out.writeAll(usage);
        return;
    }

    const cmd = args[i];
    if (std.mem.eql(u8, cmd, "help")) return out.writeAll(usage);
    if (!cli.isCommand(cmd)) usageExit(cmd);
    const is = struct {
        fn f(a: []const u8, b: []const u8) bool {
            return std.mem.eql(u8, a, b);
        }
    }.f;
    if (loc.users_stdin and !is(cmd, "serve")) {
        std.debug.print("zsmbd: --users - works only with serve\n", .{});
        usageExit(cmd);
    }
    // Only `serve` keeps a part in memory; the CLI changes files.
    if (is(cmd, "user") and loc.users == null) {
        std.debug.print("zsmbd: give --users FILE\n", .{});
        usageExit(cmd);
    }
    if ((is(cmd, "share") or is(cmd, "get") or is(cmd, "set")) and loc.config == null) {
        std.debug.print("zsmbd: give --config FILE\n", .{});
        usageExit(cmd);
    }
    // The console changes both files, and only through them reaches `serve`.
    if (is(cmd, "web") and (loc.config == null or loc.users == null)) {
        std.debug.print("zsmbd: give --config FILE and --users FILE\n", .{});
        usageExit(cmd);
    }
    if (is(cmd, "serve")) {
        if (loc.config == null) std.log.info("no --config: settings and shares are in memory, so they end with this run", .{});
        if (loc.users == null and !loc.users_stdin) std.log.info("no --users: users are in memory, so they end with this run", .{});
    }
    // `hash` makes users-file lines for another machine, so it opens no store.
    const no_store = is(cmd, "hash");
    // The control socket sits beside the store's first file (see
    // control.zig); a path too long for a socket just turns it off.
    const control_path: ?[]const u8 = if (no_store) null else control.pathFor(init.arena.allocator(), .{
        .arg = socket_arg,
        .config = loc.config,
        .users = loc.users,
    }) catch |e| blk: {
        // Only `serve` says so; for the CLI no socket just means no notice.
        if (e == error.NameTooLong and is(cmd, "serve"))
            std.log.warn("no control socket: its path is too long for a socket; give --socket PATH", .{});
        break :blk null;
    };
    var db: Db = undefined;
    if (!no_store) db = Db.openAt(gpa, io, loc) catch |e| {
        std.log.err("cannot open the store: {s}", .{@errorName(e)});
        std.process.exit(1);
    };
    defer if (!no_store) db.close();

    var c: cli.Cli = .{ .gpa = gpa, .io = io, .db = &db, .out = out, .args = args[i..], .control = control_path };
    cli.run(&c) catch |e| {
        out.flush() catch {};
        if (e == error.Usage) usageExit(cmd);
        // Already reported where it happened.
        if (e != error.Reported) std.debug.print("zsmbd: {s}\n", .{auth.describe(e)});
        std.process.exit(1);
    };
}

/// Prints the usage of `cmd` to stderr and exits with status 2.
fn usageExit(cmd: []const u8) noreturn {
    var buf: [1024]u8 = undefined;
    const w = std.debug.lockStderr(&buf);
    cli.printUsage(&w.file_writer.interface, cmd) catch {};
    std.debug.unlockStderr();
    std.process.exit(2);
}

test {
    _ = @import("cli.zig");
    _ = @import("policy/auth.zig");
    _ = @import("policy/ephemeral.zig");
    _ = @import("store/ephemeral.zig");
    _ = @import("store/textconf.zig");
    _ = @import("store/textusers.zig");
    _ = @import("web/server.zig");
    _ = @import("control/control.zig");
    _ = @import("store/store.zig");
    // libsmbd's own tests run in its test binary (smbd.zig).
}
