//! zsmbd entry point: global flags, the store, then the command (cli.zig).

const std = @import("std");
const Io = std.Io;
const Db = @import("store/store.zig").Db;
const auth = @import("policy/auth.zig");
const cli = @import("cli.zig");
const control = @import("control/control.zig");
const usage = cli.usage;
pub const version = @import("build_options").version;

/// What test/layering checks the docs against beyond the source's text:
/// the example config, loaded and its hashes checked.
pub const docs_check = struct {
    pub const textconf = @import("store/textconf.zig");
    pub const crypto = @import("shared/crypto.zig");
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var out_buf: [4096]u8 = undefined;
    var out_w = Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &out_w.interface;
    defer out.flush() catch {};
    var err_buf: [1024]u8 = undefined;
    var err_w = Io.File.stderr().writerStreaming(io, &err_buf);
    const err = &err_w.interface;

    // `--config FILE`, `--config -` (stdin, serve only), or none: memory.
    var config: Config = .memory;
    var socket_arg: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len and std.mem.startsWith(u8, args[i], "--")) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--config")) {
            i += 1;
            const v = if (i < args.len) args[i] else unknownExit(err, "--config needs FILE or -", .{});
            config = if (std.mem.eql(u8, v, "-")) .stdin else .{ .file = v };
        } else if (std.mem.eql(u8, args[i], "--socket")) {
            i += 1;
            socket_arg = if (i < args.len) args[i] else unknownExit(err, "--socket needs PATH or none", .{});
        } else if (std.mem.eql(u8, args[i], "--version")) {
            try out.print("zsmbd {s}\n", .{version});
            return;
        } else if (std.mem.eql(u8, args[i], "--help")) {
            try out.writeAll(usage);
            return;
        } else unknownExit(err, "unknown option {s}", .{args[i]});
    }
    if (i >= args.len) unknownExit(err, "give a command", .{});

    const cmd = cli.Command.parse(args[i]) orelse unknownExit(err, "unknown command {s}", .{args[i]});
    if (cmd == .help) {
        if (i + 1 < args.len) usageExit(err, cmd);
        return out.writeAll(usage);
    }
    // `--help` after a command (no name may start with `-`): its synopsis.
    for (args[i + 1 ..]) |a| if (std.mem.eql(u8, a, "--help")) return cli.printUsage(out, cmd);
    checkStore(err, cmd, config);
    // `hash` makes config-file lines for another machine, and `bench`
    // times a client, so they open no store.
    const no_store = cmd == .hash or cmd == .bench;
    // The control socket sits beside the config file (see control.zig); a
    // path too long for a socket just turns it off.
    const control_path: ?[]const u8 = if (no_store) null else control.pathFor(init.arena.allocator(), .{
        .arg = socket_arg,
        .config = if (config == .file) config.file else null,
    }) catch |e| blk: {
        // Only `serve` says so; for the CLI no socket just means no notice.
        if (e == error.NameTooLong and cmd == .serve)
            std.log.warn("no control socket: its path is too long for a socket; give --socket PATH", .{});
        break :blk null;
    };
    var db: Db = undefined;
    if (!no_store) db = openStore(gpa, io, err, config) catch |e| {
        // The store logged what it was (a file's line, for one that doesn't parse).
        if (e != error.Reported) std.log.err("cannot open the store: {s}", .{auth.describe(e)});
        std.process.exit(1);
    };
    defer if (!no_store) db.close();

    var c: cli.Cli = .{ .gpa = gpa, .io = io, .db = &db, .out = out, .err = err, .args = args[i + 1 ..], .control = control_path };
    cli.run(&c, cmd) catch |e| {
        out.flush() catch {};
        if (e == error.Usage) usageExit(err, cmd);
        // Already reported where it happened.
        if (e != error.Reported) c.say("zsmbd: {s}\n", .{auth.describe(e)});
        std.process.exit(1);
    };
}

/// Where the store is, as the command line gave it.
const Config = union(enum) {
    memory,
    file: []const u8,
    /// `--config -`: records on stdin, kept in memory (serve only).
    stdin,
};

/// Refuses, as a usage error, a command without the file it changes. Only
/// `serve` keeps the store in memory (and says so); the CLI and the console
/// change the file, and only through it reach `serve`.
fn checkStore(err: *Io.Writer, cmd: cli.Command, config: Config) void {
    if (config == .stdin and cmd != .serve) {
        cli.sayTo(err, "zsmbd: --config - works only with serve\n", .{});
        usageExit(err, cmd);
    }
    switch (cmd) {
        .user, .share, .set, .web => if (config != .file) {
            cli.sayTo(err, "zsmbd: give --config FILE\n", .{});
            usageExit(err, cmd);
        },
        .serve => switch (config) {
            .memory => std.log.info("no --config: settings, users, and shares are in memory, so they end with this run", .{}),
            .stdin => std.log.info("--config -: settings, users, and shares are from stdin, in memory, so nothing can change them until serve exits", .{}),
            .file => {},
        },
        .hash, .bench, .help => {},
    }
}

/// The most `--config -` reads.
const max_stdin = 1024 * 1024;

fn openStore(gpa: std.mem.Allocator, io: Io, err: *Io.Writer, config: Config) !Db {
    return switch (config) {
        .memory => Db.memory(gpa, io),
        .file => |p| Db.openAt(gpa, io, .{ .file = p }),
        .stdin => {
            // Allocated whole, so no growth leaves a copy of the hashes
            // behind; it and the reader's buffer are wiped after.
            const buf = try gpa.alloc(u8, max_stdin + 1);
            defer {
                std.crypto.secureZero(u8, buf);
                gpa.free(buf);
            }
            var rbuf: [4096]u8 = undefined;
            defer std.crypto.secureZero(u8, &rbuf);
            var r = Io.File.stdin().reader(io, &rbuf);
            const n = r.interface.readSliceShort(buf) catch |e| {
                cli.sayTo(err, "zsmbd: --config -: cannot read stdin: {s}\n", .{@errorName(r.err orelse e)});
                return error.Reported;
            };
            if (n > max_stdin) {
                cli.sayTo(err, "zsmbd: --config -: more than {d} bytes on stdin\n", .{max_stdin});
                return error.Reported;
            }
            return Db.openAt(gpa, io, .{ .stdin = buf[0..n] });
        },
    };
}

/// Prints the usage of `cmd` to stderr and exits with status 2.
fn usageExit(err: *Io.Writer, cmd: cli.Command) noreturn {
    cli.printUsage(err, cmd) catch {};
    err.flush() catch {};
    std.process.exit(2);
}

/// Says what was wrong, prints all of the usage to stderr, and exits
/// with status 2.
fn unknownExit(err: *Io.Writer, comptime fmt: []const u8, args: anytype) noreturn {
    cli.sayTo(err, "zsmbd: " ++ fmt ++ "\n{s}", args ++ .{usage});
    std.process.exit(2);
}

test {
    // Not serve.zig, which would pull in libsmbd's tests and fuzz targets.
    _ = @import("cli.zig");
    _ = @import("runas.zig");
    _ = @import("policy/auth.zig");
    _ = @import("policy/ephemeral.zig");
    _ = @import("store/ephemeral.zig");
    _ = @import("store/textconf.zig");
    _ = @import("web/server.zig");
    _ = @import("control/control.zig");
    _ = @import("store/store.zig");
    _ = @import("store/names.zig");
    _ = @import("bench/root.zig");
    // libsmbd's own tests run in its test binary (smbd.zig).
}
