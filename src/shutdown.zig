//! SIGTERM and SIGINT stop `serve` and `web` cleanly. The handler only
//! writes the signal's number to a pipe (all a handler may safely do);
//! `wait` reads it through `std.Io`. The handler is reset after one signal,
//! so a second one ends the process at once.

const std = @import("std");
const Io = std.Io;
const posix = std.posix;

var pipe: [2]posix.fd_t = .{ -1, -1 };

/// Catches the first SIGTERM or SIGINT; call once, before `wait`.
pub fn install() !void {
    pipe = try Io.Threaded.pipe2(.{ .CLOEXEC = true });
    const act: posix.Sigaction = .{
        .handler = .{ .handler = handler },
        .mask = posix.sigemptyset(),
        .flags = posix.SA.RESETHAND | posix.SA.RESTART,
    };
    posix.sigaction(.TERM, &act, null);
    posix.sigaction(.INT, &act, null);
}

fn handler(sig: posix.SIG) callconv(.c) void {
    const b = [1]u8{@intCast(@backingInt(sig))};
    _ = std.c.write(pipe[1], &b, 1);
}

/// Blocks until the first signal. The pipe's write end stays open, so a
/// read ends only with a signal's byte; one that fails can't be retried,
/// and stops all the same.
pub fn wait(io: Io) void {
    const file: Io.File = .{ .handle = pipe[0], .flags = .{ .nonblocking = false } };
    var b: [1]u8 = undefined;
    const n = file.readStreaming(io, &.{&b}) catch |e| {
        std.log.warn("zsmbd: waiting for a signal failed ({s}); stopping", .{@errorName(e)});
        return;
    };
    const name = if (n == 1 and b[0] == @backingInt(posix.SIG.INT)) "SIGINT" else "SIGTERM";
    std.log.info("zsmbd: {s}: stopping (again to quit at once)", .{name});
}
