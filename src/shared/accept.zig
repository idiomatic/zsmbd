//! What an accept loop does after `accept` fails: the web console's, the
//! control socket's, and the SMB server's (`classify`; libsmbd logs to its
//! host, not through `handle`, which uses `std.log`).

const std = @import("std");
const Io = std.Io;

pub const Action = enum {
    /// The listener is done (canceled, or shut down): end the loop.
    stop,
    /// Out of descriptors or memory: the error persists while the listener
    /// stays readable, so retrying at once would spin; wait `backoff_ms` first.
    back_off,
    /// One client's failure (aborted, refused by a firewall): accept the
    /// next at once.
    retry,
};

/// How long a loop waits after a `back_off` error: long enough not to spin,
/// short enough that clients barely notice once descriptors come back.
pub const backoff_ms = 100;

pub fn classify(e: Io.net.Server.AcceptError) Action {
    return switch (e) {
        error.Canceled, error.SocketNotListening => .stop,
        error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources, error.NetworkDown => .back_off,
        else => .retry,
    };
}

/// Acts on `e` for a loop: false to stop, true to accept again (after
/// waiting out a resource error). Logs every error but a stop.
pub fn handle(io: Io, comptime what: []const u8, e: Io.net.Server.AcceptError) bool {
    switch (classify(e)) {
        .stop => return false,
        .back_off => {
            std.log.warn(what ++ " accept: {s}; retrying in {d} ms", .{ @errorName(e), backoff_ms });
            io.sleep(.fromMilliseconds(backoff_ms), .awake) catch return false;
            return true;
        },
        .retry => {
            std.log.warn(what ++ " accept: {s}", .{@errorName(e)});
            return true;
        },
    }
}

test "accept errors: stop on cancel, back off on resources, retry the rest" {
    try std.testing.expectEqual(Action.stop, classify(error.Canceled));
    try std.testing.expectEqual(Action.stop, classify(error.SocketNotListening));
    try std.testing.expectEqual(Action.back_off, classify(error.ProcessFdQuotaExceeded));
    try std.testing.expectEqual(Action.back_off, classify(error.SystemFdQuotaExceeded));
    try std.testing.expectEqual(Action.back_off, classify(error.SystemResources));
    try std.testing.expectEqual(Action.retry, classify(error.ConnectionAborted));
    try std.testing.expectEqual(Action.retry, classify(error.BlockedByFirewall));
}
