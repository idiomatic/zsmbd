//! Socket readers and writers whose every operation gives up after a
//! timeout, through `Io.operateTimeout` (`std.Io.net.Stream`'s own have
//! none). Shared by the SMB server, the control socket, and the web
//! console.

const std = @import("std");
const Io = std.Io;
const net = Io.net;

/// A socket reader whose every read gives up after `timeout`
/// (`error.ReadFailed`, with `err` set to `error.Timeout`).
pub const Reader = struct {
    io: Io,
    interface: Io.Reader,
    stream: net.Stream,
    timeout: Io.Timeout = .none,
    err: ?anyerror = null,

    pub fn init(stream: net.Stream, io: Io, buffer: []u8) Reader {
        return .{ .io = io, .stream = stream, .interface = .{
            .vtable = &.{ .stream = streamImpl, .readVec = readVec },
            .buffer = buffer,
            .seek = 0,
            .end = 0,
        } };
    }

    /// The cause of a failed read, for the log.
    pub fn errName(r: *const Reader, e: anyerror) []const u8 {
        return @errorName(if (e == error.ReadFailed) r.err orelse e else e);
    }

    fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(io_r, &data);
        io_w.advance(n);
        return n;
    }

    fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try io_r.writableVector(&iovecs, data);
        const res = r.io.operateTimeout(.{ .net_read = .{ .socket_handle = r.stream.socket.handle, .data = iovecs[0..dest_n] } }, r.timeout) catch |e| {
            r.err = e;
            return error.ReadFailed;
        };
        const got = res.net_read catch |e| {
            r.err = e;
            return error.ReadFailed;
        };
        if (got.data_len == 0) return error.EndOfStream;
        if (got.data_len > data_size) {
            io_r.end += got.data_len - data_size;
            return data_size;
        }
        return got.data_len;
    }
};

/// The most one write may send without a watchdog (`Writer`): no more
/// than this fits in the socket's own buffer once poll says it has room,
/// so it doesn't wait on the peer (BSD's default send low-water mark is
/// 2,048 bytes; Linux reports room only with at least a third of the
/// buffer free). On Linux it can still block while all of TCP is short of
/// memory (`tcp_mem`), which poll doesn't report: an accepted limit
/// (docs/reference.md, Resource limits, Limit), since a watchdog for every write would
/// cost each small reply a task hand-off, and the host is in trouble
/// already.
pub const max_unwatched_write = 2048;

/// A socket writer whose every write gives up after `timeout`
/// (`error.WriteFailed`, with `err` set to `error.Timeout`). `Io` waits
/// for room within the timeout, but then sends all it was given in one
/// blocking call, which a peer that stops reading would hold for good; so
/// a write of more than `max_unwatched_write` bytes has a watchdog task
/// that shuts the socket down when its time is up, ending that call (and
/// the connection). Without a task to spare, the write goes unwatched.
pub const Writer = struct {
    io: Io,
    interface: Io.Writer,
    stream: net.Stream,
    timeout: Io.Timeout,
    err: ?anyerror = null,
    /// The watchdog shut the socket down.
    timed_out: std.atomic.Value(bool) = .init(false),

    pub fn init(stream: net.Stream, io: Io, buffer: []u8, timeout: Io.Timeout) Writer {
        return .{ .io = io, .stream = stream, .timeout = timeout, .interface = .{
            .vtable = &.{ .drain = drain },
            .buffer = buffer,
        } };
    }

    fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const w: *Writer = @alignCast(@fieldParentPtr("interface", io_w));
        var watchdog: ?Io.Future(void) = null;
        if (sendLen(io_w.buffered(), data, splat) > max_unwatched_write) if (w.timeout.toTimestamp(w.io)) |by| {
            watchdog = w.io.concurrent(shutAt, .{ w, by }) catch null;
        };
        const sent = w.io.operateTimeout(.{ .net_write = .{
            .socket_handle = w.stream.socket.handle,
            .header = io_w.buffered(),
            .data = data,
            .splat = splat,
        } }, w.timeout);
        // Once canceled, the watchdog has shut the socket down or never
        // will; if it did, the write timed out, even one that just went
        // out whole, since the connection is gone either way.
        if (watchdog) |*f| f.cancel(w.io);
        if (w.timed_out.load(.acquire)) {
            w.err = error.Timeout;
            return error.WriteFailed;
        }
        const res = sent catch |e| {
            w.err = e;
            return error.WriteFailed;
        };
        const n = res.net_write catch |e| {
            w.err = e;
            return error.WriteFailed;
        };
        return io_w.consume(n);
    }

    /// Shuts the socket down at `by`, unless canceled first.
    fn shutAt(w: *Writer, by: Io.Clock.Timestamp) void {
        by.wait(w.io) catch return;
        w.timed_out.store(true, .release);
        w.stream.shutdown(w.io, .both) catch {};
    }
};

/// The bytes one `drain` sends.
fn sendLen(header: []const u8, data: []const []const u8, splat: usize) usize {
    var n = header.len;
    for (data[0 .. data.len - 1]) |d| n += d.len;
    return n + data[data.len - 1].len * splat;
}

test "a peer that stops reading is cut off at the write's timeout" {
    const testing = std.testing;
    const io = testing.io;
    const gpa = testing.allocator;
    const addr: net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const server = try listener.accept(io);
    defer server.close(io);
    // Far past the socket buffers: poll finds room at first, and then the
    // send blocks, since the client never reads.
    const big = try gpa.alloc(u8, 12 << 20);
    defer gpa.free(big);
    @memset(big, 0x42);
    // A backstop, so a writer that isn't cut off fails the test rather
    // than hang it.
    const Backstop = struct {
        fn shut(i: Io, s: net.Stream) void {
            i.sleep(.fromSeconds(5), .awake) catch return;
            s.shutdown(i, .both) catch {};
        }
    };
    var backstop = try io.concurrent(Backstop.shut, .{ io, server });
    defer backstop.cancel(io);
    var buf: [16]u8 = undefined;
    var w: Writer = .init(server, io, &buf, .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } });
    const start: Io.Clock.Timestamp = .now(io, .awake);
    try testing.expectError(error.WriteFailed, w.interface.writeAll(big));
    try testing.expect(start.untilNow(io).raw.toMilliseconds() < 2000);
    try testing.expectEqual(@as(?anyerror, error.Timeout), w.err);
    // A short write goes out unwatched, as before.
    try testing.expectEqual(@as(usize, 9), sendLen("ab", &.{ "cde", "f" }, 4));
}

test "a watchdog that fires as its write goes out is reported" {
    const testing = std.testing;
    const io = testing.io;
    const addr: net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const server = try listener.accept(io);
    defer server.close(io);
    // The write fits the socket's buffers, so it goes out whole; the
    // watchdog's flag is set as if it fired just then.
    var buf: [16]u8 = undefined;
    var w: Writer = .init(server, io, &buf, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    w.timed_out.store(true, .release);
    const some: [4096]u8 = @splat(0x42);
    try testing.expectError(error.WriteFailed, w.interface.writeAll(&some));
    try testing.expectEqual(@as(?anyerror, error.Timeout), w.err);
}
