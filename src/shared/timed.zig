//! Socket readers and writers whose every operation gives up after a
//! timeout, through `Io.operateTimeout` (`std.Io.net.Stream`'s own have
//! none). Shared by the SMB server and the web console.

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

/// A socket writer whose every write gives up after `timeout`.
pub const Writer = struct {
    io: Io,
    interface: Io.Writer,
    stream: net.Stream,
    timeout: Io.Timeout,
    err: ?anyerror = null,

    pub fn init(stream: net.Stream, io: Io, buffer: []u8, timeout: Io.Timeout) Writer {
        return .{ .io = io, .stream = stream, .timeout = timeout, .interface = .{
            .vtable = &.{ .drain = drain },
            .buffer = buffer,
        } };
    }

    fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const w: *Writer = @alignCast(@fieldParentPtr("interface", io_w));
        const res = w.io.operateTimeout(.{ .net_write = .{
            .socket_handle = w.stream.socket.handle,
            .header = io_w.buffered(),
            .data = data,
            .splat = splat,
        } }, w.timeout) catch |e| {
            w.err = e;
            return error.WriteFailed;
        };
        const n = res.net_write catch |e| {
            w.err = e;
            return error.WriteFailed;
        };
        return io_w.consume(n);
    }
};
