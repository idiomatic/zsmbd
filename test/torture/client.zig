//! zsmbt's SMB 3.1.1 client: frames, NEGOTIATE, NTLMv2 through SPNEGO,
//! signing, and the session and tree commands. Its encoders are written
//! apart from the server's; only the constants (`proto`) and the primitives
//! (`crypto`) are shared.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const HmacMd5 = std.crypto.auth.hmac.HmacMd5;
const Md5 = std.crypto.hash.Md5;
const proto = @import("proto");
const crypto = @import("crypto");

pub const hdr = proto.header_size;
const max_frame = 16 * 1024 * 1024;
const trace_keep = 32;

// ---------------------------------------------------------------- Msg

/// A growing little-endian message.
pub const Msg = struct {
    gpa: Allocator,
    list: std.ArrayList(u8) = .empty,

    pub fn init(gpa: Allocator) Msg {
        return .{ .gpa = gpa };
    }
    pub fn deinit(m: *Msg) void {
        m.list.deinit(m.gpa);
    }
    pub fn len(m: *const Msg) usize {
        return m.list.items.len;
    }
    pub fn items(m: *Msg) []u8 {
        return m.list.items;
    }
    pub fn toOwned(m: *Msg) ![]u8 {
        return m.list.toOwnedSlice(m.gpa);
    }
    pub fn bytes(m: *Msg, v: []const u8) !void {
        try m.list.appendSlice(m.gpa, v);
    }
    pub fn u8_(m: *Msg, v: u8) !void {
        try m.list.append(m.gpa, v);
    }
    pub fn u16_(m: *Msg, v: u16) !void {
        var b: [2]u8 = undefined;
        std.mem.writeInt(u16, &b, v, .little);
        try m.bytes(&b);
    }
    pub fn u32_(m: *Msg, v: u32) !void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .little);
        try m.bytes(&b);
    }
    pub fn u64_(m: *Msg, v: u64) !void {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, v, .little);
        try m.bytes(&b);
    }
    pub fn zeros(m: *Msg, n: usize) !void {
        try m.list.appendNTimes(m.gpa, 0, n);
    }
    pub fn alignTo(m: *Msg, a: usize) !void {
        try m.zeros(std.mem.alignForward(usize, m.len(), a) - m.len());
    }
    pub fn set16(m: *Msg, off: usize, v: u16) void {
        std.mem.writeInt(u16, m.list.items[off..][0..2], v, .little);
    }
    pub fn set32(m: *Msg, off: usize, v: u32) void {
        std.mem.writeInt(u32, m.list.items[off..][0..4], v, .little);
    }
    /// UTF-16LE of `s`; returns the byte count written.
    pub fn utf16(m: *Msg, s: []const u8) !usize {
        const start = m.len();
        var it = (try std.unicode.Utf8View.init(s)).iterator();
        while (it.nextCodepoint()) |cp| {
            if (cp < 0x10000) {
                try m.u16_(@intCast(cp));
            } else {
                const c = cp - 0x10000;
                try m.u16_(@intCast(0xD800 + (c >> 10)));
                try m.u16_(@intCast(0xDC00 + (c & 0x3ff)));
            }
        }
        return m.len() - start;
    }
};

pub fn get16(b: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, b[off..][0..2], .little);
}
pub fn get32(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .little);
}
pub fn get64(b: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, b[off..][0..8], .little);
}

// ---------------------------------------------------------------- frames

/// One request. `body` follows the 64-byte header as given.
pub const Request = struct {
    command: u16,
    credit_charge: u16 = 1,
    /// Credits asked for.
    credits: u16 = 64,
    flags: u32 = 0,
    /// Null: the next ID, which this request then uses up.
    message_id: ?u64 = null,
    tree_id: u32 = 0,
    session_id: u64 = 0,
    body: []const u8 = &.{},
    /// Null: sign when the client has a signing key.
    sign: ?bool = null,
};

/// One response frame, header included.
pub const Reply = struct {
    gpa: Allocator,
    raw: []u8,

    pub fn deinit(r: Reply) void {
        r.gpa.free(r.raw);
    }
    pub fn status(r: Reply) u32 {
        return get32(r.raw, 8);
    }
    pub fn command(r: Reply) u16 {
        return get16(r.raw, 12);
    }
    pub fn credits(r: Reply) u16 {
        return get16(r.raw, 14);
    }
    pub fn flags(r: Reply) u32 {
        return get32(r.raw, 16);
    }
    pub fn messageId(r: Reply) u64 {
        return get64(r.raw, 24);
    }
    pub fn treeId(r: Reply) u32 {
        return get32(r.raw, 36);
    }
    /// The async ID of a response flagged SMB2_FLAGS_ASYNC_COMMAND.
    pub fn asyncId(r: Reply) ?u64 {
        if (r.flags() & proto.Flags.async_command == 0) return null;
        return get64(r.raw, 32);
    }
    pub fn sessionId(r: Reply) u64 {
        return get64(r.raw, 40);
    }
    pub fn signed(r: Reply) bool {
        return r.flags() & proto.Flags.signed != 0;
    }
    pub fn body(r: Reply) []const u8 {
        return r.raw[hdr..];
    }
    /// The bytes at `off` from the start of the header, for fields that are
    /// offsets (null if they lie outside the frame).
    pub fn at(r: Reply, off: usize, n: usize) ?[]const u8 {
        if (off > r.raw.len or n > r.raw.len - off) return null;
        return r.raw[off..][0..n];
    }
};

const Trace = struct { out: bool, bytes: []u8 };

pub const ReadError = error{ ConnectionClosed, Timeout, FrameTooLarge, BadSignature, OutOfMemory };

/// What NEGOTIATE settled.
pub const Negotiated = struct {
    dialect: u16 = 0,
    security_mode: u16 = 0,
    capabilities: u32 = 0,
    max_transact: u32 = 0,
    max_read: u32 = 0,
    max_write: u32 = 0,
    guid: [16]u8 = @splat(0),
    preauth_alg: ?u16 = null,
    cipher: ?u16 = null,
    signing_alg: ?u16 = null,
    credits: u16 = 0,
    /// The security buffer starts with the SPNEGO tag (0x60).
    spnego: bool = false,
};

pub const NegotiateOptions = struct {
    dialects: []const u16 = &.{proto.Dialect.smb311},
    security_mode: u16 = proto.SecurityMode.signing_enabled,
    capabilities: u32 = 0,
    /// Context lists; null leaves that context out.
    preauth_algs: ?[]const u16 = &.{1},
    ciphers: ?[]const u16 = &.{ proto.Cipher.aes128_gcm, proto.Cipher.aes128_ccm },
    signing_algs: ?[]const u16 = &.{proto.SigningAlg.aes_cmac},
    /// Send the preauth context twice.
    preauth_twice: bool = false,
    /// Null: the next ID.
    message_id: ?u64 = 0,
};

pub const LoginResult = struct {
    status: u32,
    session_flags: u16 = 0,
    /// The final response carried a signature.
    signed: bool = false,
};

pub const Client = struct {
    gpa: Allocator,
    io: Io,
    stream: net.Stream,
    reader: net.Stream.Reader,
    rbuf: [16 * 1024]u8 = undefined,
    next_id: u64 = 0,
    /// Credits granted and not yet spent.
    credits: u32 = 1,
    neg: Negotiated = .{},
    /// SHA-512 chain over NEGOTIATE and SESSION_SETUP (MS-SMB2 3.2.5.3).
    preauth: [64]u8 = @splat(0),
    session_id: u64 = 0,
    session_key: [16]u8 = @splat(0),
    signing_key: ?[16]u8 = null,
    trace: std.ArrayList(Trace) = .empty,
    /// How long a read waits for data.
    timeout_ms: i32,
    /// Responses read while waiting for another request's, oldest first:
    /// asynchronous final responses, mostly.
    stash: std.ArrayList(Reply) = .empty,

    /// Connects to `addr`. Reads give up after `timeout_s` seconds.
    pub fn connect(gpa: Allocator, io: Io, addr: net.IpAddress, timeout_s: u32) !*Client {
        const c = try gpa.create(Client);
        errdefer gpa.destroy(c);
        const stream = try addr.connect(io, .{ .mode = .stream });
        errdefer stream.close(io);
        c.* = .{ .gpa = gpa, .io = io, .stream = stream, .reader = undefined, .timeout_ms = @intCast(@min(timeout_s, std.math.maxInt(i32) / 1000) * 1000) };
        c.reader = stream.reader(io, &c.rbuf);
        return c;
    }

    pub fn deinit(c: *Client) void {
        c.stream.close(c.io);
        for (c.trace.items) |t| c.gpa.free(t.bytes);
        c.trace.deinit(c.gpa);
        for (c.stash.items) |r| r.deinit();
        c.stash.deinit(c.gpa);
        c.gpa.destroy(c);
    }

    // ------------------------------------------------------------ transport

    fn note(c: *Client, out: bool, frame: []const u8) void {
        const copy = c.gpa.dupe(u8, frame) catch return;
        if (c.trace.items.len == trace_keep) c.gpa.free(c.trace.orderedRemove(0).bytes);
        c.trace.append(c.gpa, .{ .out = out, .bytes = copy }) catch c.gpa.free(copy);
    }

    /// Sends `frame` behind its 4-byte length.
    pub fn sendRaw(c: *Client, frame: []const u8) !void {
        c.note(true, frame);
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(frame.len), .big);
        var wbuf: [4096]u8 = undefined;
        var w = c.stream.writer(c.io, &wbuf);
        try w.interface.writeAll(&len);
        try w.interface.writeAll(frame);
        try w.interface.flush();
    }

    /// Sends arbitrary bytes, with no length prefix.
    pub fn sendBytes(c: *Client, data: []const u8) !void {
        var wbuf: [4096]u8 = undefined;
        var w = c.stream.writer(c.io, &wbuf);
        try w.interface.writeAll(data);
        try w.interface.flush();
    }

    /// Reads `buf` in full, waiting at most `timeout_ms` for each part.
    /// (A socket timeout would make reads fail with EAGAIN, which the
    /// standard library treats as a bug and panics on in Debug builds.)
    fn readAll(c: *Client, buf: []u8) ReadError!void {
        var got: usize = 0;
        while (got < buf.len) {
            const r = &c.reader.interface;
            if (r.bufferedLen() == 0) {
                var fds = [_]std.posix.pollfd{.{ .fd = c.stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
                const ready = std.posix.poll(&fds, c.timeout_ms) catch return error.ConnectionClosed;
                if (ready == 0) return error.Timeout;
                r.fillMore() catch return error.ConnectionClosed;
                continue;
            }
            const avail = r.buffered();
            const n = @min(avail.len, buf.len - got);
            @memcpy(buf[got..][0..n], avail[0..n]);
            r.toss(n);
            got += n;
        }
    }

    /// The next frame, unchecked.
    pub fn recvFrame(c: *Client) ReadError![]u8 {
        var len_buf: [4]u8 = undefined;
        try c.readAll(&len_buf);
        const n = std.mem.readInt(u32, &len_buf, .big);
        if (n > max_frame) return error.FrameTooLarge;
        const frame = try c.gpa.alloc(u8, n);
        errdefer c.gpa.free(frame);
        try c.readAll(frame);
        c.note(false, frame);
        return frame;
    }

    /// The next response; a signature, if present, must verify.
    pub fn recv(c: *Client) ReadError!Reply {
        const raw = try c.recvFrame();
        const r: Reply = .{ .gpa = c.gpa, .raw = raw };
        errdefer r.deinit();
        if (raw.len >= hdr and r.signed()) {
            if (c.signing_key) |*k| {
                if (!std.crypto.timing_safe.eql([16]u8, c.signatureOf(k, raw), raw[48..64].*))
                    return error.BadSignature;
            }
        }
        if (raw.len >= hdr) c.credits +|= r.credits();
        return r;
    }

    /// The next response, or null if the server closed the connection.
    pub fn recvOrClosed(c: *Client) !?Reply {
        return c.recv() catch |e| if (e == error.ConnectionClosed) null else e;
    }

    /// Whether the server closes the connection without sending anything
    /// more; a silent open connection is false.
    pub fn expectClosed(c: *Client) bool {
        const raw = c.recvFrame() catch |e| return e == error.ConnectionClosed;
        c.gpa.free(raw);
        return false;
    }

    // ------------------------------------------------------------ requests

    /// Builds the frame for `req`, signed when it applies.
    pub fn build(c: *Client, req: Request) ![]u8 {
        var m = Msg.init(c.gpa);
        errdefer m.deinit();
        const do_sign = (req.sign orelse true) and c.signing_key != null and req.session_id != 0;
        const id = req.message_id orelse blk: {
            const id = c.next_id;
            c.next_id += @max(req.credit_charge, 1);
            break :blk id;
        };
        try m.bytes(&proto.protocol_id);
        try m.u16_(hdr);
        try m.u16_(req.credit_charge);
        try m.u32_(0); // Status
        try m.u16_(req.command);
        try m.u16_(req.credits);
        try m.u32_(req.flags | if (do_sign) proto.Flags.signed else 0);
        try m.u32_(0); // NextCommand
        try m.u64_(id);
        try m.u32_(0); // Reserved
        try m.u32_(req.tree_id);
        try m.u64_(req.session_id);
        try m.zeros(16); // Signature
        try m.bytes(req.body);
        const frame = try m.toOwned();
        if (do_sign) c.sign(frame);
        return frame;
    }

    /// Signs `frame` in place with the session's signing key.
    pub fn sign(c: *Client, frame: []u8) void {
        const sig = c.signatureOf(&c.signing_key.?, frame);
        @memcpy(frame[48..64], &sig);
    }

    /// The signature of `frame` under `key`, its Signature field taken as
    /// zero, by the algorithm NEGOTIATE settled: AES-GMAC, or AES-CMAC.
    pub fn signatureOf(c: *const Client, key: *const [16]u8, frame: []const u8) [16]u8 {
        if (c.neg.signing_alg == proto.SigningAlg.aes_gmac) {
            // MS-SMB2 3.1.4.1: the MessageId, then a little-endian field
            // with bit 0 for the server's messages and bit 1 for CANCEL.
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..8], frame[24..32]);
            var role: u32 = 0;
            if (get32(frame, 16) & proto.Flags.server_to_redir != 0) role |= 1;
            if (get16(frame, 12) == @backingInt(proto.Command.cancel)) role |= 2;
            std.mem.writeInt(u32, nonce[8..12], role, .little);
            return crypto.gmacSigZeroed(key, &nonce, frame);
        }
        return crypto.cmacSigZeroed(key, frame);
    }

    /// Sends `req` and waits for its response (an interim one included);
    /// responses to other requests read meanwhile go to `stash`.
    pub fn call(c: *Client, req: Request) !Reply {
        const id = req.message_id orelse c.next_id;
        const frame = try c.build(req);
        defer c.gpa.free(frame);
        if (c.credits > 0) c.credits -= 1;
        try c.sendRaw(frame);
        return c.recvFor(id, false);
    }

    /// The final (not STATUS_PENDING) response to message `id`, from the
    /// stash or the connection.
    pub fn final(c: *Client, id: u64) !Reply {
        return c.recvFor(id, true);
    }

    fn recvFor(c: *Client, id: u64, final_only: bool) !Reply {
        for (c.stash.items, 0..) |r, i| if (matches(r, id, final_only)) return c.stash.orderedRemove(i);
        while (true) {
            const r = try c.recv();
            if (r.raw.len < hdr or matches(r, id, final_only)) return r;
            c.stash.append(c.gpa, r) catch |e| {
                r.deinit();
                return e;
            };
        }
    }

    fn matches(r: Reply, id: u64, final_only: bool) bool {
        return r.messageId() == id and !(final_only and r.status() == proto.Status.pending);
    }

    /// CANCEL of the request with message ID `msg_id` (and `async_id`,
    /// when it went asynchronous). CANCEL has no response and spends no
    /// message ID.
    pub fn cancel(c: *Client, msg_id: u64, async_id: ?u64, o: CancelOptions) !void {
        const frame = try c.build(.{
            .command = @backingInt(proto.Command.cancel),
            .credit_charge = 0,
            .credits = 0,
            .flags = if (async_id != null) proto.Flags.async_command else 0,
            .message_id = msg_id,
            .session_id = o.session_id orelse c.session_id,
            .body = &.{ 4, 0, 0, 0 },
            .sign = false,
        });
        defer c.gpa.free(frame);
        if (async_id) |a| std.mem.writeInt(u64, frame[32..40], a, .little);
        if (o.sign and c.signing_key != null) {
            std.mem.writeInt(u32, frame[16..20], get32(frame, 16) | proto.Flags.signed, .little);
            c.sign(frame);
        }
        try c.sendRaw(frame);
    }

    // ------------------------------------------------------------ NEGOTIATE

    /// A NEGOTIATE request frame for `o`, message ID 0 unless it already
    /// went out.
    pub fn negotiateFrame(c: *Client, o: NegotiateOptions) ![]u8 {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(36);
        try b.u16_(@intCast(o.dialects.len));
        try b.u16_(o.security_mode);
        try b.u16_(0);
        try b.u32_(o.capabilities);
        var guid: [16]u8 = undefined;
        c.io.random(&guid);
        try b.bytes(&guid);
        const ctx_off = b.len();
        try b.u32_(0); // NegotiateContextOffset
        const ctx_count = b.len();
        try b.u16_(0);
        try b.u16_(0);
        for (o.dialects) |d| try b.u16_(d);

        var count: u16 = 0;
        const any = o.preauth_algs != null or o.ciphers != null or o.signing_algs != null;
        if (any) {
            try b.alignTo(8);
            b.set32(ctx_off, @intCast(hdr + b.len()));
        }
        if (o.preauth_algs) |algs| {
            for (0..@as(usize, if (o.preauth_twice) 2 else 1)) |_| {
                var d = Msg.init(c.gpa);
                defer d.deinit();
                try d.u16_(@intCast(algs.len));
                try d.u16_(32);
                for (algs) |a| try d.u16_(a);
                var salt: [32]u8 = undefined;
                c.io.random(&salt);
                try d.bytes(&salt);
                try putContext(&b, proto.NegCtx.preauth_integrity, d.items());
                count += 1;
            }
        }
        inline for (.{
            .{ proto.NegCtx.encryption, o.ciphers },
            .{ proto.NegCtx.signing, o.signing_algs },
        }) |pair| {
            if (pair[1]) |ids| {
                var d = Msg.init(c.gpa);
                defer d.deinit();
                try d.u16_(@intCast(ids.len));
                for (ids) |a| try d.u16_(a);
                try putContext(&b, pair[0], d.items());
                count += 1;
            }
        }
        b.set16(ctx_count, count);
        return c.build(.{ .command = @backingInt(proto.Command.negotiate), .credits = 1, .credit_charge = 0, .message_id = o.message_id, .body = b.items() });
    }

    /// Sends a NEGOTIATE for `o` and returns the response. On success it
    /// records what was settled and starts the preauthentication hash.
    pub fn negotiate(c: *Client, o: NegotiateOptions) !Reply {
        const frame = try c.negotiateFrame(o);
        defer c.gpa.free(frame);
        if (o.message_id) |id| c.next_id = id + 1;
        try c.sendRaw(frame);
        const r = try c.recv();
        errdefer r.deinit();
        if (r.status() == proto.Status.success and r.raw.len >= hdr + 64) {
            c.parseNegotiate(r);
            if (c.neg.dialect == proto.Dialect.smb311) {
                c.preauth = @splat(0);
                crypto.preauthExtend(&c.preauth, frame);
                crypto.preauthExtend(&c.preauth, r.raw);
            }
        }
        return r;
    }

    fn parseNegotiate(c: *Client, r: Reply) void {
        const b = r.raw;
        var n: Negotiated = .{
            .security_mode = get16(b, hdr + 2),
            .dialect = get16(b, hdr + 4),
            .capabilities = get32(b, hdr + 24),
            .max_transact = get32(b, hdr + 28),
            .max_read = get32(b, hdr + 32),
            .max_write = get32(b, hdr + 36),
            .credits = r.credits(),
        };
        @memcpy(&n.guid, b[hdr + 8 ..][0..16]);
        if (r.at(get16(b, hdr + 56), get16(b, hdr + 58))) |sec| n.spnego = sec.len > 0 and sec[0] == 0x60;
        var pos: usize = get32(b, hdr + 60);
        for (0..get16(b, hdr + 6)) |_| {
            pos = std.mem.alignForward(usize, pos, 8);
            const head = r.at(pos, 8) orelse break;
            const data = r.at(pos + 8, get16(head, 2)) orelse break;
            pos += 8 + data.len;
            switch (get16(head, 0)) {
                proto.NegCtx.preauth_integrity => if (data.len >= 6) {
                    n.preauth_alg = get16(data, 4);
                },
                proto.NegCtx.encryption => if (data.len >= 4) {
                    n.cipher = get16(data, 2);
                },
                proto.NegCtx.signing => if (data.len >= 4) {
                    n.signing_alg = get16(data, 2);
                },
                else => {},
            }
        }
        c.neg = n;
    }

    // ------------------------------------------------------------ SESSION_SETUP

    fn setupFrame(c: *Client, session_id: u64, security_mode: u16, token: []const u8) ![]u8 {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(25);
        try b.u8_(0); // Flags
        try b.u8_(@intCast(security_mode));
        try b.u32_(0); // Capabilities
        try b.u32_(0); // Channel
        try b.u16_(hdr + 24);
        try b.u16_(@intCast(token.len));
        try b.u64_(0); // PreviousSessionId
        try b.bytes(token);
        return c.build(.{ .command = @backingInt(proto.Command.session_setup), .session_id = session_id, .sign = false, .body = b.items() });
    }

    /// Logs on with NTLMv2 through SPNEGO. The result is the second
    /// response's status; on success the client holds the session and its
    /// signing key. `user` is ASCII.
    pub fn login(c: *Client, user: []const u8, password: []const u8) !LoginResult {
        const gpa = c.gpa;
        const mode: u16 = proto.SecurityMode.signing_enabled;

        // Leg 1: NegTokenInit carrying the NTLM NEGOTIATE.
        var nm: [32]u8 = @splat(0);
        @memcpy(nm[0..8], "NTLMSSP\x00");
        std.mem.writeInt(u32, nm[8..12], 1, .little);
        std.mem.writeInt(u32, nm[12..16], ntlm_flags, .little);
        const init_tok = try negTokenInit(gpa, &nm);
        defer gpa.free(init_tok);
        const f1 = try c.setupFrame(0, mode, init_tok);
        defer gpa.free(f1);
        try c.sendRaw(f1);
        const r1 = try c.recv();
        defer r1.deinit();
        if (r1.status() != proto.Status.more_processing_required) return .{ .status = r1.status() };
        const sid = r1.sessionId();
        crypto.preauthExtend(&c.preauth, f1);
        crypto.preauthExtend(&c.preauth, r1.raw);

        const sec = r1.at(get16(r1.raw, hdr + 4), get16(r1.raw, hdr + 6)) orelse return error.BadSecurityBuffer;
        const at = std.mem.indexOf(u8, sec, "NTLMSSP\x00") orelse return error.NoChallenge;
        const chal = sec[at..];

        // Leg 2: the NTLM AUTHENTICATE and the SPNEGO mechListMIC.
        var session_key: [16]u8 = undefined;
        const auth = try c.ntlmAuthenticate(chal, user, password, &session_key);
        defer gpa.free(auth);
        const mic = ntlmMic(&session_key, &mech_types);
        const resp_tok = try negTokenResp(gpa, auth, &mic);
        defer gpa.free(resp_tok);
        const f2 = try c.setupFrame(sid, mode, resp_tok);
        defer gpa.free(f2);
        try c.sendRaw(f2);
        crypto.preauthExtend(&c.preauth, f2);

        // The keys come from the hash through the second request; check the
        // response's signature once they exist.
        const raw = try c.recvFrame();
        const r2: Reply = .{ .gpa = gpa, .raw = raw };
        defer r2.deinit();
        if (r2.raw.len < hdr) return error.ShortReply;
        c.credits +|= r2.credits();
        var res: LoginResult = .{ .status = r2.status(), .signed = r2.signed() };
        if (r2.status() == proto.Status.success) {
            res.session_flags = get16(r2.raw, hdr + 2);
            c.session_id = sid;
            c.session_key = session_key;
            c.signing_key = crypto.kdf(&session_key, "SMBSigningKey\x00", &c.preauth);
            if (r2.signed() and !std.crypto.timing_safe.eql([16]u8, c.signatureOf(&c.signing_key.?, r2.raw), r2.raw[48..64].*))
                return error.BadSignature;
        } else {
            crypto.preauthExtend(&c.preauth, r2.raw);
        }
        return res;
    }

    fn ntlmAuthenticate(c: *Client, chal: []const u8, user: []const u8, password: []const u8, key_out: *[16]u8) ![]u8 {
        const gpa = c.gpa;
        if (chal.len < 48 or get32(chal, 8) != 2) return error.NoChallenge;
        const ti_len = get16(chal, 40);
        const ti_off = get32(chal, 44);
        if (ti_off > chal.len or ti_len > chal.len - ti_off) return error.NoChallenge;
        const target_info = chal[ti_off..][0..ti_len];

        var dom = Msg.init(gpa);
        defer dom.deinit();
        _ = try dom.utf16("WORKGROUP");
        var usr = Msg.init(gpa);
        defer usr.deinit();
        _ = try usr.utf16(user);
        const up = try gpa.dupe(u8, user);
        defer gpa.free(up);
        for (up) |*ch| ch.* = std.ascii.toUpper(ch.*);
        var up16 = Msg.init(gpa);
        defer up16.deinit();
        _ = try up16.utf16(up);

        // MS-NLMP 3.3.2: NTOWFv2, the blob, the proof, and the session keys.
        const nth = try crypto.ntHash(gpa, password);
        var owf: [16]u8 = undefined;
        var h = HmacMd5.init(&nth);
        h.update(up16.items());
        h.update(dom.items());
        h.final(&owf);
        var client_chal: [8]u8 = undefined;
        c.io.random(&client_chal);
        var blob = Msg.init(gpa);
        defer blob.deinit();
        try blob.bytes(&.{ 1, 1, 0, 0, 0, 0, 0, 0 });
        try blob.u64_(0); // Timestamp
        try blob.bytes(&client_chal);
        try blob.u32_(0);
        try blob.bytes(target_info);
        try blob.u32_(0);
        var proof: [16]u8 = undefined;
        var h2 = HmacMd5.init(&owf);
        h2.update(chal[24..32]);
        h2.update(blob.items());
        h2.final(&proof);
        var base: [16]u8 = undefined;
        HmacMd5.create(&base, &proof, &owf);
        c.io.random(key_out);
        var enc = key_out.*;
        var rc = crypto.Rc4.init(&base);
        rc.apply(&enc);

        var nt = Msg.init(gpa);
        defer nt.deinit();
        try nt.bytes(&proof);
        try nt.bytes(blob.items());

        var m = Msg.init(gpa);
        errdefer m.deinit();
        try m.bytes("NTLMSSP\x00");
        try m.u32_(3);
        const parts = [_][]const u8{ &.{}, nt.items(), dom.items(), usr.items(), &.{}, &enc };
        var off: u32 = 64;
        for (parts) |p| {
            try m.u16_(@intCast(p.len));
            try m.u16_(@intCast(p.len));
            try m.u32_(off);
            off += @intCast(p.len);
        }
        try m.u32_(ntlm_flags);
        for (parts) |p| try m.bytes(p);
        return m.toOwned();
    }

    // ------------------------------------------------------------ session and tree commands

    /// TREE_CONNECT to `\\host\share`.
    pub fn treeConnect(c: *Client, host: []const u8, share: []const u8) !Reply {
        const unc = try std.fmt.allocPrint(c.gpa, "\\\\{s}\\{s}", .{ host, share });
        defer c.gpa.free(unc);
        return c.treeConnectPath(unc);
    }

    /// TREE_CONNECT to a path as given.
    pub fn treeConnectPath(c: *Client, path: []const u8) !Reply {
        const body = try treeConnectBody(c.gpa, path);
        defer c.gpa.free(body);
        return c.call(.{ .command = @backingInt(proto.Command.tree_connect), .session_id = c.session_id, .body = body });
    }

    pub fn treeDisconnect(c: *Client, tree_id: u32) !Reply {
        return c.call(.{ .command = @backingInt(proto.Command.tree_disconnect), .session_id = c.session_id, .tree_id = tree_id, .body = &.{ 4, 0, 0, 0 } });
    }

    pub fn logoff(c: *Client) !Reply {
        return c.call(.{ .command = @backingInt(proto.Command.logoff), .session_id = c.session_id, .body = &.{ 4, 0, 0, 0 } });
    }

    pub fn echo(c: *Client) !Reply {
        return c.call(.{ .command = @backingInt(proto.Command.echo), .session_id = c.session_id, .body = &.{ 4, 0, 0, 0 } });
    }

    // ------------------------------------------------------------ file commands

    /// Sends a file command on `tree`, charged for `size` payload bytes
    /// unless `charge` says otherwise.
    fn fileCall(c: *Client, cmd: proto.Command, tree: u32, size: u64, charge: ?u16, body: []const u8) !Reply {
        return c.call(.{
            .command = @backingInt(cmd),
            .session_id = c.session_id,
            .tree_id = tree,
            .credit_charge = charge orelse creditCharge(size),
            .body = body,
        });
    }

    /// CREATE of `name` (share-relative, backslashes) on `tree`.
    pub fn create(c: *Client, tree: u32, name: []const u8, o: OpenOptions) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(57);
        try b.u8_(0); // SecurityFlags
        try b.u8_(if (o.lease) |l| l.oplock_level else proto.OplockLevel.none);
        try b.u32_(2); // ImpersonationLevel: impersonation
        try b.u64_(0); // SmbCreateFlags
        try b.u64_(0); // Reserved
        try b.u32_(o.access);
        try b.u32_(o.attributes);
        try b.u32_(o.share);
        try b.u32_(o.disposition);
        try b.u32_(o.options);
        try b.u16_(hdr + 56);
        const len_pos = b.len();
        try b.u16_(0);
        try b.u32_(0); // CreateContextsOffset
        try b.u32_(0); // CreateContextsLength
        const n = try b.utf16(name);
        b.set16(len_pos, @intCast(n));
        if (n == 0) try b.u8_(0); // the buffer is at least one byte
        if (o.lease) |l| {
            // SMB2_CREATE_REQUEST_LEASE or _V2 (MS-SMB2 2.2.13.2.8, 2.2.13.2.10).
            try b.alignTo(8);
            const data_len: u32 = if (l.v2) 52 else 32;
            b.set32(len_pos + 2, @intCast(hdr + b.len()));
            b.set32(len_pos + 6, 24 + data_len);
            try b.u32_(0); // Next
            try b.u16_(16); // NameOffset
            try b.u16_(4);
            try b.u16_(0);
            try b.u16_(24); // DataOffset
            try b.u32_(data_len);
            try b.bytes("RqLs");
            try b.zeros(4);
            try b.bytes(&l.key);
            try b.u32_(l.state);
            try b.u32_(0); // Flags
            try b.u64_(0); // LeaseDuration
            if (l.v2) {
                try b.zeros(16); // ParentLeaseKey
                try b.u16_(l.epoch);
                try b.u16_(0);
            }
        }
        return c.fileCall(.create, tree, 0, null, b.items());
    }

    /// The next Lease Break Notification (MS-SMB2 2.2.23.2), from the
    /// stash or the connection; what else arrives meanwhile is stashed.
    pub fn leaseBreak(c: *Client) !Reply {
        for (c.stash.items, 0..) |r, i| if (isBreak(r)) return c.stash.orderedRemove(i);
        while (true) {
            const r = try c.recv();
            if (isBreak(r)) return r;
            c.stash.append(c.gpa, r) catch |e| {
                r.deinit();
                return e;
            };
        }
    }

    fn isBreak(r: Reply) bool {
        return r.raw.len >= hdr and r.command() == @backingInt(proto.Command.oplock_break) and r.messageId() == std.math.maxInt(u64);
    }

    /// CLOSE; `postquery` asks for the file's attributes in the response.
    pub fn close(c: *Client, tree: u32, fid: FileId, postquery: bool) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(24);
        try b.u16_(@intFromBool(postquery));
        try b.u32_(0);
        try fid.put(&b);
        return c.fileCall(.close, tree, 0, null, b.items());
    }

    pub fn flush(c: *Client, tree: u32, fid: FileId) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(24);
        try b.u16_(0);
        try b.u32_(0);
        try fid.put(&b);
        return c.fileCall(.flush, tree, 0, null, b.items());
    }

    pub fn read(c: *Client, tree: u32, fid: FileId, off: u64, len: u32, o: ReadOptions) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(49);
        try b.u8_(0); // Padding
        try b.u8_(0); // Flags
        try b.u32_(len);
        try b.u64_(off);
        try fid.put(&b);
        try b.u32_(o.min);
        try b.u32_(0); // Channel: none
        try b.u32_(0); // RemainingBytes
        try b.u16_(0);
        try b.u16_(0);
        try b.u8_(0); // Buffer
        return c.fileCall(.read, tree, len, o.charge, b.items());
    }

    /// WRITE of `data` at `off` (all ones: the end of the file).
    pub fn write(c: *Client, tree: u32, fid: FileId, off: u64, data: []const u8, o: WriteOptions) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(49);
        try b.u16_(hdr + 48); // DataOffset
        try b.u32_(@intCast(data.len));
        try b.u64_(off);
        try fid.put(&b);
        try b.u32_(0); // Channel: none
        try b.u32_(0); // RemainingBytes
        try b.u16_(0);
        try b.u16_(0);
        try b.u32_(@intFromBool(o.write_through));
        try b.bytes(data);
        return c.fileCall(.write, tree, data.len, o.charge, b.items());
    }

    pub fn queryDirectory(c: *Client, tree: u32, fid: FileId, o: QueryDirOptions) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(33);
        try b.u8_(o.class);
        try b.u8_(o.flags);
        try b.u32_(0); // FileIndex
        try fid.put(&b);
        try b.u16_(hdr + 32);
        const len_pos = b.len();
        try b.u16_(0);
        try b.u32_(o.out_len);
        const n = try b.utf16(o.pattern);
        b.set16(len_pos, @intCast(n));
        if (n == 0) try b.u8_(0);
        return c.fileCall(.query_directory, tree, o.out_len, null, b.items());
    }

    pub fn queryInfo(c: *Client, tree: u32, fid: FileId, class: u8, o: QueryInfoOptions) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(41);
        try b.u8_(o.info_type);
        try b.u8_(class);
        try b.u32_(o.out_len);
        try b.u16_(0); // InputBufferOffset
        try b.u16_(0);
        try b.u32_(0); // InputBufferLength
        try b.u32_(o.additional);
        try b.u32_(0); // Flags
        try fid.put(&b);
        try b.u8_(0); // Buffer
        return c.fileCall(.query_info, tree, o.out_len, null, b.items());
    }

    /// LOCK with `locks` as given.
    pub fn lock(c: *Client, tree: u32, fid: FileId, locks: []const LockElement) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(48);
        try b.u16_(@intCast(locks.len));
        try b.u32_(0); // LockSequenceNumber and LockSequenceIndex
        try fid.put(&b);
        for (locks) |l| {
            try b.u64_(l.off);
            try b.u64_(l.len);
            try b.u32_(l.flags);
            try b.u32_(0);
        }
        // The structure ends in one element even when the count is zero.
        if (locks.len == 0) try b.zeros(24);
        return c.fileCall(.lock, tree, 0, null, b.items());
    }

    /// SET_INFO of a file information class.
    pub fn setInfo(c: *Client, tree: u32, fid: FileId, class: u8, data: []const u8) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(33);
        try b.u8_(proto.InfoType.file);
        try b.u8_(class);
        try b.u32_(@intCast(data.len));
        try b.u16_(hdr + 32);
        try b.u16_(0);
        try b.u32_(0); // AdditionalInformation
        try fid.put(&b);
        try b.bytes(data);
        return c.fileCall(.set_info, tree, data.len, null, b.items());
    }

    /// CHANGE_NOTIFY on directory `fid`; the reply is usually the interim
    /// STATUS_PENDING one (wait for the final with `final`).
    pub fn changeNotify(c: *Client, tree: u32, fid: FileId, o: NotifyOptions) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(32);
        try b.u16_(@intFromBool(o.watch_tree));
        try b.u32_(o.out_len);
        try fid.put(&b);
        try b.u32_(o.filter);
        try b.u32_(0);
        return c.fileCall(.change_notify, tree, o.out_len, null, b.items());
    }

    /// IOCTL of FSCTL `code` with `input`, accepting `max_out` bytes.
    pub fn ioctl(c: *Client, tree: u32, fid: FileId, code: u32, input: []const u8, max_out: u32) !Reply {
        var b = Msg.init(c.gpa);
        defer b.deinit();
        try b.u16_(57);
        try b.u16_(0);
        try b.u32_(code);
        try fid.put(&b);
        try b.u32_(if (input.len > 0) hdr + 56 else 0); // InputOffset
        try b.u32_(@intCast(input.len));
        try b.u32_(0); // MaxInputResponse
        try b.u32_(0); // OutputOffset
        try b.u32_(0); // OutputCount
        try b.u32_(max_out);
        try b.u32_(1); // Flags: SMB2_0_IOCTL_IS_FSCTL
        try b.u32_(0);
        try b.bytes(input);
        if (input.len == 0) try b.u8_(0);
        return c.fileCall(.ioctl, tree, @max(input.len, max_out), null, b.items());
    }

    // ------------------------------------------------------------ trace

    /// The recent frames as one line each, for a failure report.
    pub fn writeTrace(c: *Client, w: *Io.Writer) !void {
        for (c.trace.items) |t| {
            const b = t.bytes;
            if (b.len < hdr or !std.mem.eql(u8, b[0..4], &proto.protocol_id)) {
                try w.print("    {s} {d} bytes, not an SMB2 frame\n", .{ if (t.out) "->" else "<-", b.len });
                continue;
            }
            const cmd: proto.Command = @fromBackingInt(@intCast(get16(b, 12)));
            const st = get32(b, 8);
            try w.print("    {s} {s} id={d} credits={d} flags=0x{x} tree={d} session=0x{x}", .{
                if (t.out) "->" else "<-",
                @tagName(cmd),
                get64(b, 24),
                get16(b, 14),
                get32(b, 16),
                get32(b, 36),
                get64(b, 40),
            });
            if (!t.out) try w.print(" status=0x{x:0>8} {s}", .{ st, proto.Status.name(st) });
            try w.print(" ({d} bytes)\n", .{b.len});
        }
    }
};

// ---------------------------------------------------------------- file types

pub const ReadOptions = struct {
    min: u32 = 0,
    /// Null: what the length needs.
    charge: ?u16 = null,
};

pub const WriteOptions = struct {
    write_through: bool = false,
    /// Null: what the length needs.
    charge: ?u16 = null,
};

pub const QueryDirOptions = struct {
    class: u8 = proto.FileInfo.id_both_directory,
    flags: u8 = 0,
    pattern: []const u8 = "*",
    out_len: u32 = 64 * 1024,
};

/// The credit charge a payload of `size` bytes needs: one per 64 KiB
/// (MS-SMB2 3.1.5.2).
pub fn creditCharge(size: u64) u16 {
    return if (size == 0) 1 else @intCast((size - 1) / 65536 + 1);
}

pub const FileId = struct {
    persistent: u64,
    volatile_: u64,

    /// All ones: "the file of the previous related request".
    pub const none: FileId = .{ .persistent = std.math.maxInt(u64), .volatile_ = std.math.maxInt(u64) };

    fn put(f: FileId, m: *Msg) !void {
        try m.u64_(f.persistent);
        try m.u64_(f.volatile_);
    }
};

/// A CREATE request's parameters; the defaults open or create a file for
/// reading and writing, sharing everything.
pub const OpenOptions = struct {
    access: u32 = proto.Access.file_generic_read | proto.Access.file_generic_write | proto.Access.delete,
    attributes: u32 = 0,
    share: u32 = proto.ShareAccess.read | proto.ShareAccess.write | proto.ShareAccess.delete,
    disposition: u32 = proto.Disposition.open_if,
    options: u32 = 0,
    /// Ask for a lease, with OplockLevel LEASE.
    lease: ?LeaseRequest = null,
};

pub const LeaseRequest = struct {
    key: [16]u8,
    state: u32 = proto.LeaseState.read_caching,
    v2: bool = true,
    epoch: u16 = 0,
    /// RequestedOplockLevel; anything but LEASE leaves the context ignored.
    oplock_level: u8 = proto.OplockLevel.lease,
};

/// The lease a CREATE response grants: its OplockLevel and `RqLs`
/// context (MS-SMB2 2.2.14.2.10, 2.2.14.2.11).
pub const Lease = struct {
    oplock: u8,
    /// Null without a lease context.
    state: ?u32,
    key: [16]u8,
    /// A V2 context's.
    epoch: ?u16,

    pub fn parse(r: Reply) ?Lease {
        const b = r.body();
        if (b.len < 88) return null;
        var l: Lease = .{ .oplock = b[2], .state = null, .key = @splat(0), .epoch = null };
        var off: usize = get32(b, 80);
        const total = get32(b, 84);
        if (total == 0) return l;
        const end = off + total;
        while (true) {
            const c = r.at(off, 16) orelse return null;
            const name = r.at(off + get16(c, 4), get16(c, 6)) orelse return null;
            const data = r.at(off + get16(c, 10), get32(c, 12)) orelse return null;
            if (std.mem.eql(u8, name, "RqLs") and data.len >= 32) {
                l.key = data[0..16].*;
                l.state = get32(data, 16);
                if (data.len >= 52) l.epoch = get16(data, 48);
            }
            const next = get32(c, 0);
            if (next == 0 or off + next >= end) return l;
            off += next;
        }
    }
};

pub const QueryInfoOptions = struct {
    info_type: u8 = proto.InfoType.file,
    out_len: u32 = 64 * 1024,
    /// AdditionalInformation: which parts of a security descriptor.
    additional: u32 = 0,
};

pub const NotifyOptions = struct {
    watch_tree: bool = false,
    out_len: u32 = 4096,
    /// FILE_NOTIFY_CHANGE_FILE_NAME, _DIR_NAME, _ATTRIBUTES, _SIZE, and
    /// _LAST_WRITE.
    filter: u32 = 0x1F,
};

pub const CancelOptions = struct {
    /// Sign the CANCEL (when the client has a signing key).
    sign: bool = true,
    /// Null: the client's session.
    session_id: ?u64 = null,
};

/// One SMB2_LOCK_ELEMENT (MS-SMB2 2.2.26.1).
pub const LockElement = struct {
    off: u64,
    len: u64,
    flags: u32,
};

/// One SRV_COPYCHUNK (MS-SMB2 2.2.31.1.1).
pub const Chunk = struct {
    src: u64,
    dst: u64,
    len: u32,
};

/// SRV_COPYCHUNK_COPY (MS-SMB2 2.2.31.1) of `chunks` from the open whose
/// resume key is `key`.
pub fn copyChunkInput(gpa: Allocator, key: []const u8, chunks: []const Chunk) ![]u8 {
    var m = Msg.init(gpa);
    errdefer m.deinit();
    try m.bytes(key[0..24]);
    try m.u32_(@intCast(chunks.len));
    try m.u32_(0);
    for (chunks) |k| {
        try m.u64_(k.src);
        try m.u64_(k.dst);
        try m.u32_(k.len);
        try m.u32_(0);
    }
    return m.toOwned();
}

/// The output of an IOCTL response (null if it lies outside the frame).
pub fn ioctlOutput(r: Reply) ?[]const u8 {
    const b = r.body();
    if (b.len < 48) return null;
    return r.at(get32(b, 32), get32(b, 36));
}

/// The data of a QUERY_INFO response (null if it lies outside the frame).
pub fn infoData(r: Reply) ?[]const u8 {
    const b = r.body();
    if (b.len < 8) return null;
    return r.at(get16(b, 2), get32(b, 4));
}

/// FILE_RENAME_INFORMATION_TYPE_2 (MS-FSCC 2.4.42.2) for `name`.
pub fn renameInfo(gpa: Allocator, replace: bool, root_dir: u64, name: []const u8) ![]u8 {
    var m = Msg.init(gpa);
    errdefer m.deinit();
    try m.u8_(@intFromBool(replace));
    try m.zeros(7);
    try m.u64_(root_dir);
    try m.u32_(0); // FileNameLength
    const n = try m.utf16(name);
    m.set32(16, @intCast(n));
    if (m.len() < 24) try m.zeros(24 - m.len());
    return m.toOwned();
}

/// The fixed fields of a CREATE response (MS-SMB2 2.2.14).
pub const Created = struct {
    action: u32,
    alloc: u64,
    eof: u64,
    attributes: u32,
    fid: FileId,

    pub fn parse(r: Reply) ?Created {
        const b = r.body();
        if (b.len < 88) return null;
        return .{
            .action = get32(b, 4),
            .alloc = get64(b, 40),
            .eof = get64(b, 48),
            .attributes = get32(b, 56),
            .fid = .{ .persistent = get64(b, 64), .volatile_ = get64(b, 72) },
        };
    }
};

/// One QUERY_DIRECTORY entry: the fields every class but
/// FileNamesInformation shares (MS-FSCC 2.4).
pub const DirEntry = struct {
    name: []u8,
    eof: u64 = 0,
    attributes: u32 = 0,
};

/// Where a class's file name starts in each entry; null for classes this
/// client doesn't decode.
pub fn dirNameOffset(class: u8) ?usize {
    return switch (class) {
        proto.FileInfo.directory => 64,
        proto.FileInfo.full_directory => 68,
        proto.FileInfo.both_directory => 94,
        proto.FileInfo.id_both_directory => 104,
        proto.FileInfo.id_full_directory => 80,
        proto.FileInfo.names => 12,
        else => null,
    };
}

pub const DirError = error{ BadDirEntry, OutOfMemory };

/// The entries of a QUERY_DIRECTORY response, appended to `list` with names
/// in UTF-8 allocated from `gpa`. Each entry must start 8-byte aligned and
/// lie inside the buffer.
pub fn parseDir(gpa: Allocator, r: Reply, class: u8, list: *std.ArrayList(DirEntry)) DirError!void {
    const b = r.body();
    if (b.len < 8) return error.BadDirEntry;
    const buf = r.at(get16(b, 2), get32(b, 4)) orelse return error.BadDirEntry;
    const name_off = dirNameOffset(class) orelse return error.BadDirEntry;
    const len_off: usize = if (class == proto.FileInfo.names) 8 else 60;
    var pos: usize = 0;
    while (true) {
        if (pos % 8 != 0 or pos + name_off > buf.len) return error.BadDirEntry;
        const e = buf[pos..];
        const n = get32(e, len_off);
        if (n % 2 != 0 or n > e.len - name_off) return error.BadDirEntry;
        const units = try gpa.alloc(u16, n / 2);
        defer gpa.free(units);
        for (units, 0..) |*u, i| u.* = get16(e, name_off + 2 * i);
        const name = std.unicode.utf16LeToUtf8Alloc(gpa, units) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BadDirEntry,
        };
        errdefer gpa.free(name);
        var d: DirEntry = .{ .name = name };
        if (class != proto.FileInfo.names) {
            d.eof = get64(e, 40);
            d.attributes = get32(e, 56);
        }
        try list.append(gpa, d);
        const next = get32(e, 0);
        if (next == 0) return;
        if (next < name_off or next > e.len) return error.BadDirEntry;
        pos += next;
    }
}

/// The body of a TREE_CONNECT request for `path`.
pub fn treeConnectBody(gpa: Allocator, path: []const u8) ![]u8 {
    var b = Msg.init(gpa);
    errdefer b.deinit();
    try b.u16_(9);
    try b.u16_(0); // Flags
    try b.u16_(hdr + 8);
    const len_pos = b.len();
    try b.u16_(0);
    const n = try b.utf16(path);
    b.set16(len_pos, @intCast(n));
    return b.toOwned();
}

// ---------------------------------------------------------------- contexts

fn putContext(out: *Msg, ctx_type: u16, data: []const u8) !void {
    try out.alignTo(8);
    try out.u16_(ctx_type);
    try out.u16_(@intCast(data.len));
    try out.u32_(0);
    try out.bytes(data);
}

// ---------------------------------------------------------------- SPNEGO and NTLM

/// DER of the mechanism list: SEQUENCE { NTLMSSP }.
const mech_types = [_]u8{ 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a };
const oid_spnego = [_]u8{ 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02 };

const ntlm_flags: u32 = 0x00000001 | // unicode
    0x00000004 | // request target
    0x00000010 | // sign
    0x00000200 | // ntlm
    0x00008000 | // always sign
    0x00080000 | // extended session security
    0x20000000 | // 128-bit
    0x40000000; // key exchange

fn der(m: *Msg, tag: u8, content: []const u8) !void {
    try m.u8_(tag);
    if (content.len < 0x80) {
        try m.u8_(@intCast(content.len));
    } else if (content.len < 0x10000) {
        try m.u8_(0x82);
        try m.u8_(@intCast(content.len >> 8));
        try m.u8_(@intCast(content.len & 0xff));
    } else return error.TokenTooLong;
    try m.bytes(content);
}

fn wrap(gpa: Allocator, tag: u8, content: []const u8) ![]u8 {
    var m = Msg.init(gpa);
    errdefer m.deinit();
    try der(&m, tag, content);
    return m.toOwned();
}

/// NegTokenInit offering NTLMSSP with `token` as the optimistic mechToken.
fn negTokenInit(gpa: Allocator, token: []const u8) ![]u8 {
    const octets = try wrap(gpa, 0x04, token);
    defer gpa.free(octets);
    const a0 = try wrap(gpa, 0xa0, &mech_types);
    defer gpa.free(a0);
    const a2 = try wrap(gpa, 0xa2, octets);
    defer gpa.free(a2);
    const parts = try std.mem.concat(gpa, u8, &.{ a0, a2 });
    defer gpa.free(parts);
    const seq = try wrap(gpa, 0x30, parts);
    defer gpa.free(seq);
    const init_ = try wrap(gpa, 0xa0, seq);
    defer gpa.free(init_);
    const all = try std.mem.concat(gpa, u8, &.{ &oid_spnego, init_ });
    defer gpa.free(all);
    return wrap(gpa, 0x60, all);
}

/// NegTokenResp (accept-incomplete) carrying `token` and `mic`.
fn negTokenResp(gpa: Allocator, token: []const u8, mic: []const u8) ![]u8 {
    const state = try wrap(gpa, 0xa0, &.{ 0x0a, 0x01, 0x01 });
    defer gpa.free(state);
    const t_octets = try wrap(gpa, 0x04, token);
    defer gpa.free(t_octets);
    const t = try wrap(gpa, 0xa2, t_octets);
    defer gpa.free(t);
    const m_octets = try wrap(gpa, 0x04, mic);
    defer gpa.free(m_octets);
    const m = try wrap(gpa, 0xa3, m_octets);
    defer gpa.free(m);
    const all = try std.mem.concat(gpa, u8, &.{ state, t, m });
    defer gpa.free(all);
    const seq = try wrap(gpa, 0x30, all);
    defer gpa.free(seq);
    return wrap(gpa, 0xa1, seq);
}

/// The NTLM signature of `msg` with sequence number 0 (MS-NLMP 3.4.4.2),
/// client to server: the SPNEGO mechListMIC.
fn ntlmMic(session_key: *const [16]u8, msg: []const u8) [16]u8 {
    var sign_key: [16]u8 = undefined;
    var seal_key: [16]u8 = undefined;
    var md = Md5.init(.{});
    md.update(session_key);
    md.update("session key to client-to-server signing key magic constant\x00");
    md.final(&sign_key);
    md = Md5.init(.{});
    md.update(session_key);
    md.update("session key to client-to-server sealing key magic constant\x00");
    md.final(&seal_key);
    var h = HmacMd5.init(&sign_key);
    h.update(&.{ 0, 0, 0, 0 });
    h.update(msg);
    var full: [16]u8 = undefined;
    h.final(&full);
    var out: [16]u8 = @splat(0);
    out[0] = 1;
    @memcpy(out[4..12], full[0..8]);
    var rc = crypto.Rc4.init(&seal_key);
    rc.apply(out[4..12]);
    return out;
}

test "DER lengths" {
    var m = Msg.init(std.testing.allocator);
    defer m.deinit();
    try der(&m, 0x04, "abc");
    try std.testing.expectEqualSlices(u8, &.{ 0x04, 3, 'a', 'b', 'c' }, m.items());
    const big = try std.testing.allocator.alloc(u8, 300);
    defer std.testing.allocator.free(big);
    m.list.clearRetainingCapacity();
    try der(&m, 0x04, big);
    try std.testing.expectEqualSlices(u8, &.{ 0x04, 0x82, 0x01, 0x2c }, m.items()[0..4]);
}

test "parseDir follows NextEntryOffset and refuses misaligned entries" {
    const gpa = std.testing.allocator;
    var m = Msg.init(gpa);
    defer m.deinit();
    try m.zeros(hdr);
    try m.u16_(9);
    try m.u16_(hdr + 8);
    try m.u32_(0); // OutputBufferLength (set below)
    const base = m.len();
    // FileNamesInformation: "ab", then "c" 16 bytes on.
    try m.u32_(16);
    try m.u32_(0);
    try m.u32_(4);
    _ = try m.utf16("ab");
    try m.u32_(0);
    try m.u32_(0);
    try m.u32_(2);
    _ = try m.utf16("c");
    m.set32(hdr + 4, @intCast(m.len() - base));
    const r: Reply = .{ .gpa = gpa, .raw = m.items() };

    var list: std.ArrayList(DirEntry) = .empty;
    defer {
        for (list.items) |e| gpa.free(e.name);
        list.deinit(gpa);
    }
    try parseDir(gpa, r, proto.FileInfo.names, &list);
    try std.testing.expectEqual(@as(usize, 2), list.items.len);
    try std.testing.expectEqualStrings("ab", list.items[0].name);
    try std.testing.expectEqualStrings("c", list.items[1].name);

    m.set32(base, 14);
    try std.testing.expectError(error.BadDirEntry, parseDir(gpa, r, proto.FileInfo.names, &list));
}

test "creditCharge counts 64 KiB units" {
    try std.testing.expectEqual(@as(u16, 1), creditCharge(0));
    try std.testing.expectEqual(@as(u16, 1), creditCharge(65536));
    try std.testing.expectEqual(@as(u16, 2), creditCharge(65537));
}

test "NegTokenInit starts with the SPNEGO OID" {
    const t = try negTokenInit(std.testing.allocator, "NTLMSSP\x00");
    defer std.testing.allocator.free(t);
    try std.testing.expectEqual(@as(u8, 0x60), t[0]);
    try std.testing.expect(std.mem.indexOf(u8, t, &oid_spnego) != null);
}
