//! One SMB2/3 client connection: framing, compounding, signing/encryption,
//! NEGOTIATE, SESSION_SETUP, TREE_CONNECT and request dispatch.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;

const proto = @import("proto.zig");
const Status = proto.Status;
const Command = proto.Command;
const wire = @import("../shared/wire.zig");
const Buf = wire.Buf;
const crypto = @import("../shared/crypto.zig");
const timed = @import("../shared/timed.zig");
const secret = @import("../shared/secret.zig");
const TimedReader = timed.Reader;
const TimedWriter = timed.Writer;
const ntlm = @import("auth/ntlm.zig");
const files = @import("files.zig");
const handshake = @import("handshake.zig");
const rpc = @import("rpc.zig");
const vfs = @import("vfs.zig");
const state = @import("server.zig");
const Server = state.Server;
const TestHost = @import("host.zig").TestHost;

pub const max_io_size: u32 = 4 * 1024 * 1024;
const max_frame: usize = max_io_size + 64 * 1024;
/// A compound's responses go out in one frame of at most 16 MiB, so once
/// they reach this, the rest of the chain fails rather than buffering more.
const max_chain_reply: usize = 0xFFFFFF - transform_size - max_frame;
pub const transform_size = 52;
/// Pending CHANGE_NOTIFYs a connection may hold; Explorer and Finder keep
/// one per open window.
const max_notifies = 1024;
/// Lease breaks a connection may have waiting to be sent (`Conn.breaks`).
/// Each needs a read lease granted since the last, by a CREATE whose reply
/// shares the socket the breaks wait on, so a client that stops reading
/// soon stops getting leases; this caps what it gets meanwhile.
const max_breaks = 1024;
/// Server-side copy bytes one frame's requests may ask for: one copy
/// request's most (`files.max_copy_total`). A copy chunk's credit charge
/// counts only its IOCTL's sizes (MS-SMB2 3.3.5.2.5), as clients set it,
/// so a frame of small copy requests could otherwise move gigabytes.
const max_frame_copy: u64 = files.max_copy_total;
/// A reply buffer that grew past this is freed once its frame is answered,
/// so a client that read much once and then idles holds no more.
const max_kept_reply = 64 * 1024;

/// The ciphers zsmbd seals with, by their NEGOTIATE IDs.
pub const Cipher = enum(u16) {
    aes128_ccm = proto.Cipher.aes128_ccm,
    aes128_gcm = proto.Cipher.aes128_gcm,
};

/// What NEGOTIATE settled, kept by the connection.
pub const Negotiated = struct {
    dialect: Dialect = .none,
    /// Null when the client offered no cipher the server supports.
    cipher: ?Cipher = null,
    /// What the NEGOTIATE response promised, whatever later reloads say.
    signing_required: bool = false,
    sign_alg: SignAlg = .cmac,
    /// SHA-512 over the NEGOTIATE request and response; each session
    /// continues it through SESSION_SETUP.
    preauth: [64]u8 = @splat(0),

    pub const Dialect = enum {
        /// Before NEGOTIATE.
        none,
        /// After an SMB1 upgrade, until the SMB2 NEGOTIATE.
        wildcard,
        smb311,
    };
};

/// The signing algorithm NEGOTIATE settled (MS-SMB2 2.2.3.1.7): AES-CMAC,
/// unless the client listed AES-GMAC before it.
pub const SignAlg = enum { cmac, gmac };

/// A signing key and its algorithm.
pub const SignKey = struct { key: [16]u8, alg: SignAlg };

/// The key that signs a response, and whether it signs one whose request
/// wasn't signed.
pub const Signer = struct { key: SignKey, always: bool };

/// How a message sent on its own goes out: plain, signed with a key, or
/// sealed with one.
pub const Protection = union(enum) {
    none,
    sign: SignKey,
    seal: [16]u8,
};

pub const Session = struct {
    id: u64,
    state: enum { in_progress, valid } = .in_progress,
    auth: ?ntlm.Server = null,
    mech_types: []u8 = &.{},
    user: []u8 = &.{},
    anonymous: bool = false,
    /// What plain (unencrypted) requests need: a valid signature (`sign`),
    /// or nothing at all, since they are refused (`seal`, after the same
    /// signature check).
    protect: enum { none, sign, seal } = .none,
    signing_key: [16]u8 = @splat(0),
    /// The connection's signing algorithm, when the key was made.
    sign_alg: SignAlg = .cmac,
    dec_key: [16]u8 = @splat(0),
    enc_key: [16]u8 = @splat(0),
    preauth: [64]u8 = @splat(0),
    trees: std.AutoHashMapUnmanaged(u32, *Tree) = .empty,
    next_tree_id: u32 = 1,

    pub fn signKey(s: *const Session) SignKey {
        return .{ .key = s.signing_key, .alg = s.sign_alg };
    }

    pub fn hasKey(s: *const Session) bool {
        return s.state == .valid and !s.anonymous;
    }

    /// What signs the session's responses: its key, on every response when
    /// the session signs or seals, else on those to signed requests.
    pub fn signer(s: *const Session) ?Signer {
        if (!s.hasKey()) return null;
        return .{ .key = s.signKey(), .always = s.protect != .none };
    }

    /// How a response sent on its own (a CHANGE_NOTIFY completion) goes
    /// out; `sealed` says its request came encrypted.
    pub fn protection(s: *const Session, sealed: bool) Protection {
        if (sealed or s.protect == .seal) return .{ .seal = s.enc_key };
        if (s.protect == .sign) return .{ .sign = s.signKey() };
        return .none;
    }
};

pub const Tree = struct {
    id: u32,
    share: []u8,
    root: [:0]u8,
    /// The device of `root`; file IDs on other devices are hashed.
    dev: u64,
    /// A descriptor for `root`, held by the server for every tree reaching
    /// it (`Server.holdRoot`), which names resolve beneath; -1 for IPC$, or
    /// a tree made without one (tests), whose names walk `root` from `/`.
    root_fd: vfs.Fd = -1,
    ipc: bool,
    read_only: bool,

    pub fn maxAccess(t: *const Tree) u32 {
        return if (t.read_only or t.ipc) proto.Access.read_only_max else proto.Access.file_all;
    }
};

pub const OpenKind = enum { file, dir, pipe };

pub const Open = struct {
    volatile_id: u64,
    persistent_id: u64,
    conn: *Conn,
    session_id: u64,
    tree: *Tree,
    kind: OpenKind,
    fd: vfs.Fd = -1,
    node: ?*state.Node = null,
    /// Share-relative path using '/' separators ("" for the root).
    /// `rel_path`, `path`, and `link` are the open's own, and a rename on
    /// any connection may rewrite them (files.zig `moveOpens`): once the
    /// open is registered, read and write them under the server lock.
    rel_path: []u8,
    /// Host path of the file or directory, symlinks resolved, beneath the
    /// tree's root ("" for a pipe): what its metadata and notifies use.
    path: [:0]u8,
    /// When the open's own name is a symlink, the link's host path:
    /// deleting or renaming the open acts on the link (`namePath`).
    link: ?[:0]u8 = null,
    access: u32,
    share_access: u32,
    create_options: u32,
    delete_on_close: bool = false,
    position: u64 = 0,
    // Directory enumeration state.
    dir_names: ?[][]u8 = null,
    dir_pos: usize = 0,
    dir_pattern: []u8 = &.{},
    /// Whether any entry matched since the last restart.
    dir_any: bool = false,
    // Named pipe.
    pipe: ?*rpc.Pipe = null,
    /// Written, truncated, or overwritten through the handle, so its CLOSE
    /// notifies the directory.
    modified: bool = false,
    /// The lease key the CREATE asked a lease under: the open shares that
    /// lease (`state.Lease`, on its node) with the connection's other opens
    /// of the file under the same key. Under the server lock.
    lease_key: ?[16]u8 = null,

    /// The host path of the open's name, which a delete or rename removes:
    /// the link, when the name is one, else the file's path.
    pub fn namePath(o: *const Open) [:0]u8 {
        return o.link orelse o.path;
    }
};

/// A pending CHANGE_NOTIFY request; everything needed to send the completion
/// from any thread is copied here.
pub const Notify = struct {
    async_id: u64,
    msg_id: u64,
    session_id: u64,
    tree_id: u32,
    volatile_id: u64,
    dir_path: [:0]u8,
    watch_tree: bool,
    /// Copied from the session so another thread can sign or seal; so
    /// the lists that hold notifies wipe what they leave (`secret`), and
    /// each copy taken out is wiped once sent (`wipe`).
    protection: Protection,
    /// Queued by the frame being answered, whose interim response is not
    /// yet written; a completion meanwhile waits in `done`.
    held: bool = false,
    done: ?u32 = null,

    /// Wipes the key copy.
    pub fn wipe(n: *Notify) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&n.protection));
    }
};

/// A Lease Break Notification to send (MS-SMB2 2.2.23.2), from
/// `READ_CACHING` to none.
pub const LeaseBreak = struct {
    key: [16]u8,
    /// NewEpoch: the lease's epoch after the break, for a V2 lease; 0 for V1.
    epoch: u16,
};

/// The connection core that `state.zig` and `files.zig` rely on: identity,
/// reference counting, the open-handle table, pending CHANGE_NOTIFYs, and the
/// framed, signed or sealed write path. The request loop is `serve`;
/// NEGOTIATE, SESSION_SETUP, and TREE_CONNECT are in handshake.zig
/// (ARCHITECTURE.md 7.2).
pub const Conn = struct {
    gpa: Allocator,
    srv: *Server,
    id: u64,
    stream: net.Stream,
    connected_ms: i64 = 0,
    /// The client's address and port, as text, for the activity view.
    peer: [64]u8 = undefined,
    peer_len: u8 = 0,
    /// The client's host, for the failed-logon budget (`Server.logonWait`);
    /// null for a test's connection.
    host: ?state.HostKey = null,
    refs: std.atomic.Value(u32) = .init(1),
    closed: std.atomic.Value(bool) = .init(false),
    neg: Negotiated = .{},
    /// Protected by `Server.mutex`: the last NEGOTIATE promised not to
    /// require signing, so `setConfig` drops the connection when it starts
    /// requiring it (`Server.negotiateSigning`).
    signing_optional: bool = false,
    /// When the client must be established by, or be dropped
    /// (`Server.signin_timeout` after accept; null for no limit). Read-only
    /// once serving.
    signin_deadline: ?Io.Clock.Timestamp = null,
    /// The client has signed in or reached a guest share (`mayIdle`) at
    /// least once; set by the connection's own task.
    established: std.atomic.Value(bool) = .init(false),
    sessions: std.AutoHashMapUnmanaged(u64, *Session) = .empty,
    opens: files.Opens = .{},
    /// Serializes socket writes (this thread and notify completions).
    write_mutex: Io.Mutex = .init,
    /// A write failed, and was logged: the connection is being dropped,
    /// so later writes (pending notifies completed at stop) fail quietly.
    /// Under `write_mutex`.
    write_failed: bool = false,
    /// Protects `notifies`, `outbox`, `breaks`, `breaks_held`, `posting`,
    /// and `next_async`.
    notify_mutex: Io.Mutex = .init,
    notifies: std.ArrayList(Notify) = .empty,
    /// Completions another connection caused, oldest first, for this
    /// connection's own sender task (`drainOutbox`) to write, so a client
    /// that stops reading blocks only that task, not the one that changed
    /// the directory. Each has its status in `done`.
    outbox: std.ArrayList(Notify) = .empty,
    /// Lease breaks to send, oldest first, by the same sender task: another
    /// connection's (or this one's) request broke this connection's lease.
    /// At most `max_breaks`.
    breaks: std.ArrayList(LeaseBreak) = .empty,
    /// The frame being answered may grant a lease (`holdBreaks`), so
    /// `breaks` wait until its reply is written (`releaseHeld`): a client
    /// ignores a break for a lease it hasn't yet been granted (MS-SMB2
    /// 3.2.5.19.2), then trusts the grant.
    breaks_held: bool = false,
    /// A `drainOutbox` task is running (and holds a reference).
    posting: bool = false,
    next_async: u64 = 1,
    credits: Credits = .{},

    pub fn ref(c: *Conn) void {
        _ = c.refs.fetchAdd(1, .monotonic);
    }

    pub fn unref(c: *Conn) void {
        if (c.refs.fetchSub(1, .acq_rel) != 1) return;
        c.stream.close(c.srv.io);
        c.destroy();
    }

    /// Close the handles and forget the sessions and their trees.
    fn release(c: *Conn) void {
        files.closeEveryOpen(c);
        var it = c.sessions.valueIterator();
        while (it.next()) |s| freeSession(c.srv, c.gpa, s.*);
        c.sessions.deinit(c.gpa);
        c.sessions = .empty;
        // The activity view counts the table, under the lock, until the
        // connection leaves the server's list.
        c.srv.lock();
        defer c.srv.unlock();
        c.opens.map.deinit(c.gpa);
        c.opens.map = .empty;
    }

    /// Free the notify queues and the connection itself.
    fn destroy(c: *Conn) void {
        freeNotifies(c.gpa, &c.notifies);
        freeNotifies(c.gpa, &c.outbox);
        c.breaks.deinit(c.gpa);
        c.gpa.destroy(c);
    }

    /// Queue a CHANGE_NOTIFY that files.zig answered with STATUS_PENDING;
    /// returns its async ID for the interim response. Takes ownership of
    /// `n.dir_path`.
    pub fn queueNotify(c: *Conn, n: Notify) !u64 {
        c.notify_mutex.lockUncancelable(c.srv.io);
        defer c.notify_mutex.unlock(c.srv.io);
        // Every change scans them all, so a connection gets a bounded number.
        if (c.notifies.items.len >= max_notifies) return error.TooManyNotifies;
        var q = n;
        q.async_id = c.next_async;
        q.held = true;
        defer q.wipe();
        try secret.append(Notify, c.gpa, &c.notifies, q);
        c.next_async += 1;
        return q.async_id;
    }

    /// Complete pending notifies on `dir_path` (or above it, for watch-tree
    /// requests). Called from any thread: `origin` made the change, and
    /// only its own completions are written on its thread.
    pub fn completeNotifies(c: *Conn, dir_path: []const u8, origin: *Conn) void {
        if (c.closed.load(.acquire)) return;
        if (origin == c) return c.finishNotifies(.{ .path = dir_path }, Status.notify_enum_dir);
        var done: std.ArrayList(Notify) = .empty;
        // `post` takes the paths; this frees and wipes the list.
        defer secret.deinit(Notify, c.gpa, &done);
        c.takeNotifies(.{ .path = dir_path }, Status.notify_enum_dir, &done);
        c.post(done.items);
    }

    /// Queue `done` for this connection's sender task, starting it if none
    /// runs. Takes ownership of each `dir_path`.
    fn post(c: *Conn, done: []const Notify) void {
        if (done.len == 0) return;
        const start = blk: {
            c.notify_mutex.lockUncancelable(c.srv.io);
            defer c.notify_mutex.unlock(c.srv.io);
            secret.appendSlice(Notify, c.gpa, &c.outbox, done) catch {
                for (done) |n| c.gpa.free(n.dir_path);
                return;
            };
            break :blk c.claimSender();
        };
        if (start) c.startSender();
    }

    /// Queue a lease break for the sender task, from any thread. When it
    /// can't be queued (no memory, or `max_breaks` waiting), the connection
    /// is shut down instead, so the client can't go on reading from a cache
    /// it was never told is stale.
    pub fn postBreak(c: *Conn, b: LeaseBreak) void {
        const start = blk: {
            c.notify_mutex.lockUncancelable(c.srv.io);
            defer c.notify_mutex.unlock(c.srv.io);
            const queued = if (c.breaks.items.len < max_breaks) c.breaks.append(c.gpa, b) else error.TooManyBreaks;
            queued catch |e| {
                c.srv.log(c.id, .smb, "dropped: a lease break couldn't be queued: {s}", .{@errorName(e)});
                c.stream.shutdown(c.srv.io, .both) catch {};
                return;
            };
            break :blk c.claimSender();
        };
        if (start) c.startSender();
    }

    /// From the connection's own task, before it grants a lease: hold
    /// breaks until the frame's reply is written.
    pub fn holdBreaks(c: *Conn) void {
        c.notify_mutex.lockUncancelable(c.srv.io);
        defer c.notify_mutex.unlock(c.srv.io);
        c.breaks_held = true;
    }

    /// Under `notify_mutex`: whether the caller is to start the sender
    /// task, none running.
    fn claimSender(c: *Conn) bool {
        const running = c.posting;
        c.posting = true;
        return !running;
    }

    fn startSender(c: *Conn) void {
        c.ref();
        // Spawned under the server lock, like a connection, so a `stop`
        // waits for it; once stopping, the socket is shut, and writing here
        // fails at once.
        c.srv.lock();
        const stopping = c.srv.stopping;
        const spawned = !stopping and if (c.srv.group.concurrent(c.srv.io, drainOutbox, .{c})) |_| true else |_| false;
        c.srv.unlock();
        if (spawned) return;
        // Sent from the changing client's task instead, which a watcher
        // that stops reading then holds up to `Server.io_timeout`.
        if (!stopping) c.srv.logAt(.warn, c.id, .smb, "no task for notify completions; sending them from another client's", .{});
        drainOutbox(c);
    }

    fn drainOutbox(c: *Conn) void {
        defer c.unref();
        while (true) {
            const next: union(enum) { lease: LeaseBreak, notify: Notify } = blk: {
                c.notify_mutex.lockUncancelable(c.srv.io);
                defer c.notify_mutex.unlock(c.srv.io);
                if (c.breaks.items.len > 0 and !c.breaks_held) break :blk .{ .lease = c.breaks.orderedRemove(0) };
                if (c.outbox.items.len == 0) {
                    c.posting = false;
                    return;
                }
                break :blk .{ .notify = secret.orderedRemove(Notify, &c.outbox, 0) };
            };
            switch (next) {
                .lease => |b| c.sendBreak(b) catch {},
                .notify => |n| {
                    var x = n;
                    defer {
                        c.gpa.free(x.dir_path);
                        x.wipe();
                    }
                    c.sendAsync(x) catch {};
                },
            }
        }
    }

    /// Send a Lease Break Notification (MS-SMB2 3.3.4.7): no session or
    /// tree, unsigned, and, from `READ_CACHING` alone, needing no
    /// acknowledgment. Not sealed either, as Samba's aren't: MS-SMB2
    /// 3.3.4.1.4 seals responses, and this is none, nor has it a session
    /// (docs/reference.md, Protocol, Limit).
    fn sendBreak(c: *Conn, lb: LeaseBreak) !void {
        var b: [hdr + 44]u8 = @splat(0);
        @memcpy(b[0..4], &proto.protocol_id);
        wire.put16(&b, 4, hdr); // StructureSize
        wire.put16(&b, 12, @backingInt(Command.oplock_break));
        wire.put32(&b, 16, proto.Flags.server_to_redir);
        wire.put64(&b, 24, std.math.maxInt(u64)); // MessageId
        const body = b[hdr..];
        wire.put16(body, 0, 44); // StructureSize
        wire.put16(body, 2, lb.epoch); // NewEpoch
        // Flags 0: no acknowledgment required.
        @memcpy(body[8..24], &lb.key);
        wire.put32(body, 24, proto.LeaseState.read_caching); // CurrentLeaseState
        // NewLeaseState, BreakReason, AccessMaskHint, ShareMaskHint: 0.
        try c.writeFrame(&b, null);
    }

    /// Point pending notifies on the directory opens `ids` (whatever
    /// spelling they were queued under) at `new`. Called from any thread;
    /// one whose new path can't be allocated keeps the old.
    pub fn renameNotifies(c: *Conn, ids: []const u64, new: []const u8) void {
        c.notify_mutex.lockUncancelable(c.srv.io);
        defer c.notify_mutex.unlock(c.srv.io);
        for (c.notifies.items) |*n| {
            if (std.mem.indexOfScalar(u64, ids, n.volatile_id) == null) continue;
            const moved = c.gpa.dupeSentinel(u8, new, 0) catch continue;
            c.gpa.free(n.dir_path);
            n.dir_path = moved;
        }
    }

    /// Complete the notifies on a closed handle with STATUS_NOTIFY_CLEANUP.
    pub fn cleanupNotifies(c: *Conn, volatile_id: u64) void {
        c.finishNotifies(.{ .handle = volatile_id }, Status.notify_cleanup);
    }

    const Match = union(enum) {
        path: []const u8,
        handle: u64,
        /// One that arrived plain can't end a notify that was requested
        /// sealed (whatever session it names).
        cancel: struct { id: CancelId, sealed: bool },
    };

    /// What a CANCEL names its target by: the async ID of a request gone
    /// async, else the message ID of one still synchronous.
    pub const CancelId = union(enum) {
        async_id: u64,
        msg_id: u64,

        fn names(id: CancelId, n: *const Notify) bool {
            return switch (id) {
                .async_id => |a| n.async_id == a,
                .msg_id => |m| n.msg_id == m,
            };
        }
    };

    /// Complete the matching notifies from this connection's own thread.
    fn finishNotifies(c: *Conn, m: Match, status: u32) void {
        var done: std.ArrayList(Notify) = .empty;
        defer freeNotifies(c.gpa, &done);
        c.takeNotifies(m, status, &done);
        for (done.items) |n| c.sendAsync(n) catch {};
    }

    /// Remove the matching notifies into `done`, with `status` in `done`;
    /// those held for their interim response are marked and stay.
    fn takeNotifies(c: *Conn, m: Match, status: u32, done: *std.ArrayList(Notify)) void {
        c.notify_mutex.lockUncancelable(c.srv.io);
        defer c.notify_mutex.unlock(c.srv.io);
        var i: usize = 0;
        while (i < c.notifies.items.len) {
            const n = &c.notifies.items[i];
            const hit = n.done == null and switch (m) {
                .handle => |v| n.volatile_id == v,
                .cancel => |k| k.id.names(n) and (k.sealed or n.protection != .seal),
                // Any spelling of the directory: at worst a watcher of
                // another directory, on a case-sensitive file system,
                // re-lists for nothing.
                .path => |p| vfs.eqlFold(n.dir_path, p) or (n.watch_tree and vfs.underFold(p, n.dir_path)),
            };
            if (hit and n.held) {
                n.done = status;
                i += 1;
            } else if (hit) {
                var x = n.*;
                defer x.wipe();
                x.done = status;
                secret.append(Notify, c.gpa, done, x) catch break;
                _ = secret.swapRemove(Notify, &c.notifies, i);
            } else i += 1;
        }
    }

    /// The frame's responses, interim ones included, are written: send the
    /// completions that came meanwhile, so none overtakes its interim, and
    /// start the sender for the lease breaks held meanwhile.
    pub fn releaseHeld(c: *Conn) void {
        var done: std.ArrayList(Notify) = .empty;
        defer freeNotifies(c.gpa, &done);
        const start = blk: {
            c.notify_mutex.lockUncancelable(c.srv.io);
            defer c.notify_mutex.unlock(c.srv.io);
            const held = c.breaks_held;
            c.breaks_held = false;
            var i: usize = 0;
            while (i < c.notifies.items.len) {
                const n = &c.notifies.items[i];
                n.held = false;
                if (n.done != null) {
                    secret.append(Notify, c.gpa, &done, n.*) catch {
                        i += 1;
                        continue;
                    };
                    _ = secret.swapRemove(Notify, &c.notifies, i);
                } else i += 1;
            }
            break :blk held and c.breaks.items.len > 0 and c.claimSender();
        };
        for (done.items) |n| c.sendAsync(n) catch {};
        if (start) c.startSender();
    }

    /// Send the final response of an asynchronous CHANGE_NOTIFY, with the
    /// status in its `done`.
    fn sendAsync(c: *Conn, n: Notify) !void {
        var b = Buf.init(c.gpa);
        defer b.deinit();
        try b.bytes(&proto.protocol_id);
        try b.u16_(64); // StructureSize
        try b.u16_(0); // CreditCharge
        try b.u32_(n.done.?);
        try b.u16_(@backingInt(Command.change_notify));
        try b.u16_(0); // CreditResponse: credits were granted with the interim
        try b.u32_(proto.Flags.server_to_redir | proto.Flags.async_command);
        try b.u32_(0); // NextCommand
        try b.u64_(n.msg_id);
        try b.u64_(n.async_id);
        try b.u64_(n.session_id);
        try b.zeros(16); // Signature
        try files.notifyBody(&b);
        switch (n.protection) {
            .none => try c.writeFrame(b.items(), null),
            .sign => |k| {
                signMessage(b.items(), k);
                try c.writeFrame(b.items(), null);
            },
            .seal => |key| try c.writeFrame(b.items(), .{ .session_id = n.session_id, .key = key }),
        }
    }

    /// When a frame of `len` bytes (its length field included) begun at
    /// `start` (on `Server.io_timeout`'s clock) must be whole, read or
    /// written: `Server.io_timeout` later, plus its size at
    /// `Server.frame_rate`; or, until the client is established, the
    /// sign-in deadline if that comes first. One deadline for the whole
    /// frame, so a peer trickling bytes can't keep it going.
    fn frameDeadline(c: *const Conn, start: Io.Clock.Timestamp, len: usize) Io.Clock.Timestamp {
        const io = c.srv.io;
        const rate: u128 = @max(c.srv.frame_rate, 1);
        const ns: u128 = @as(u128, len) * std.time.ns_per_s / rate;
        const transfer: Io.Clock.Duration = .{ .raw = .fromNanoseconds(@intCast(ns)), .clock = start.clock };
        const own = start.addDuration(c.srv.io_timeout).addDuration(transfer);
        const pending = c.pendingDeadline() orelse return own;
        const by = pending.toClock(io, own.clock);
        return if (by.compare(.lt, own)) by else own;
    }

    /// The sign-in deadline, while the client is not yet established.
    pub fn pendingDeadline(c: *const Conn) ?Io.Clock.Timestamp {
        if (c.established.load(.acquire)) return null;
        return c.signin_deadline;
    }

    /// Seal `msg` (one message or a whole compound chain, already signed)
    /// when `sealing` is set, frame it, and write it to the socket.
    pub fn writeFrame(c: *Conn, msg: []const u8, sealing: ?Seal) !void {
        const io = c.srv.io;
        var frame: [4]u8 = undefined;
        var th: [transform_size]u8 = undefined;
        var sealed: []u8 = &.{};
        defer c.gpa.free(sealed);
        var body: []const u8 = msg;
        if (sealing) |s| {
            sealed = try c.gpa.alloc(u8, msg.len);
            seal(io, c.neg.cipher.?, s.key, s.session_id, msg, &th, sealed);
            body = sealed;
        }
        const total = body.len + (if (sealing != null) th.len else 0);
        if (total > 0xFFFFFF) return error.MessageTooLarge;
        std.mem.writeInt(u32, &frame, @intCast(total), .big);
        c.write_mutex.lockUncancelable(io);
        defer c.write_mutex.unlock(io);
        const by = c.frameDeadline(.now(io, c.srv.io_timeout.clock), total + 4);
        var wbuf: [4096]u8 = undefined;
        var w: TimedWriter = .init(c.stream, io, &wbuf, .{ .deadline = by });
        // A client that won't take the whole frame in time is dropped: its
        // socket is shut down (by the writer's watchdog, for a large one),
        // which ends its own task's read.
        const head: []const u8 = if (sealing != null) &th else &.{};
        if (c.write_failed) return error.WriteFailed;
        sendAll(&w.interface, &.{ &frame, head, body }) catch |e| {
            c.stream.shutdown(io, .both) catch {};
            // Logged here, once per connection, with its cause, for replies
            // and notify completions alike; `serve` doesn't log it again.
            c.write_failed = true;
            const cause = w.err orelse e;
            if (cause == error.Timeout)
                c.srv.log(c.id, .smb, "dropped: a write timed out", .{})
            else
                c.srv.log(c.id, .smb, "dropped while writing: {s}", .{@errorName(cause)});
            return e;
        };
        _ = c.srv.stats.bytes_out.fetchAdd(total + 4, .monotonic);
    }
};

fn sendAll(w: *Io.Writer, parts: []const []const u8) Io.Writer.Error!void {
    for (parts) |p| try w.writeAll(p);
    try w.flush();
}

/// Frees the notifies' paths and the list, wiping their keys.
fn freeNotifies(gpa: Allocator, list: *std.ArrayList(Notify)) void {
    for (list.items) |n| gpa.free(n.dir_path);
    secret.deinit(Notify, gpa, list);
}

/// Encrypt `msg` into `sealed` (the same length) and fill the transform
/// header `th`, with a fresh random nonce (MS-SMB2 3.1.4.3).
pub fn seal(io: Io, cipher: Cipher, key: [16]u8, session_id: u64, msg: []const u8, th: *[transform_size]u8, sealed: []u8) void {
    @memcpy(th[0..4], &proto.transform_id);
    @memset(th[20..36], 0);
    io.random(th[20..][0..switch (cipher) {
        .aes128_gcm => crypto.gcm_nonce_len,
        .aes128_ccm => crypto.ccm_nonce_len,
    }]);
    wire.put32(th, 36, @intCast(msg.len));
    wire.put16(th, 40, 0);
    wire.put16(th, 42, 1); // Encrypted
    wire.put64(th, 44, session_id);
    var tag: [16]u8 = undefined;
    switch (cipher) {
        .aes128_gcm => crypto.gcmEncrypt(sealed, &tag, msg, th[20..52], th[20..][0..crypto.gcm_nonce_len], key),
        .aes128_ccm => crypto.ccmEncrypt(sealed, &tag, msg, th[20..52], th[20..][0..crypto.ccm_nonce_len], key),
    }
    @memcpy(th[4..20], &tag);
}

/// Decrypt and authenticate the payload of a transform frame whose header
/// has been checked into `plain` (`frame.len - transform_size` bytes).
pub fn unseal(cipher: Cipher, key: [16]u8, frame: []const u8, plain: []u8) error{AuthenticationFailed}!void {
    const th = frame[0..transform_size];
    const tag = th[4..20].*;
    switch (cipher) {
        .aes128_gcm => try crypto.gcmDecrypt(plain, frame[transform_size..], tag, th[20..52], th[20..][0..crypto.gcm_nonce_len], key),
        .aes128_ccm => try crypto.ccmDecrypt(plain, frame[transform_size..], tag, th[20..52], th[20..][0..crypto.ccm_nonce_len], key),
    }
}

/// Sign one message in place and set the signed flag.
pub fn signMessage(msg: []u8, k: SignKey) void {
    wire.put32(msg, 16, wire.get32(msg, 16) | proto.Flags.signed);
    const sig = signature(k, msg);
    @memcpy(msg[48..64], &sig);
}

/// The signature of `msg` (one message of a chain, through its padding),
/// its Signature field taken as zero (MS-SMB2 3.1.4.1).
pub fn signature(k: SignKey, msg: []const u8) [16]u8 {
    return switch (k.alg) {
        .cmac => crypto.cmacSigZeroed(&k.key, msg),
        .gmac => crypto.gmacSigZeroed(&k.key, &gmacNonce(msg), msg),
    };
}

/// AES-GMAC's nonce for `msg` (MS-SMB2 3.1.4.1): its MessageId, then a
/// little-endian 32-bit field with bit 0 set when the server sends it and
/// bit 1 for a CANCEL, which shares its target's MessageId.
fn gmacNonce(msg: []const u8) [12]u8 {
    var n: [12]u8 = undefined;
    @memcpy(n[0..8], msg[24..32]);
    const server = wire.get32(msg, 16) & proto.Flags.server_to_redir != 0;
    const is_cancel = wire.get16(msg, 12) == @backingInt(Command.cancel);
    wire.put32(&n, 8, @as(u32, @intFromBool(server)) | @as(u32, @intFromBool(is_cancel)) << 1);
    return n;
}

// ---------------------------------------------------------------- framing

const hdr = proto.header_size;

/// Read one direct-TCP frame: a big-endian length whose top byte must be
/// zero, then the payload. The caller frees the result. The buffer grows
/// as the payload arrives, so a peer that claims 4 MiB and sends little
/// holds at most twice what it sent.
pub fn readFrame(r: *Io.Reader, gpa: Allocator) ![]u8 {
    return readFrameBody(r, gpa, try readFrameLen(r));
}

/// A frame's length, checked.
pub fn readFrameLen(r: *Io.Reader) !u32 {
    var len_buf: [4]u8 = undefined;
    try r.readSliceAll(&len_buf);
    const n = std.mem.readInt(u32, &len_buf, .big);
    if (n > max_frame) return error.FrameTooLarge;
    if (n < 4) return error.Malformed;
    return n;
}

/// The `n` bytes of a frame whose length was read.
pub fn readFrameBody(r: *Io.Reader, gpa: Allocator, n: u32) ![]u8 {
    var frame = try gpa.alloc(u8, @min(n, 64 * 1024));
    errdefer gpa.free(frame);
    var have: usize = 0;
    while (true) {
        try r.readSliceAll(frame[have..]);
        have = frame.len;
        if (have == n) return frame;
        frame = try gpa.realloc(frame, @min(n, have * 2));
    }
}

/// The message of a compound chain that starts at `off`, padding included,
/// or null at the end of the frame.
pub fn nextInChain(frame: []const u8, off: usize) !?[]const u8 {
    if (off == frame.len) return null;
    const rest = frame[off..];
    if (rest.len < hdr) return error.Malformed;
    if (!std.mem.eql(u8, rest[0..4], &proto.protocol_id) or wire.get16(rest, 4) != hdr) return error.Malformed;
    const next = wire.get32(rest, 20);
    if (next == 0) return rest;
    if (next % 8 != 0 or next < hdr or next >= rest.len) return error.Malformed;
    return rest[0..next];
}

/// Whether an SMB1 NEGOTIATE offers the `SMB 2.???` dialect string, so the
/// client can be upgraded with the wildcard dialect.
pub fn smb1OffersSmb2(frame: []const u8) bool {
    if (frame.len < 35 or !std.mem.eql(u8, frame[0..4], &proto.smb1_id)) return false;
    if (frame[4] != 0x72 or frame[32] != 0) return false; // NEGOTIATE, WordCount 0
    const count = wire.get16(frame, 33);
    var d = wire.slice(frame, 35, count) catch return false;
    while (d.len > 0) {
        if (d[0] != 0x02) return false; // BufferFormat: dialect
        const end = std.mem.indexOfScalar(u8, d[1..], 0) orelse return false;
        if (std.mem.eql(u8, d[1..][0..end], "SMB 2.???")) return true;
        d = d[end + 2 ..];
    }
    return false;
}

// ---------------------------------------------------------------- credits

/// The message-ID window (MS-SMB2 3.3.1.1): IDs below `low` are spent, IDs
/// from `high` on are not yet granted, and `used` marks spent IDs in between.
pub const Credits = struct {
    pub const window = 8192;
    low: u64 = 0,
    high: u64 = 1,
    used: [window / 64]u64 = @splat(0),

    fn isUsed(cr: *const Credits, id: u64) bool {
        const k = id % window;
        return cr.used[k / 64] & (@as(u64, 1) << @intCast(k % 64)) != 0;
    }

    fn setUsed(cr: *Credits, id: u64, on: bool) void {
        const k = id % window;
        const m = @as(u64, 1) << @intCast(k % 64);
        if (on) cr.used[k / 64] |= m else cr.used[k / 64] &= ~m;
    }

    /// Spend IDs `id` through `id + charge - 1` (a charge of 0 counts as 1).
    /// False when any is outside the window or already spent.
    pub fn consume(cr: *Credits, id: u64, charge: u16) bool {
        const n: u64 = @max(charge, 1);
        if (id < cr.low or id >= cr.high or n > cr.high - id) return false;
        var k = id;
        while (k < id + n) : (k += 1) if (cr.isUsed(k)) return false;
        k = id;
        while (k < id + n) : (k += 1) cr.setUsed(k, true);
        while (cr.low < cr.high and cr.isUsed(cr.low)) : (cr.low += 1) cr.setUsed(cr.low, false);
        return true;
    }

    /// Grant up to `requested` new IDs (at least one), keeping the window
    /// at most `window` wide. Returns the number granted.
    pub fn grant(cr: *Credits, requested: u16) u16 {
        const room = window - (cr.high - cr.low);
        const g = @min(@max(requested, 1), room);
        cr.high += g;
        return @intCast(g);
    }
};

/// The credit charge a request's payload needs (MS-SMB2 3.3.5.2.5): one per
/// 64 KiB.
pub fn requiredCharge(cmd: Command, b: []const u8) u64 {
    const g = struct {
        fn at(x: []const u8, off: usize) u64 {
            return if (x.len >= off + 4) wire.get32(x, off) else 0;
        }
    };
    const size: u64 = switch (cmd) {
        .read, .write, .change_notify, .set_info => g.at(b, 4),
        .query_info => @max(g.at(b, 4), g.at(b, 12)),
        .query_directory => g.at(b, 28),
        .ioctl => @max(g.at(b, 28), g.at(b, 44)),
        else => 0,
    };
    return if (size == 0) 1 else (size - 1) / 65536 + 1;
}

// ---------------------------------------------------------------- request loop

/// Whether the client may sit idle between frames: it has signed in (a
/// session with a key), or reached a share (a guest). Signed-in clients may
/// idle as long as they like, as with Samba, since mapped drives do. The
/// first time this holds, the connection is established; until then it must
/// be by its sign-in deadline, `Server.signin_timeout` after accept,
/// whatever it sends, so sockets that never sign in can't hold the server's
/// connections for long. After a logoff, each frame must come within
/// `Server.io_timeout` again.
fn mayIdle(c: *Conn) bool {
    var it = c.sessions.valueIterator();
    while (it.next()) |s| {
        if (s.*.hasKey()) return true;
        var trees = s.*.trees.valueIterator();
        while (trees.next()) |t| if (!t.*.ipc) return true;
    }
    return false;
}

/// Marks the connection established once it may idle; true, having logged
/// the drop, when it isn't and its sign-in deadline has passed.
fn signinMissed(c: *Conn) bool {
    if (!c.established.load(.monotonic) and mayIdle(c)) c.established.store(true, .release);
    const by = c.pendingDeadline() orelse return false;
    if (by.compare(.gt, Io.Clock.Timestamp.now(c.srv.io, by.clock))) return false;
    c.srv.log(c.id, .smb, "dropped: not signed in in time", .{});
    return true;
}

/// Run the connection until the client leaves or breaks the protocol, then
/// release everything it holds, including the caller's reference.
pub fn serve(c: *Conn) void {
    defer shutdown(c);
    const io = c.srv.io;
    var rbuf: [16 * 1024]u8 = undefined;
    var r: TimedReader = .init(c.stream, io, &rbuf);
    var out = Buf.init(c.gpa);
    defer out.deinit();
    while (true) {
        if (signinMissed(c)) return;
        if (c.pendingDeadline()) |by| {
            r.timeout = .{ .deadline = by };
        } else r.timeout = if (mayIdle(c)) .none else .{ .duration = c.srv.io_timeout };
        // Idle until the next frame's first byte; from then on, the frame
        // has its deadline: first for its length, then for the rest.
        r.interface.fill(1) catch |e| {
            if (e != error.EndOfStream) c.srv.log(c.id, .smb, "dropped while reading: {s}", .{r.errName(e)});
            return;
        };
        const start: Io.Clock.Timestamp = .now(io, c.srv.io_timeout.clock);
        r.timeout = .{ .deadline = c.frameDeadline(start, 4) };
        const n = readFrameLen(&r.interface) catch |e| {
            if (e != error.EndOfStream) c.srv.log(c.id, .smb, "dropped while reading: {s}", .{r.errName(e)});
            return;
        };
        r.timeout = .{ .deadline = c.frameDeadline(start, 4 + @as(usize, n)) };
        const frame = readFrameBody(&r.interface, c.gpa, n) catch |e| {
            if (e != error.EndOfStream) c.srv.log(c.id, .smb, "dropped while reading: {s}", .{r.errName(e)});
            return;
        };
        defer c.gpa.free(frame);
        _ = c.srv.stats.bytes_in.fetchAdd(frame.len + 4, .monotonic);
        if (!answerFrame(c, frame, &out)) return;
    }
}

/// Answer one frame and send the answer, leaving `out` ready for the
/// next; false when the connection ends: a failure's cause is logged,
/// while a reply that ends it (`keep` false) or a missed sign-in deadline
/// says nothing more here.
fn answerFrame(c: *Conn, frame: []const u8, out: *Buf) bool {
    var reply = handleFrame(c, frame, out) catch |e| {
        c.srv.log(c.id, .smb, "dropped: {s}", .{@errorName(e)});
        return false;
    };
    defer if (reply.seal) |*s| std.crypto.secureZero(u8, &s.key);
    // An answer ready only after the deadline (a failed logon's wait ends
    // there) isn't sent.
    if (signinMissed(c)) return false;
    if (out.len() > 0) c.writeFrame(out.items(), reply.seal) catch |e| {
        // A failed write was logged by `writeFrame`.
        if (e != error.WriteFailed) c.srv.log(c.id, .smb, "dropped: {s}", .{@errorName(e)});
        return false;
    };
    c.releaseHeld();
    recycle(out);
    return reply.keep;
}

/// Empty `out` for the next frame, freeing it when it grew past
/// `max_kept_reply`.
fn recycle(out: *Buf) void {
    if (out.list.capacity > max_kept_reply) out.list.clearAndFree(out.gpa) else out.clear();
}

/// How to send the answer to one frame.
pub const Reply = struct {
    /// False when the connection must close after sending.
    keep: bool,
    /// Seal the answer: the request was encrypted. The key is a copy, since
    /// the chain may have logged the session off.
    seal: ?Seal = null,
};

pub const Seal = struct { session_id: u64, key: [16]u8 };

/// Answer one frame into `out` (left empty when there is nothing to send).
pub fn handleFrame(c: *Conn, frame: []const u8, out: *Buf) !Reply {
    if (frame.len < 4) return error.Malformed;
    if (std.mem.eql(u8, frame[0..4], &proto.transform_id)) {
        if (c.neg.dialect != .smb311) return error.NotNegotiated;
        const s = try transformSession(c, frame);
        const plain = try c.gpa.alloc(u8, frame.len - transform_size);
        defer c.gpa.free(plain);
        unseal(c.neg.cipher.?, s.dec_key, frame, plain) catch return error.DecryptionFailed;
        const sealed: Seal = .{ .session_id = s.id, .key = s.enc_key };
        return .{ .keep = try walkChain(c, plain, out, s.id), .seal = sealed };
    }
    if (std.mem.eql(u8, frame[0..4], &proto.smb1_id)) {
        // Only as the first frame, and only to upgrade to SMB2.
        if (c.neg.dialect != .none or !smb1OffersSmb2(frame)) return error.Smb1;
        try handshake.wildcardResponse(c, out);
        return .{ .keep = true };
    }
    return .{ .keep = try processChain(c, frame, out) };
}

/// Check a transform header (MS-SMB2 3.3.5.2.1.1) and return the session
/// whose key decrypts it. Every failure closes the connection.
fn transformSession(c: *Conn, frame: []const u8) !*Session {
    if (frame.len < transform_size + hdr) return error.Malformed;
    if (wire.get32(frame, 36) != frame.len - transform_size) return error.Malformed;
    if (wire.get16(frame, 42) != 1) return error.Malformed; // Encrypted
    if (c.neg.cipher == null) return error.NoCipher;
    const s = c.sessions.get(wire.get64(frame, 44)) orelse return error.UnknownSession;
    if (!s.hasKey()) return error.UnknownSession;
    return s;
}

/// What a compound chain carries from one related request to the next.
const Chain = struct {
    /// The chain arrived encrypted, so it needs no signatures.
    encrypted: bool = false,
    first: bool = true,
    session: ?*Session = null,
    tree: ?*Tree = null,
    fid: ?files.FileId = null,
    status: u32 = Status.success,
    /// Copy-chunk bytes the frame's requests may still ask for.
    copy_left: u64 = max_frame_copy,

    fn signer(ch: *const Chain) ?Signer {
        return if (ch.session) |s| s.signer() else null;
    }
};

/// A response in `out`, signed with `key` once the chain is complete.
const Span = struct { start: usize, len: usize, key: ?SignKey };

/// The outcome of one request of a chain.
const Result = struct {
    status: u32,
    /// What signs the response; a copy, since the request may have ended
    /// the session (LOGOFF).
    signer: ?Signer = null,
    /// The preauthentication hash that takes the finished response.
    preauth: ?*[64]u8 = null,
    notify: ?Notify = null,
    disconnect: bool = false,
};

/// Walk a plain compound chain, answering each request into `out`. Returns
/// false when the connection must close after sending.
pub fn processChain(c: *Conn, frame: []const u8, out: *Buf) !bool {
    return walkChain(c, frame, out, null);
}

/// Walk a chain; `enc_sid` is the transform header's session for a
/// decrypted one, which every unrelated request in it must name.
fn walkChain(c: *Conn, frame: []const u8, out: *Buf, enc_sid: ?u64) !bool {
    var spans: std.ArrayList(Span) = .empty;
    defer spans.deinit(c.gpa);
    // The signing keys copied into the spans.
    defer std.crypto.secureZero(u8, std.mem.sliceAsBytes(spans.items));
    var one = Buf.init(c.gpa);
    defer one.deinit();
    var chain: Chain = .{ .encrypted = enc_sid != null };
    var keep = true;
    var off: usize = 0;
    while (try nextInChain(frame, off)) |msg| : (off += msg.len) {
        _ = c.srv.stats.requests.fetchAdd(1, .monotonic);
        const cmd: Command = @fromBackingInt(@intCast(wire.get16(msg, 12)));
        const flags = wire.get32(msg, 16);
        if (flags & proto.Flags.server_to_redir != 0) return error.Malformed;
        if (enc_sid) |sid| if (flags & proto.Flags.related_operations == 0 and wire.get64(msg, 40) != sid) return error.SessionMismatch;
        if (cmd == .cancel) {
            cancel(c, msg, chain.encrypted);
            continue;
        }
        const granted = try admit(c, cmd, msg, msg.len == frame.len);

        one.clear();
        try responseHeader(&one, msg, granted);
        var res = try answer(c, cmd, msg, &chain, &one, out.len());
        defer if (res.signer) |*sg| std.crypto.secureZero(u8, &sg.key.key);
        defer if (res.notify) |*n| n.wipe();
        pend(c, &res, &one);
        if (res.status != Status.success and res.status != Status.pending and one.len() == hdr) try files.errorBody(&one);
        wire.put32(one.items(), 8, res.status);
        if (res.preauth) |h| crypto.preauthExtend(h, one.items());
        chain.status = res.status;
        chain.first = false;
        if (res.disconnect) {
            keep = false;
            c.srv.log(c.id, .smb, "closing after {s}: {s}", .{ std.enums.tagName(Command, cmd) orelse "unknown", Status.name(res.status) });
        }

        try out.alignTo(8);
        // A sealed chain is authenticated by the cipher, not signed. A
        // signed request gets a signed reply (MS-SMB2 3.3.4.1.1).
        const signed_req = flags & proto.Flags.signed != 0;
        // An interim response goes unsigned (MS-SMB2 3.3.4.1.1, 3.3.4.2;
        // clients skip verifying one, 3.2.5.1.3): under AES-GMAC its final
        // response, with its message ID, would reuse its nonce.
        const interim = res.status == Status.pending;
        const key: ?SignKey = if (chain.encrypted or interim) null else if (res.signer) |sg| (if (sg.always or signed_req) sg.key else null) else null;
        try spans.append(c.gpa, .{ .start = out.len(), .len = one.len(), .key = key });
        try out.bytes(one.items());
        if (!keep) break;
    }
    linkAndSign(out.items(), spans.items);
    return keep;
}

/// Check a request's place on the connection (NEGOTIATE comes first, alone
/// in its frame, and only once) and spend its credits. Returns the credits
/// granted.
fn admit(c: *Conn, cmd: Command, msg: []const u8, alone: bool) !u16 {
    const negotiated = c.neg.dialect == .smb311;
    if (cmd == .negotiate) {
        if (negotiated) return error.Renegotiate;
        if (!alone) return error.Malformed;
    } else if (!negotiated) return error.NotNegotiated;
    if (!c.credits.consume(wire.get64(msg, 24), wire.get16(msg, 6))) return error.BadMessageId;
    return c.credits.grant(wire.get16(msg, 14)); // CreditRequest
}

/// Answer one request into `one`, past its header; `sent` counts the
/// chain's responses so far. Failures of the request become its status.
fn answer(c: *Conn, cmd: Command, msg: []const u8, chain: *Chain, one: *Buf, sent: usize) !Result {
    if (sent >= max_chain_reply) return .{ .status = Status.insufficient_resources, .signer = earlySigner(c, msg, chain) };
    if (cmd == .negotiate) {
        const n = try handshake.negotiate(c, msg, one);
        const ok = n.status == Status.success;
        return .{ .status = n.status, .disconnect = n.disconnect, .preauth = if (ok) &c.neg.preauth else null };
    }
    return handle(c, cmd, msg, chain, one) catch |e| {
        // What the request wrote before failing doesn't go out under its
        // error status; `walkChain` adds the error body.
        one.list.shrinkRetainingCapacity(hdr);
        return .{ .status = vfs.status(e), .signer = chain.signer() };
    };
}

/// What signs an error answered before a request's own session checks
/// (MS-SMB2 3.3.4.1.1): the chain's session for a related request, else
/// the one it names, when the request verifies under that session's key.
fn earlySigner(c: *Conn, msg: []const u8, chain: *const Chain) ?Signer {
    const related = wire.get32(msg, 16) & proto.Flags.related_operations != 0;
    const s = (if (related) chain.session else null) orelse c.sessions.get(wire.get64(msg, 40)) orelse return null;
    if (!chain.encrypted and !signatureValid(s, msg)) return null;
    return s.signer();
}

/// The bytes a copy-chunk IOCTL asks to copy; 0 for any other request, or
/// one too short for files.zig to run.
fn copyBytes(cmd: Command, msg: []const u8) u64 {
    if (cmd != .ioctl or msg.len < hdr + 56) return 0;
    const b = msg[hdr..];
    const code = wire.get32(b, 4);
    if (code != proto.Fsctl.srv_copychunk and code != proto.Fsctl.srv_copychunk_write) return 0;
    const input = wire.slice(msg, wire.get32(b, 24), wire.get32(b, 28)) catch return 0;
    if (input.len < 32) return 0;
    const chunks = wire.slice(input, 32, @as(usize, wire.get32(input, 24)) * 24) catch return 0;
    var total: u64 = 0;
    var i: usize = 0;
    while (i < chunks.len) : (i += 24) total += wire.get32(chunks, i + 16);
    return total;
}

/// Queue the CHANGE_NOTIFY a request left pending, and mark its interim
/// response async; one that can't be queued fails the request.
fn pend(c: *Conn, res: *Result, one: *Buf) void {
    const n = res.notify orelse return;
    if (c.queueNotify(n)) |async_id| {
        wire.put32(one.items(), 16, wire.get32(one.items(), 16) | proto.Flags.async_command);
        wire.put64(one.items(), 32, async_id);
    } else |_| {
        c.gpa.free(n.dir_path);
        res.status = Status.insufficient_resources;
        one.list.shrinkRetainingCapacity(hdr);
    }
}

/// Link a chain's responses in `all`, padding each but the last to 8 bytes,
/// then sign those with a key.
fn linkAndSign(all: []u8, spans: []Span) void {
    for (spans, 0..) |*sp, i| {
        if (i + 1 < spans.len) {
            sp.len = spans[i + 1].start - sp.start;
            wire.put32(all, sp.start + 20, @intCast(sp.len));
        }
    }
    for (spans) |sp| if (sp.key) |k| signMessage(all[sp.start..][0..sp.len], k);
}

/// A response header for `req`: same command, message ID, tree, and session.
fn responseHeader(out: *Buf, req: []const u8, credits: u16) !void {
    try out.bytes(&proto.protocol_id);
    try out.u16_(hdr);
    try out.u16_(wire.get16(req, 6)); // CreditCharge
    try out.u32_(Status.success); // patched
    try out.u16_(wire.get16(req, 12));
    try out.u16_(credits);
    const keep_flags = proto.Flags.related_operations | proto.Flags.priority_mask;
    try out.u32_(proto.Flags.server_to_redir | (wire.get32(req, 16) & keep_flags));
    try out.u32_(0); // NextCommand, patched
    try out.bytes(req[24..48]); // MessageId, Reserved, TreeId, SessionId
    try out.zeros(16); // Signature
}

/// The 4-byte body of ECHO, LOGOFF, and TREE_DISCONNECT responses.
fn emptyBody(out: *Buf) !void {
    try out.u16_(4);
    try out.u16_(0);
}

/// Whether `msg` (one message of a chain, through its padding) carries the
/// session's signature, by the connection's algorithm (MS-SMB2 3.1.5.1).
/// Sessions without a key (anonymous, or still in SESSION_SETUP) never
/// verify.
fn signatureValid(s: *const Session, msg: []const u8) bool {
    if (!s.hasKey()) return false;
    const sig = signature(s.signKey(), msg);
    return std.crypto.timing_safe.eql([16]u8, sig, msg[48..64].*);
}

/// One request other than NEGOTIATE and CANCEL: the chain's rules, then the
/// session's.
fn handle(c: *Conn, cmd: Command, msg: []const u8, chain: *Chain, out: *Buf) !Result {
    const related = wire.get32(msg, 16) & proto.Flags.related_operations != 0;
    if (related and chain.first) return .{ .status = Status.invalid_parameter, .signer = earlySigner(c, msg, chain) };
    // A related request fails with its predecessor's status, except a CLOSE
    // of a handle that a later request failed on: it still closes, and
    // reports its own status, as Samba does. Linux's kernel client never
    // closes the handle again; macOS does only after a failed CLOSE.
    if (related and chain.status != Status.success and (cmd != .close or chain.fid == null))
        return .{ .status = chain.status, .signer = earlySigner(c, msg, chain) };
    if (requiredCharge(cmd, msg[hdr..]) > @max(wire.get16(msg, 6), 1))
        return .{ .status = Status.invalid_parameter, .signer = earlySigner(c, msg, chain) };
    // A copy request over one request's limit is left to files.zig, which
    // answers it with the limits.
    const copy = copyBytes(cmd, msg);
    if (copy <= max_frame_copy) {
        if (copy > chain.copy_left) return .{ .status = Status.insufficient_resources, .signer = earlySigner(c, msg, chain) };
        chain.copy_left -= copy;
    }

    switch (cmd) {
        .echo => {
            try emptyBody(out);
            return .{ .status = Status.success };
        },
        .session_setup => {
            const o = try handshake.sessionSetup(c, msg, chain.first and wire.get32(msg, 20) == 0, out);
            return .{ .status = o.status, .signer = o.signer, .preauth = o.preauth };
        },
        else => {},
    }

    const s = (if (related) chain.session else c.sessions.get(wire.get64(msg, 40))) orelse
        return .{ .status = if (related) Status.invalid_parameter else Status.user_session_deleted };
    chain.session = s;
    if (s.state != .valid) return .{ .status = Status.user_session_deleted };
    if (!chain.encrypted) {
        const flagged = wire.get32(msg, 16) & proto.Flags.signed != 0;
        if ((s.protect != .none or flagged) and !signatureValid(s, msg)) return .{ .status = Status.access_denied };
        if (s.protect == .seal) return .{ .status = Status.access_denied, .signer = s.signer() };
    }
    // Taken before the request runs: LOGOFF frees the session. The result
    // gets a copy, which `walkChain` wipes.
    var signer = s.signer();
    defer if (signer) |*sg| std.crypto.secureZero(u8, &sg.key.key);
    var r = try onSession(c, cmd, msg, related, s, chain, out);
    r.signer = signer;
    return r;
}

/// A request on valid session `s`, which it may end (LOGOFF).
fn onSession(c: *Conn, cmd: Command, msg: []const u8, related: bool, s: *Session, chain: *Chain, out: *Buf) !Result {
    switch (cmd) {
        .logoff => {
            // The body is written first, so a failure still finds the session.
            try emptyBody(out);
            logoff(c, s);
            // Its trees and handles are gone too; a related request after
            // this must not reach them.
            chain.session = null;
            chain.tree = null;
            chain.fid = null;
            return .{ .status = Status.success };
        },
        .tree_connect => {
            const r = try handshake.treeConnect(c, s, msg, out);
            if (r.tree) |t| chain.tree = t;
            return .{ .status = r.status };
        },
        else => {},
    }

    const t = (if (related) chain.tree else s.trees.get(wire.get32(msg, 36))) orelse
        return .{ .status = if (related) Status.invalid_parameter else Status.network_name_deleted };
    chain.tree = t;
    if (cmd == .tree_disconnect) {
        disconnectTree(c, s, t);
        chain.tree = null;
        try emptyBody(out);
        return .{ .status = Status.success };
    }
    if (!files.handles(cmd)) return .{ .status = Status.not_supported };

    var ctx: files.Ctx = .{ .conn = c, .session = s, .tree = t, .related = if (related) chain.fid else null, .encrypted = chain.encrypted };
    const r = files.dispatch(&ctx, cmd, msg, out);
    // A failed CREATE leaves no handle for the requests after it.
    if (cmd == .create) chain.fid = r.fid;
    return .{ .status = r.status, .notify = r.notify, .disconnect = r.disconnect };
}

/// CANCEL: complete the matching pending CHANGE_NOTIFY with STATUS_CANCELLED.
/// CANCEL has no response of its own, so anything unmatched is ignored. Only
/// a CANCEL flagged signed is verified, and its target is found by async or
/// message ID on the connection (MS-SMB2 3.3.5.16): a client waits for the
/// target's final response, so dropping a CANCEL can hang it.
fn cancel(c: *Conn, msg: []const u8, encrypted: bool) void {
    const flags = wire.get32(msg, 16);
    const named = c.sessions.get(wire.get64(msg, 40));
    if (!encrypted) {
        if (flags & proto.Flags.signed != 0) {
            const s = named orelse return;
            if (!signatureValid(s, msg)) return;
        }
        if (named) |s| if (s.protect == .seal) return;
    }
    const id: Conn.CancelId = if (flags & proto.Flags.async_command != 0)
        .{ .async_id = wire.get64(msg, 32) }
    else
        .{ .msg_id = wire.get64(msg, 24) };
    c.finishNotifies(.{ .cancel = .{ .id = id, .sealed = encrypted } }, Status.cancelled);
}

/// LOGOFF: close the session's handles and trees, then forget it.
pub fn logoff(c: *Conn, s: *Session) void {
    files.closeSessionOpens(c, s.id);
    c.srv.unwatchSession(c.id, s.id);
    _ = c.sessions.remove(s.id);
    freeSession(c.srv, c.gpa, s);
}

/// TREE_DISCONNECT: close the tree's handles, then forget it.
pub fn disconnectTree(c: *Conn, s: *Session, t: *Tree) void {
    files.closeTreeOpens(c, t);
    c.srv.unwatchTree(c.id, s.id, t.id);
    _ = s.trees.remove(t.id);
    freeTree(c.srv, c.gpa, t);
}

fn freeTree(srv: *Server, gpa: Allocator, t: *Tree) void {
    if (t.root_fd >= 0) srv.releaseRoot(t.root_fd);
    gpa.free(t.share);
    gpa.free(t.root);
    gpa.destroy(t);
}

fn freeSession(srv: *Server, gpa: Allocator, s: *Session) void {
    var it = s.trees.valueIterator();
    while (it.next()) |t| freeTree(srv, gpa, t.*);
    s.trees.deinit(gpa);
    if (s.auth) |*a| a.deinit();
    gpa.free(s.mech_types);
    gpa.free(s.user);
    std.crypto.secureZero(u8, &s.signing_key);
    std.crypto.secureZero(u8, &s.dec_key);
    std.crypto.secureZero(u8, &s.enc_key);
    gpa.destroy(s);
}

/// Release everything the connection holds and drop the loop's reference.
fn shutdown(c: *Conn) void {
    c.closed.store(true, .release);
    c.release();
    c.srv.removeConn(c);
    c.unref();
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "the activity view counts a connection's opens while it ends" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const c = t.conn;
    try t.srv.conns.append(testing.allocator, c);
    try c.opens.map.ensureTotalCapacity(testing.allocator, 4);
    // Released (its handles closed, its tables freed) before it leaves
    // the server's list of connections.
    c.release();
    var a = try t.srv.activity(testing.allocator);
    defer a.deinit();
    try testing.expectEqual(@as(usize, 1), a.connections.len);
    try testing.expectEqual(@as(u32, 0), a.connections[0].opens);
}

test "a freed tree releases its share root" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(testing.io, &buf)];
    const tree = try testing.allocator.create(Tree);
    tree.* = .{
        .id = 1,
        .share = try testing.allocator.dupe(u8, "data"),
        .root = try testing.allocator.dupeSentinel(u8, dir, 0),
        .dev = 0,
        .root_fd = try t.srv.holdRoot(dir),
        .ipc = false,
        .read_only = false,
    };
    try testing.expectEqual(@as(usize, 1), t.srv.heldRoots());
    freeTree(&t.srv, testing.allocator, tree);
    try testing.expectEqual(@as(usize, 0), t.srv.heldRoots());
}

test "credits: window, reuse, and multi-credit charges" {
    var cr: Credits = .{};
    try testing.expect(!cr.consume(1, 1)); // not granted yet
    try testing.expect(cr.consume(0, 0));
    try testing.expect(!cr.consume(0, 1)); // reused
    try testing.expectEqual(@as(u16, 10), cr.grant(10));
    try testing.expect(cr.consume(3, 4)); // 3..6, out of order
    try testing.expect(!cr.consume(5, 1));
    try testing.expectEqual(@as(u64, 1), cr.low);
    try testing.expect(cr.consume(1, 2));
    try testing.expectEqual(@as(u64, 7), cr.low);
    try testing.expect(!cr.consume(9, 3)); // past high (11)
    try testing.expect(cr.consume(7, 4));
    try testing.expectEqual(@as(u16, 1), cr.grant(0));
    // The window never exceeds its width.
    try testing.expectEqual(@as(u16, Credits.window - 1), cr.grant(65535));
    try testing.expectEqual(@as(u16, 0), cr.grant(1));
}

test "requiredCharge counts 64 KiB units" {
    var b: [48]u8 = @splat(0);
    try testing.expectEqual(@as(u64, 1), requiredCharge(.read, &b));
    wire.put32(&b, 4, 65536);
    try testing.expectEqual(@as(u64, 1), requiredCharge(.read, &b));
    wire.put32(&b, 4, 65537);
    try testing.expectEqual(@as(u64, 2), requiredCharge(.write, &b));
    wire.put32(&b, 44, 1 << 20);
    try testing.expectEqual(@as(u64, 16), requiredCharge(.ioctl, &b));
    try testing.expectEqual(@as(u64, 1), requiredCharge(.echo, b[0..2]));
}

test "readFrame grows its buffer as the payload arrives" {
    const gpa = testing.allocator;
    const n = 300 * 1000;
    const data = try gpa.alloc(u8, 4 + n);
    defer gpa.free(data);
    std.mem.writeInt(u32, data[0..4], n, .big);
    for (data[4..], 0..) |*b, i| b.* = @truncate(i);
    var r: Io.Reader = .fixed(data);
    const f = try readFrame(&r, gpa);
    defer gpa.free(f);
    try testing.expectEqualSlices(u8, data[4..], f);
    // A claim of 4 MiB with little behind it fails without the full buffer.
    std.mem.writeInt(u32, data[0..4], max_io_size, .big);
    r = .fixed(data[0..1004]);
    try testing.expectError(error.EndOfStream, readFrame(&r, gpa));
}

test "readFrame enforces the length limit" {
    var ok = [_]u8{ 0, 0, 0, 4, 'a', 'b', 'c', 'd' };
    var r: Io.Reader = .fixed(&ok);
    const f = try readFrame(&r, testing.allocator);
    defer testing.allocator.free(f);
    try testing.expectEqualStrings("abcd", f);
    var big = [_]u8{ 1, 0, 0, 0 };
    r = .fixed(&big);
    try testing.expectError(error.FrameTooLarge, readFrame(&r, testing.allocator));
    var short = [_]u8{ 0, 0, 0, 8, 1, 2 };
    r = .fixed(&short);
    try testing.expectError(error.EndOfStream, readFrame(&r, testing.allocator));
}

pub fn testHeader(b: []u8, cmd: Command, msg_id: u64, next: u32, flags: u32) void {
    @memset(b[0..hdr], 0);
    @memcpy(b[0..4], &proto.protocol_id);
    wire.put16(b, 4, hdr);
    wire.put16(b, 12, @backingInt(cmd));
    wire.put16(b, 14, 1); // CreditRequest
    wire.put32(b, 16, flags);
    wire.put32(b, 20, next);
    wire.put64(b, 24, msg_id);
}

test "nextInChain walks and rejects bad chains" {
    var f: [72 + 68]u8 = @splat(0);
    testHeader(f[0..], .echo, 0, 72, 0);
    testHeader(f[72..], .echo, 1, 0, 0);
    const a = (try nextInChain(&f, 0)).?;
    try testing.expectEqual(@as(usize, 72), a.len);
    const b = (try nextInChain(&f, 72)).?;
    try testing.expectEqual(@as(usize, 68), b.len);
    try testing.expect(try nextInChain(&f, f.len) == null);
    wire.put32(&f, 20, 70); // misaligned
    try testing.expectError(error.Malformed, nextInChain(&f, 0));
    wire.put32(&f, 20, f.len); // points past the end
    try testing.expectError(error.Malformed, nextInChain(&f, 0));
    f[0] = 0xFD;
    try testing.expectError(error.Malformed, nextInChain(&f, 0));
}

test "smb1OffersSmb2" {
    var f: [35 + 23]u8 = @splat(0);
    @memcpy(f[0..4], &proto.smb1_id);
    f[4] = 0x72;
    const d = "\x02NT LM 0.12\x00\x02SMB 2.???\x00";
    wire.put16(&f, 33, d.len);
    @memcpy(f[35..], d);
    try testing.expect(smb1OffersSmb2(&f));
    f[35 + 13] = 'X';
    try testing.expect(!smb1OffersSmb2(&f));
    wire.put16(&f, 33, 200); // ByteCount past the end
    try testing.expect(!smb1OffersSmb2(&f));
}

pub const TestConn = struct {
    host: TestHost,
    srv: Server,
    conn: *Conn,

    pub fn init(t: *TestConn) !void {
        const gpa = testing.allocator;
        t.host = .{ .gpa = gpa };
        t.srv = try .init(gpa, testing.io, t.host.host(), .{ .server_name = "", .workgroup = "", .signing_required = false });
        t.srv.smb_port = 445;
        t.srv.logon_delay = .zero;
        t.conn = try gpa.create(Conn);
        t.conn.* = .{ .gpa = gpa, .srv = &t.srv, .id = 1, .stream = undefined };
        t.conn.neg.dialect = .smb311;
    }

    pub fn deinit(t: *TestConn) void {
        t.conn.release();
        t.conn.destroy();
        t.srv.deinit();
        t.host.deinit();
    }

    /// Ends every session and drops the tables' capacity, so a fuzz input
    /// leaves nothing allocated (`--fuzz` checks each input for leaks).
    pub fn dropSessions(t: *TestConn) void {
        const gpa = testing.allocator;
        const c = t.conn;
        files.closeEveryOpen(c);
        while (true) {
            var it = c.sessions.valueIterator();
            const s = it.next() orelse break;
            logoff(c, s.*);
        }
        c.sessions.clearAndFree(gpa);
        c.opens.map.clearAndFree(gpa);
        for (c.notifies.items) |n| gpa.free(n.dir_path);
        c.notifies.clearAndFree(gpa);
        t.srv.nodes.clearAndFree(gpa);
    }

    /// A valid session 7, neither signing nor sealing, with tree 3 on
    /// `IPC$`.
    pub fn addSession(t: *TestConn) !*Session {
        const gpa = testing.allocator;
        const s = try gpa.create(Session);
        s.* = .{ .id = 7, .state = .valid };
        const tree = try gpa.create(Tree);
        tree.* = .{
            .id = 3,
            .share = try gpa.dupe(u8, "IPC$"),
            .root = try gpa.dupeSentinel(u8, "/", 0),
            .dev = 0,
            .ipc = true,
            .read_only = true,
        };
        try s.trees.put(gpa, 3, tree);
        try t.conn.sessions.put(gpa, 7, s);
        return s;
    }
};

pub fn statusAt(out: *const Buf, off: usize) u32 {
    return wire.get32(out.items(), off + 8);
}

test "echo chain: credits, linking, and padding" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    var f: [72 + 68]u8 = @splat(0);
    testHeader(f[0..], .echo, 0, 72, 0);
    wire.put16(&f, 14, 5); // request 5 credits
    wire.put16(&f, hdr, 4);
    testHeader(f[72..], .echo, 1, 0, 0);
    wire.put16(&f, 72 + hdr, 4);
    var out = Buf.init(testing.allocator);
    defer out.deinit();
    try testing.expect(try processChain(t.conn, &f, &out));
    const o = out.items();
    try testing.expectEqual(@as(usize, 72 + 68), o.len);
    try testing.expectEqual(@as(u32, 72), wire.get32(o, 20));
    try testing.expectEqual(@as(u16, 5), wire.get16(o, 14));
    try testing.expectEqual(@as(u32, 0), wire.get32(o, 72 + 20));
    try testing.expectEqual(@as(u64, 1), wire.get64(o, 72 + 24));
    try testing.expect(wire.get32(o, 16) & proto.Flags.server_to_redir != 0);
    // Replaying message 0 breaks the connection.
    out.clear();
    wire.put32(&f, 20, 0);
    try testing.expectError(error.BadMessageId, processChain(t.conn, f[0..68], &out));
}

test "sessions, trees, logoff, and the signature check" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    var out = Buf.init(testing.allocator);
    defer out.deinit();
    var m: [hdr + 4]u8 = @splat(0);

    // No session yet.
    testHeader(&m, .tree_disconnect, 0, 0, 0);
    wire.put64(&m, 40, 7);
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.user_session_deleted, statusAt(&out, 0));

    // A signing session refuses unsigned and wrongly signed requests.
    const s = try t.addSession();
    s.protect = .sign;
    s.signing_key = @splat(0x5A);
    out.clear();
    testHeader(&m, .tree_disconnect, 1, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.access_denied, statusAt(&out, 0));
    out.clear();
    testHeader(&m, .tree_disconnect, 2, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    signMessage(&m, .{ .key = @splat(0x5B), .alg = .cmac });
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.access_denied, statusAt(&out, 0));
    // Correctly signed, it reaches the handler (tree 9 does not exist).
    out.clear();
    testHeader(&m, .tree_disconnect, 3, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    signMessage(&m, s.signKey());
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.network_name_deleted, statusAt(&out, 0));
    // A tampered byte breaks the signature.
    out.clear();
    testHeader(&m, .tree_disconnect, 4, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    signMessage(&m, s.signKey());
    m[hdr] ^= 1;
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.access_denied, statusAt(&out, 0));
    // An anonymous session has no key, so a signed request is refused.
    s.anonymous = true;
    out.clear();
    testHeader(&m, .tree_disconnect, 5, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    signMessage(&m, s.signKey());
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.access_denied, statusAt(&out, 0));
    s.anonymous = false;

    s.protect = .none;
    out.clear();
    testHeader(&m, .tree_disconnect, 6, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.network_name_deleted, statusAt(&out, 0));

    out.clear();
    testHeader(&m, .tree_disconnect, 7, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 3);
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.success, statusAt(&out, 0));
    try testing.expectEqual(@as(u32, 0), s.trees.count());

    out.clear();
    testHeader(&m, .logoff, 8, 0, 0);
    wire.put64(&m, 40, 7);
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.success, statusAt(&out, 0));
    try testing.expectEqual(@as(u32, 0), t.conn.sessions.count());

    // A SESSION_SETUP too short for its body is refused.
    out.clear();
    testHeader(&m, .session_setup, 9, 0, 0);
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.invalid_parameter, statusAt(&out, 0));

    // A second NEGOTIATE ends the connection.
    out.clear();
    testHeader(&m, .negotiate, 10, 0, 0);
    try testing.expectError(error.Renegotiate, processChain(t.conn, &m, &out));
}

test "related requests inherit the session and stop after a failure" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    _ = try t.addSession();
    var out = Buf.init(testing.allocator);
    defer out.deinit();
    // A related first request is invalid.
    var m: [hdr + 4]u8 = @splat(0);
    testHeader(&m, .echo, 0, 0, proto.Flags.related_operations);
    _ = try processChain(t.conn, &m, &out);
    try testing.expectEqual(Status.invalid_parameter, statusAt(&out, 0));

    // A failed TREE_DISCONNECT (unknown tree) fails the related LOGOFF too.
    var f: [72 + 68]u8 = @splat(0);
    testHeader(f[0..], .tree_disconnect, 1, 72, 0);
    wire.put64(&f, 40, 7);
    wire.put32(&f, 36, 9);
    testHeader(f[72..], .logoff, 2, 0, proto.Flags.related_operations);
    wire.put16(&f, 14, 1);
    t.conn.credits.high = 3;
    out.clear();
    _ = try processChain(t.conn, &f, &out);
    try testing.expectEqual(Status.network_name_deleted, statusAt(&out, 0));
    const second = wire.get32(out.items(), 20); // the error body pads the first to 80
    try testing.expectEqual(@as(u32, 80), second);
    try testing.expectEqual(Status.network_name_deleted, statusAt(&out, second));
    try testing.expectEqual(@as(u32, 1), t.conn.sessions.count());
}

/// Append `cmd` with `body` to the chain in `b`, linking it from the last.
fn chainAppend(b: *Buf, last: *?usize, cmd: Command, id: u64, body: []const u8) !void {
    try b.alignTo(8);
    if (last.*) |l| wire.put32(b.items(), l + 20, @intCast(b.len() - l));
    const at = b.len();
    try b.zeros(hdr);
    testHeader(b.items()[at..], cmd, id, 0, if (last.* == null) 0 else proto.Flags.related_operations);
    wire.put64(b.items(), at + 40, 7);
    wire.put32(b.items(), at + 36, 3);
    try b.bytes(body);
    last.* = at;
}

test "a related CLOSE after a failure still closes the handle" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    _ = try t.addSession();
    t.conn.credits.high = 8;
    const gpa = testing.allocator;
    var create: Buf = .init(gpa);
    defer create.deinit();
    var query: Buf = .init(gpa);
    defer query.deinit();
    var close_body: [24]u8 = @splat(0xFF);
    wire.put16(&close_body, 0, 24);
    wire.put16(&close_body, 2, 0);
    wire.put32(&close_body, 4, 0);

    // CREATE a pipe, QUERY_DIRECTORY on it (fails), related CLOSE.
    for ([_][]const u8{ "srvsvc", "skynet" }, 0..) |name, round| {
        create.clear();
        try create.u16_(57);
        try create.zeros(22);
        try create.u32_(proto.Access.read_data);
        try create.u32_(0);
        try create.u32_(7); // share all
        try create.u32_(1); // open
        try create.u32_(0);
        try create.u16_(hdr + 56);
        try create.u16_(@intCast(wire.utf16Len(name)));
        try create.u32_(0);
        try create.u32_(0);
        _ = try create.utf16(name);
        query.clear();
        try query.u16_(33);
        try query.u8_(37);
        try query.u8_(0);
        try query.u32_(0);
        try query.bytes(&@as([16]u8, @splat(0xFF)));
        try query.u16_(hdr + 32);
        try query.u16_(2);
        try query.u32_(4096);
        _ = try query.utf16("*");

        var f: Buf = .init(gpa);
        defer f.deinit();
        var last: ?usize = null;
        const id: u64 = round * 3;
        try chainAppend(&f, &last, .create, id, create.items());
        try chainAppend(&f, &last, .query_directory, id + 1, query.items());
        try chainAppend(&f, &last, .close, id + 2, &close_body);
        var out: Buf = .init(gpa);
        defer out.deinit();
        _ = try processChain(t.conn, f.items(), &out);
        const o = out.items();
        const second = wire.get32(o, 20);
        const third = second + wire.get32(o, second + 20);
        const created = statusAt(&out, 0);
        if (round == 0) {
            // The handle stays open past the failed query, then closes.
            try testing.expectEqual(Status.success, created);
            try testing.expect(statusAt(&out, second) != Status.success);
            try testing.expectEqual(Status.success, statusAt(&out, third));
        } else {
            // A failed CREATE leaves no handle: everything after fails alike.
            try testing.expect(created != Status.success);
            try testing.expectEqual(created, statusAt(&out, second));
            try testing.expectEqual(created, statusAt(&out, third));
        }
        try testing.expectEqual(@as(u32, 0), t.conn.opens.map.count());
    }
}

/// Point tree 3 of a new session 7 at `tmp`.
fn testShare(t: *TestConn, tmp: *testing.TmpDir) !void {
    const gpa = testing.allocator;
    const s = try t.addSession();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(testing.io, &buf);
    const root = try gpa.dupeSentinel(u8, buf[0..n], 0);
    errdefer gpa.free(root);
    const tree = try gpa.create(Tree);
    tree.* = .{ .id = 3, .share = try gpa.dupe(u8, "data"), .root = root, .dev = (try vfs.statPath(root)).dev, .ipc = false, .read_only = false };
    freeTree(t.conn.srv, gpa, s.trees.get(3).?);
    try s.trees.put(gpa, 3, tree);
}

test "a compound's responses stop short of a frame's limit" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const big = try gpa.alloc(u8, max_io_size);
    defer gpa.free(big);
    @memset(big, 'x');
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "big", .data = big });
    try testShare(&t, &tmp);
    t.conn.credits.high = 1024;

    var create: Buf = .init(gpa);
    defer create.deinit();
    try create.u16_(57);
    try create.zeros(22);
    try create.u32_(proto.Access.read_data);
    try create.u32_(0);
    try create.u32_(7);
    try create.u32_(1); // open
    try create.u32_(0);
    try create.u16_(hdr + 56);
    try create.u16_(@intCast(wire.utf16Len("big")));
    try create.u32_(0);
    try create.u32_(0);
    _ = try create.utf16("big");
    var read: [49]u8 = @splat(0);
    wire.put16(&read, 0, 49);
    wire.put32(&read, 4, max_io_size);
    @memset(read[16..32], 0xFF);

    var f: Buf = .init(gpa);
    defer f.deinit();
    var last: ?usize = null;
    try chainAppend(&f, &last, .create, 0, create.items());
    const charge = max_io_size / (64 * 1024);
    for (0..5) |i| {
        try chainAppend(&f, &last, .read, 1 + i * charge, &read);
        wire.put16(f.items(), last.? + 6, charge);
    }
    var out: Buf = .init(gpa);
    defer out.deinit();
    _ = try processChain(t.conn, f.items(), &out);
    var statuses: [6]u32 = undefined;
    var at: usize = 0;
    for (&statuses) |*st| {
        st.* = statusAt(&out, at);
        at += wire.get32(out.items(), at + 20);
    }
    // Three 4 MiB reads fit; the rest of the chain fails.
    try testing.expectEqualSlices(u32, &.{ Status.success, Status.success, Status.success, Status.success, Status.insufficient_resources, Status.insufficient_resources }, &statuses);
    try testing.expect(out.len() <= 0xFFFFFF - transform_size);
}

test "a plain CANCEL leaves a sealed notify alone" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    _ = try t.conn.queueNotify(.{ .async_id = 0, .msg_id = 9, .session_id = 7, .tree_id = 3, .volatile_id = 1, .dir_path = try gpa.dupeSentinel(u8, "/srv/data", 0), .watch_tree = false, .protection = .{ .seal = @splat(0) } });
    t.conn.releaseHeld();
    // Naming a session that doesn't exist, by message ID.
    var m: [hdr + 4]u8 = @splat(0);
    testHeader(&m, .cancel, 9, 0, 0);
    wire.put64(&m, 40, 12345);
    cancel(t.conn, &m, false);
    try testing.expectEqual(@as(usize, 1), t.conn.notifies.items.len);
}

test "a CANCEL finds its notify by the kind of ID it names" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const s = try t.addSession();
    s.protect = .sign;
    s.signing_key = @splat(0x5A);
    // Held for its interim, so a CANCEL only marks it. Its message ID is
    // another's async ID, and the other way round.
    const async_id = try t.conn.queueNotify(.{ .async_id = 0, .msg_id = 9, .session_id = 7, .tree_id = 3, .volatile_id = 1, .dir_path = try gpa.dupeSentinel(u8, "/srv/data", 0), .watch_tree = false, .protection = .{ .sign = s.signKey() } });
    var m: [hdr + 4]u8 = @splat(0);
    // An async CANCEL naming the message ID, and a synchronous one naming
    // the async ID, match nothing.
    testHeader(&m, .cancel, 0, 0, proto.Flags.async_command);
    wire.put64(&m, 32, 9);
    cancel(t.conn, &m, false);
    testHeader(&m, .cancel, async_id, 0, 0);
    cancel(t.conn, &m, false);
    try testing.expectEqual(@as(?u32, null), t.conn.notifies.items[0].done);
    // One flagged signed that doesn't verify is ignored.
    testHeader(&m, .cancel, 0, 0, proto.Flags.async_command);
    wire.put64(&m, 32, async_id);
    wire.put64(&m, 40, 7);
    signMessage(&m, .{ .key = @splat(0x5B), .alg = .cmac });
    cancel(t.conn, &m, false);
    try testing.expectEqual(@as(?u32, null), t.conn.notifies.items[0].done);
    // Unsigned, by its async ID, it ends it, though the session signs
    // (MS-SMB2 3.3.5.16).
    testHeader(&m, .cancel, 0, 0, proto.Flags.async_command);
    wire.put64(&m, 32, async_id);
    wire.put64(&m, 40, 7);
    cancel(t.conn, &m, false);
    try testing.expectEqual(@as(?u32, Status.cancelled), t.conn.notifies.items[0].done);
}

test "a signing session's early errors are signed" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const s = try t.addSession();
    s.protect = .sign;
    s.signing_key = @splat(0x5A);
    var out = Buf.init(testing.allocator);
    defer out.deinit();
    var m: [hdr + 4]u8 = @splat(0);
    t.conn.credits.high = 8;
    const Case = struct { flags: u32, charge: u16, status: u32 };
    // A related first request, and too small a credit charge (a READ of
    // 1 MiB charged one credit).
    var read: [hdr + 49]u8 = @splat(0);
    for ([_]Case{
        .{ .flags = proto.Flags.related_operations, .charge = 0, .status = Status.invalid_parameter },
        .{ .flags = 0, .charge = 1, .status = Status.invalid_parameter },
    }, 0..) |cs, id| {
        const req: []u8 = if (cs.charge == 0) &m else &read;
        testHeader(req, if (cs.charge == 0) .echo else .read, id, 0, cs.flags);
        wire.put64(req, 40, 7);
        wire.put16(req, 6, cs.charge);
        if (cs.charge != 0) wire.put32(req, hdr + 4, 1 << 20);
        signMessage(req, s.signKey());
        out.clear();
        _ = try processChain(t.conn, req, &out);
        const o = out.items();
        try testing.expectEqual(cs.status, statusAt(&out, 0));
        try testing.expect(wire.get32(o, 16) & proto.Flags.signed != 0);
        try testing.expectEqualSlices(u8, &crypto.cmacSigZeroed(&s.signing_key, o), o[48..64]);
    }
    // One that doesn't verify gets no signature.
    testHeader(&m, .echo, 2, 0, proto.Flags.related_operations);
    wire.put64(&m, 40, 7);
    signMessage(&m, .{ .key = @splat(0x5B), .alg = .cmac });
    out.clear();
    _ = try processChain(t.conn, &m, &out);
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed == 0);
}

/// An FSCTL_SRV_COPYCHUNK_WRITE IOCTL asking to copy `chunks` of
/// `chunk_len` bytes each.
fn copyRequest(b: *Buf, chunks: u32, chunk_len: u32) !void {
    try b.u16_(57);
    try b.u16_(0);
    try b.u32_(proto.Fsctl.srv_copychunk_write);
    try b.bytes(&@as([16]u8, @splat(0xFF))); // FileId
    try b.u32_(hdr + 56); // InputOffset
    try b.u32_(32 + chunks * 24); // InputCount
    try b.u32_(0);
    try b.u32_(0);
    try b.u32_(0);
    try b.u32_(12); // MaxOutputResponse
    try b.u32_(1); // FSCTL
    try b.u32_(0);
    try b.zeros(24); // SourceKey
    try b.u32_(chunks);
    try b.u32_(0);
    for (0..chunks) |i| {
        try b.u64_(i * chunk_len);
        try b.u64_(i * chunk_len);
        try b.u32_(chunk_len);
        try b.u32_(0);
    }
}

test "one frame's copy requests move at most one request's limit" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    _ = try t.addSession();
    t.conn.credits.high = 8;
    const gpa = testing.allocator;
    var full: Buf = .init(gpa);
    defer full.deinit();
    try copyRequest(&full, 16, 1 << 20); // 16 MiB, the most one may ask
    var small: Buf = .init(gpa);
    defer small.deinit();
    try copyRequest(&small, 1, 4096);
    var f: Buf = .init(gpa);
    defer f.deinit();
    var last: ?usize = null;
    try chainAppend(&f, &last, .ioctl, 0, full.items());
    try chainAppend(&f, &last, .ioctl, 1, small.items());
    // Unrelated, so the second runs whatever the first's status.
    wire.put32(f.items(), last.? + 16, 0);
    var out: Buf = .init(gpa);
    defer out.deinit();
    _ = try processChain(t.conn, f.items(), &out);
    // The first reaches files.zig (no such handle); the second is over
    // the frame's budget.
    try testing.expectEqual(Status.file_closed, statusAt(&out, 0));
    try testing.expectEqual(Status.insufficient_resources, statusAt(&out, wire.get32(out.items(), 20)));
    // Next frame, the budget is whole again.
    out.clear();
    last = null;
    f.clear();
    try chainAppend(&f, &last, .ioctl, 2, small.items());
    _ = try processChain(t.conn, f.items(), &out);
    try testing.expectEqual(Status.file_closed, statusAt(&out, 0));
}

test "a large reply buffer is freed after its frame" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    t.conn.stream = try listener.accept(io);
    defer t.conn.stream.close(io);
    t.conn.credits = .{ .high = Credits.window };
    // A chain of ECHOs whose answers (72 bytes each, padded) pass
    // `max_kept_reply`, and then one ECHO.
    const Chain_ = struct {
        fn echoes(b: *Buf, first: u64, n: usize) !void {
            var last: ?usize = null;
            for (0..n) |i| {
                try chainAppend(b, &last, .echo, first + i, &.{ 4, 0, 0, 0 });
                // Unrelated, each on its own.
                wire.put32(b.items(), last.? + 16, 0);
            }
        }
    };
    var big: Buf = .init(gpa);
    defer big.deinit();
    const n = max_kept_reply / 72 + 16;
    try Chain_.echoes(&big, 0, n);
    var small: Buf = .init(gpa);
    defer small.deinit();
    try Chain_.echoes(&small, n, 1);
    // The client takes each answer, so the writes don't wait on it.
    const Drain = struct {
        fn run(i: Io, s: Io.net.Stream) void {
            var b: [64 * 1024]u8 = undefined;
            var r = s.reader(i, &b);
            _ = r.interface.discardRemaining() catch {};
        }
    };
    var drain = try io.concurrent(Drain.run, .{ io, client });
    defer {
        t.conn.stream.shutdown(io, .both) catch {};
        drain.await(io);
    }

    var out = Buf.init(gpa);
    defer out.deinit();
    try testing.expect(answerFrame(t.conn, big.items(), &out));
    try testing.expectEqual(@as(usize, 0), out.list.capacity);
    try testing.expect(answerFrame(t.conn, small.items(), &out));
    try testing.expectEqual(@as(usize, 0), out.len());
    try testing.expect(out.list.capacity > 0);
}

/// An allocator that fails only its `at`th allocation, and never grows in
/// place, so every growth is an allocation that can fail.
const FailOnce = struct {
    child: Allocator,
    at: usize,
    n: usize = 0,
    failed: bool = false,

    fn allocator(f: *FailOnce) Allocator {
        return .{ .ptr = f, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        defer f.n += 1;
        if (f.n == f.at) {
            f.failed = true;
            return null;
        }
        return f.child.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        return new_len <= m.len and f.child.rawResize(m, a, new_len, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        return if (new_len <= m.len) f.child.rawRemap(m, a, new_len, ra) else null;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const f: *FailOnce = @ptrCast(@alignCast(ctx));
        f.child.rawFree(m, a, ra);
    }
};

test "a request that fails midway answers with just the error body" {
    // Each allocation in turn fails, once, during a SESSION_SETUP whose
    // challenge (long names) outgrows the buffer's first growth, so one
    // failure comes after the body's start.
    const gpa = testing.allocator;
    var neg: [32]u8 = @splat(0);
    @memcpy(neg[0..8], "NTLMSSP\x00");
    wire.put32(&neg, 8, 1);
    wire.put32(&neg, 12, ntlm.Flag.unicode | ntlm.Flag.ntlm | ntlm.Flag.extended_session_security);
    var req: Buf = .init(gpa);
    defer req.deinit();
    try req.zeros(hdr);
    testHeader(req.items(), .session_setup, 0, 0, 0);
    try req.u16_(25);
    try req.u8_(0);
    try req.u8_(proto.SecurityMode.signing_enabled);
    try req.u32_(0);
    try req.u32_(0);
    try req.u16_(hdr + 24);
    try req.u16_(neg.len);
    try req.u64_(0);
    try req.bytes(&neg);

    var errors: usize = 0;
    var i: usize = 0;
    while (true) : (i += 1) {
        var t: TestConn = undefined;
        try t.init();
        defer t.deinit();
        _ = try t.srv.setConfig(.{ .server_name = "hal9000", .workgroup = "perihelion" });
        var once: FailOnce = .{ .child = gpa, .at = i };
        t.conn.gpa = once.allocator();
        defer t.conn.gpa = gpa;
        var out = Buf.init(gpa);
        defer out.deinit();
        const done = if (processChain(t.conn, req.items(), &out)) |_| true else |_| false;
        if (!once.failed) break;
        if (!done or statusAt(&out, 0) == Status.more_processing_required) continue;
        // An error body: StructureSize 9, no context, no data.
        const o = out.items();
        try testing.expectEqual(@as(usize, hdr + 9), o.len);
        try testing.expectEqual(@as(u16, 9), wire.get16(o, hdr));
        try testing.expectEqual(@as(u32, 0), wire.get32(o, hdr + 4));
        errors += 1;
    }
    try testing.expect(errors > 2);
}

/// A file request's body: `fixed`, then `tail`.
fn fidBody(b: *Buf, fixed: []const u8, tail: []const u8) !void {
    b.clear();
    try b.bytes(fixed);
    try b.bytes(tail);
}

/// A request on the test's file (with data) or, with `dir`, its share's
/// root, whose FileId goes at `fid_at` in `body`; and the status it gets
/// with memory to spare.
const OomCase = struct { cmd: Command, dir: bool = false, status: u32 = Status.success, fid_at: usize = 8, body: []const u8 };

/// One request of each file command and info class.
fn oomCases(gpa: Allocator) ![]OomCase {
    var list: std.ArrayList(OomCase) = .empty;
    errdefer {
        for (list.items) |x| gpa.free(x.body);
        list.deinit(gpa);
    }
    var b: Buf = .init(gpa);
    defer b.deinit();
    const Add = struct {
        fn one(l: *std.ArrayList(OomCase), g: Allocator, x: *Buf, c: OomCase) !void {
            const body = try g.dupe(u8, x.items());
            errdefer g.free(body);
            var case = c;
            case.body = body;
            try l.append(g, case);
        }
    };
    var fixed: [64]u8 = @splat(0);
    // READ 16 bytes at 2; WRITE "dave" at 4; FLUSH; LOCK one range.
    wire.put16(&fixed, 0, 49);
    wire.put32(&fixed, 4, 16);
    wire.put64(&fixed, 8, 2);
    try fidBody(&b, fixed[0..49], "");
    try Add.one(&list, gpa, &b, .{ .cmd = .read, .fid_at = 16, .body = undefined });
    @memset(&fixed, 0);
    wire.put16(&fixed, 0, 49);
    wire.put16(&fixed, 2, hdr + 48);
    wire.put32(&fixed, 4, 4);
    wire.put64(&fixed, 8, 4);
    try fidBody(&b, fixed[0..48], "dave");
    try Add.one(&list, gpa, &b, .{ .cmd = .write, .fid_at = 16, .body = undefined });
    @memset(&fixed, 0);
    wire.put16(&fixed, 0, 24);
    try fidBody(&b, fixed[0..24], "");
    try Add.one(&list, gpa, &b, .{ .cmd = .flush, .body = undefined });
    @memset(&fixed, 0);
    wire.put16(&fixed, 0, 48);
    wire.put16(&fixed, 2, 1);
    wire.put64(&fixed, 24, 0);
    wire.put64(&fixed, 32, 8);
    wire.put32(&fixed, 40, proto.LockFlags.exclusive | proto.LockFlags.fail_immediately);
    try fidBody(&b, fixed[0..48], "");
    try Add.one(&list, gpa, &b, .{ .cmd = .lock, .body = undefined });
    // CREATE of the file under a V2 lease (its handle written at
    // SmbCreateFlags, which is ignored).
    try createBody(&b, "art.txt", false);
    b.list.items[3] = proto.OplockLevel.lease;
    try b.alignTo(8);
    wire.put32(b.items(), 48, @intCast(hdr + b.len()));
    wire.put32(b.items(), 52, 24 + 52);
    try b.u32_(0);
    try b.u16_(16);
    try b.u16_(4);
    try b.u16_(0);
    try b.u16_(24);
    try b.u32_(52);
    try b.bytes("RqLs");
    try b.zeros(4);
    try b.bytes(&@as([16]u8, @splat(0xA1)));
    try b.u32_(proto.LeaseState.read_caching);
    try b.zeros(32);
    try Add.one(&list, gpa, &b, .{ .cmd = .create, .body = undefined });
    // IOCTL: a resume key.
    @memset(&fixed, 0);
    wire.put16(&fixed, 0, 57);
    wire.put32(&fixed, 4, proto.Fsctl.srv_request_resume_key);
    wire.put32(&fixed, 24, hdr + 56);
    wire.put32(&fixed, 44, 64);
    wire.put32(&fixed, 48, 1);
    try fidBody(&b, fixed[0..56], "");
    try Add.one(&list, gpa, &b, .{ .cmd = .ioctl, .body = undefined });
    // QUERY_INFO: all, the file system's full size, security.
    for ([_][2]u8{ .{ proto.InfoType.file, proto.FileInfo.all }, .{ proto.InfoType.filesystem, proto.FsInfo.full_size }, .{ proto.InfoType.security, 0 } }) |q| {
        @memset(&fixed, 0);
        wire.put16(&fixed, 0, 41);
        fixed[2] = q[0];
        fixed[3] = q[1];
        wire.put32(&fixed, 4, 4096);
        wire.put32(&fixed, 16, 7);
        try fidBody(&b, fixed[0..40], "");
        try Add.one(&list, gpa, &b, .{ .cmd = .query_info, .fid_at = 24, .body = undefined });
    }
    // SET_INFO: end of file, times, and a rename.
    const target = "moved.txt";
    var data: Buf = .init(gpa);
    defer data.deinit();
    for ([_]u8{ proto.FileInfo.end_of_file, proto.FileInfo.basic, proto.FileInfo.rename }) |class| {
        data.clear();
        switch (class) {
            proto.FileInfo.end_of_file => try data.u64_(3),
            proto.FileInfo.basic => {
                try data.zeros(8);
                try data.u64_(proto.unixToNt(1_000_000_000, 0));
                try data.u64_(proto.unixToNt(1_000_000_000, 0));
                try data.zeros(16);
            },
            else => {
                try data.zeros(16);
                try data.u32_(@intCast(wire.utf16Len(target)));
                _ = try data.utf16(target);
            },
        }
        @memset(&fixed, 0);
        wire.put16(&fixed, 0, 33);
        fixed[2] = proto.InfoType.file;
        fixed[3] = class;
        wire.put32(&fixed, 4, @intCast(data.len()));
        wire.put16(&fixed, 8, hdr + 32);
        try fidBody(&b, fixed[0..32], data.items());
        try Add.one(&list, gpa, &b, .{ .cmd = .set_info, .fid_at = 16, .body = undefined });
    }
    // On the directory: a listing and a CHANGE_NOTIFY, which pends.
    @memset(&fixed, 0);
    wire.put16(&fixed, 0, 33);
    fixed[2] = proto.FileInfo.id_both_directory;
    wire.put16(&fixed, 24, hdr + 32);
    wire.put16(&fixed, 26, 2);
    wire.put32(&fixed, 28, 4096);
    try fidBody(&b, fixed[0..32], "*\x00");
    try Add.one(&list, gpa, &b, .{ .cmd = .query_directory, .dir = true, .body = undefined });
    @memset(&fixed, 0);
    wire.put16(&fixed, 0, 32);
    wire.put32(&fixed, 4, 4096);
    wire.put32(&fixed, 24, 0x17);
    try fidBody(&b, fixed[0..32], "");
    try Add.one(&list, gpa, &b, .{ .cmd = .change_notify, .dir = true, .status = Status.pending, .body = undefined });
    // And CLOSE, last.
    @memset(&fixed, 0);
    wire.put16(&fixed, 0, 24);
    try fidBody(&b, fixed[0..24], "");
    try Add.one(&list, gpa, &b, .{ .cmd = .close, .body = undefined });
    return list.toOwnedSlice(gpa);
}

/// A CREATE request's body for `name` (a directory with `dir`).
fn createBody(b: *Buf, name: []const u8, dir: bool) !void {
    b.clear();
    try b.u16_(57);
    try b.zeros(22);
    try b.u32_(if (dir) proto.Access.read_data else proto.Access.file_all);
    try b.u32_(0);
    try b.u32_(7);
    try b.u32_(if (dir) 1 else 3); // open; open-if
    try b.u32_(if (dir) proto.CreateOptions.directory_file else 0);
    try b.u16_(hdr + 56);
    try b.u16_(@intCast(wire.utf16Len(name)));
    try b.u32_(0);
    try b.u32_(0);
    _ = try b.utf16(name);
    if (name.len == 0) try b.u8_(0);
}

test "each file command survives running out of memory at every allocation" {
    const gpa = testing.allocator;
    var setup: Buf = .init(gpa);
    defer setup.deinit();
    var f: Buf = .init(gpa);
    defer f.deinit();
    var counts: [2]usize = .{ 0, 0 };
    var dropped: usize = 0;
    // The cases' bodies, built once; each round writes its own handles in.
    const cases = try oomCases(gpa);
    defer {
        for (cases) |x| gpa.free(x.body);
        gpa.free(cases);
    }
    for (cases) |case| {
        var i: usize = 0;
        while (true) : (i += 1) {
            var t: TestConn = undefined;
            try t.init();
            defer t.deinit();
            var tmp = testing.tmpDir(.{});
            defer tmp.cleanup();
            try tmp.dir.writeFile(testing.io, .{ .sub_path = "art.txt", .data = "I'm sorry, Dave." });
            try testShare(&t, &tmp);
            t.conn.credits.high = 64;
            // The file and the share's root, with memory to spare.
            var fids: [2][16]u8 = undefined;
            for ([_][]const u8{ "art.txt", "" }, &fids, 0..) |name, *fid, id| {
                try createBody(&setup, name, name.len == 0);
                f.clear();
                var last: ?usize = null;
                try chainAppend(&f, &last, .create, id, setup.items());
                var out: Buf = .init(gpa);
                defer out.deinit();
                _ = try processChain(t.conn, f.items(), &out);
                try testing.expectEqual(Status.success, statusAt(&out, 0));
                fid.* = out.items()[hdr + 64 ..][0..16].*;
            }
            const body = try gpa.dupe(u8, case.body);
            defer gpa.free(body);
            @memcpy(body[case.fid_at..][0..16], &fids[@intFromBool(case.dir)]);
            f.clear();
            var last: ?usize = null;
            try chainAppend(&f, &last, case.cmd, 2, body);
            if (case.cmd == .read or case.cmd == .write) wire.put16(f.items(), 6, 1);

            var once: FailOnce = .{ .child = gpa, .at = i };
            t.conn.gpa = once.allocator();
            t.srv.gpa = once.allocator();
            var out: Buf = .init(once.allocator());
            const ran = processChain(t.conn, f.items(), &out);
            t.conn.gpa = gpa;
            t.srv.gpa = gpa;
            defer {
                out.gpa = gpa;
                out.deinit();
            }
            if (!once.failed) {
                _ = try ran;
                try testing.expectEqual(case.status, statusAt(&out, 0));
                break;
            }
            // Out of memory, the connection drops (as `serve` does when
            // processing fails), or the request fails with
            // STATUS_INSUFFICIENT_RESOURCES, or its failure is absorbed
            // (`counts[0]`).
            if (ran) |_| {
                const st = statusAt(&out, 0);
                if (st != Status.insufficient_resources and st != case.status) {
                    std.debug.print("{s} at allocation {d}: status 0x{x}\n", .{ @tagName(case.cmd), i, st });
                    return error.TestUnexpectedResult;
                }
                counts[@intFromBool(st == Status.insufficient_resources)] += 1;
            } else |e| {
                try testing.expectEqual(error.OutOfMemory, e);
                dropped += 1;
            }
        }
    }
    // Failures inside the commands reach the client as a status; those in
    // the chain's own buffers (its first and last allocations) drop it.
    try testing.expect(counts[1] > cases.len and dropped > 0);
}

test "a connection holds at most max_notifies pending notifies" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testShare(&t, &tmp);
    t.conn.credits.high = 8;
    const base: Notify = .{ .async_id = 0, .msg_id = 9, .session_id = 7, .tree_id = 3, .volatile_id = 1, .dir_path = undefined, .watch_tree = false, .protection = .none };
    for (0..max_notifies) |_| {
        var n = base;
        n.dir_path = try gpa.dupeSentinel(u8, "/srv/data", 0);
        _ = try t.conn.queueNotify(n);
    }
    var n = base;
    n.dir_path = try gpa.dupeSentinel(u8, "/srv/data", 0);
    try testing.expectError(error.TooManyNotifies, t.conn.queueNotify(n));
    gpa.free(n.dir_path);

    // A CHANGE_NOTIFY past the limit fails, and keeps nothing.
    var b: Buf = .init(gpa);
    defer b.deinit();
    try createBody(&b, "", true);
    var f: Buf = .init(gpa);
    defer f.deinit();
    var last: ?usize = null;
    try chainAppend(&f, &last, .create, 0, b.items());
    var notify: [32]u8 = @splat(0xFF);
    wire.put16(&notify, 0, 32);
    wire.put16(&notify, 2, 0);
    wire.put32(&notify, 4, 4096);
    wire.put32(&notify, 24, 0x17);
    wire.put32(&notify, 28, 0);
    try chainAppend(&f, &last, .change_notify, 1, &notify);
    var out: Buf = .init(gpa);
    defer out.deinit();
    _ = try processChain(t.conn, f.items(), &out);
    try testing.expectEqual(Status.success, statusAt(&out, 0));
    try testing.expectEqual(Status.insufficient_resources, statusAt(&out, wire.get32(out.items(), 20)));
    try testing.expectEqual(@as(usize, max_notifies), t.conn.notifies.items.len);
}

test "pending notifies follow a renamed directory" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const base: Notify = .{ .async_id = 0, .msg_id = 9, .session_id = 7, .tree_id = 3, .volatile_id = 1, .dir_path = undefined, .watch_tree = false, .protection = .none };
    // By handle, whatever the spelling: 1 and 2 are the renamed
    // directory's opens; 3 is another directory's, spelled alike.
    for ([_][]const u8{ "/srv/a", "/srv/A", "/srv/a" }, [_]u64{ 1, 2, 3 }) |p, id| {
        var n = base;
        n.volatile_id = id;
        n.dir_path = try gpa.dupeSentinel(u8, p, 0);
        _ = try t.conn.queueNotify(n);
    }
    t.conn.renameNotifies(&.{ 1, 2 }, "/srv/b");
    try testing.expectEqualStrings("/srv/b", t.conn.notifies.items[0].dir_path);
    try testing.expectEqualStrings("/srv/b", t.conn.notifies.items[1].dir_path);
    try testing.expectEqualStrings("/srv/a", t.conn.notifies.items[2].dir_path);
}

test "a change completes a notify on any spelling of its directory" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const base: Notify = .{ .async_id = 0, .msg_id = 9, .session_id = 7, .tree_id = 3, .volatile_id = 1, .dir_path = undefined, .watch_tree = false, .protection = .none };
    var n = base;
    n.dir_path = try gpa.dupeSentinel(u8, "/srv/Data", 0);
    _ = try t.conn.queueNotify(n);
    n = base;
    n.dir_path = try gpa.dupeSentinel(u8, "/srv/PUB", 0);
    n.watch_tree = true;
    _ = try t.conn.queueNotify(n);
    // Held for their interims, so completing only marks them.
    t.conn.completeNotifies("/srv/data", t.conn);
    t.conn.completeNotifies("/srv/pub/inner", t.conn);
    for (t.conn.notifies.items) |x| try testing.expectEqual(@as(?u32, Status.notify_enum_dir), x.done);
}

test "another connection's change never waits on a watcher's socket" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    t.conn.stream = try listener.accept(io);
    defer t.conn.stream.close(io);
    _ = try t.conn.queueNotify(.{ .async_id = 0, .msg_id = 9, .session_id = 7, .tree_id = 3, .volatile_id = 1, .dir_path = try gpa.dupeSentinel(u8, "/srv/data", 0), .watch_tree = false, .protection = .none });
    t.conn.releaseHeld();

    // The watcher's writer is stuck (as on a client that stopped reading).
    t.conn.write_mutex.lockUncancelable(io);
    var other: Conn = .{ .gpa = gpa, .srv = &t.srv, .id = 2, .stream = undefined };
    t.conn.completeNotifies("/srv/data", &other);
    try testing.expectEqual(@as(usize, 0), t.conn.notifies.items.len);
    // Returned without writing; the completion goes out once it can.
    t.conn.write_mutex.unlock(io);
    var buf: [4 + 64 + 9]u8 = undefined;
    var r = client.reader(io, &.{});
    try r.interface.readSliceAll(&buf);
    try testing.expectEqual(Status.notify_enum_dir, wire.get32(&buf, 4 + 8));
    try testing.expectEqual(@as(u64, 9), wire.get64(&buf, 4 + 24));
    // The sender task ends once the outbox is empty.
    try t.srv.group.await(io);
    try testing.expectEqual(@as(u32, 1), t.conn.refs.load(.acquire));
}

test "a lease break that can't be queued shuts the holder's connection down" {
    // docs/reference.md, Protocol, Lease breaks: no memory, or max_breaks
    // already waiting.
    const Why = enum { no_memory, full };
    for (std.enums.values(Why)) |why| {
        var t: TestConn = undefined;
        try t.init();
        defer t.deinit();
        const io = testing.io;
        const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
        var listener = try addr.listen(io, .{});
        defer listener.deinit(io);
        const client = try listener.socket.address.connect(io, .{ .mode = .stream });
        defer client.close(io);
        t.conn.stream = try listener.accept(io);
        defer t.conn.stream.close(io);
        const b: LeaseBreak = .{ .key = @splat(0x5c), .epoch = 0 };
        switch (why) {
            .no_memory => {
                var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
                t.conn.gpa = fa.allocator();
                t.conn.postBreak(b);
                t.conn.gpa = testing.allocator;
                try testing.expectEqual(@as(usize, 0), t.conn.breaks.items.len);
            },
            .full => {
                // A sender is taken to be running, stuck, so none starts.
                t.conn.posting = true;
                for (0..max_breaks) |_| t.conn.postBreak(b);
                try testing.expectEqual(@as(usize, 0), t.srv.event_count);
                t.conn.postBreak(b);
                try testing.expectEqual(@as(usize, max_breaks), t.conn.breaks.items.len);
                t.conn.posting = false;
            },
        }
        try testing.expectEqual(@as(usize, 1), t.srv.event_count);
        const logged = t.srv.events[0].msgStr();
        try testing.expect(std.mem.startsWith(u8, logged, "dropped: a lease break couldn't be queued: "));
        // The client reads the end of the stream, not a stale cache.
        var r = client.reader(io, &.{});
        var one: [1]u8 = undefined;
        try testing.expectError(error.EndOfStream, r.interface.readSliceAll(&one));
    }
}

test "an AES-GMAC session signs by MS-SMB2 3.1.4.1, and leaves its interims unsigned" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testShare(&t, &tmp);
    const s = t.conn.sessions.get(7).?;
    s.protect = .sign;
    s.sign_alg = .gmac;
    s.signing_key = @splat(0x5A);
    t.conn.credits.high = 8;
    var out = Buf.init(gpa);
    defer out.deinit();

    // The nonce, built here as the spec words it, and GCM's tag over the
    // message with its Signature field zeroed.
    const want = struct {
        fn tag(key: [16]u8, msg: []const u8) ![16]u8 {
            var n: [12]u8 = undefined;
            @memcpy(n[0..8], msg[24..32]);
            var role: u32 = 0;
            if (wire.get32(msg, 16) & proto.Flags.server_to_redir != 0) role |= 1;
            if (wire.get16(msg, 12) == @backingInt(Command.cancel)) role |= 2;
            std.mem.writeInt(u32, n[8..12], role, .little);
            const copy = try testing.allocator.dupe(u8, msg);
            defer testing.allocator.free(copy);
            @memset(copy[48..64], 0);
            var t_: [16]u8 = undefined;
            std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(&.{}, &t_, &.{}, copy, n, key);
            return t_;
        }
    };

    // A request signed so; a CANCEL's nonce differs from its target's.
    var echo: [hdr + 4]u8 = @splat(0);
    testHeader(&echo, .echo, 0, 0, 0);
    wire.put64(&echo, 40, 7);
    wire.put16(&echo, hdr, 4);
    signMessage(&echo, s.signKey());
    try testing.expectEqualSlices(u8, &(try want.tag(s.signing_key, &echo)), echo[48..64]);
    var cancel_req: [hdr + 4]u8 = @splat(0);
    testHeader(&cancel_req, .cancel, 0, 0, 0);
    try testing.expect(!std.mem.eql(u8, &(try want.tag(s.signing_key, &cancel_req)), &(try want.tag(s.signing_key, &echo))));
    try testing.expectEqualSlices(u8, &(try want.tag(s.signing_key, &cancel_req)), &signature(s.signKey(), &cancel_req));

    // An AES-CMAC signature doesn't verify on it.
    var tree: [hdr + 4]u8 = @splat(0);
    testHeader(&tree, .tree_disconnect, 1, 0, 0);
    wire.put64(&tree, 40, 7);
    wire.put32(&tree, 36, 3);
    wire.put16(&tree, hdr, 4);
    signMessage(&tree, .{ .key = s.signing_key, .alg = .cmac });
    out.clear();
    _ = try processChain(t.conn, &tree, &out);
    try testing.expectEqual(Status.access_denied, statusAt(&out, 0));

    // A CHANGE_NOTIFY's interim goes unsigned; its completion will be
    // signed with AES-GMAC.
    var create: Buf = .init(gpa);
    defer create.deinit();
    try create.zeros(hdr);
    testHeader(create.items(), .create, 2, 0, 0);
    wire.put64(create.items(), 40, 7);
    wire.put32(create.items(), 36, 3);
    try create.u16_(57);
    try create.zeros(22);
    try create.u32_(proto.Access.read_data);
    try create.u32_(0);
    try create.u32_(7);
    try create.u32_(1); // open
    try create.u32_(proto.CreateOptions.directory_file);
    try create.u16_(hdr + 56);
    try create.u16_(0);
    try create.u32_(0);
    try create.u32_(0);
    try create.u8_(0);
    signMessage(create.items(), s.signKey());
    out.clear();
    _ = try processChain(t.conn, create.items(), &out);
    try testing.expectEqual(Status.success, statusAt(&out, 0));
    // The response is signed the same way, as the server.
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed != 0);
    try testing.expectEqualSlices(u8, &(try want.tag(s.signing_key, out.items())), out.items()[48..64]);
    const fid = out.items()[hdr + 64 ..][0..16].*;
    var notify: [hdr + 32]u8 = @splat(0);
    testHeader(&notify, .change_notify, 3, 0, 0);
    wire.put64(&notify, 40, 7);
    wire.put32(&notify, 36, 3);
    wire.put16(&notify, hdr, 32);
    wire.put32(&notify, hdr + 4, 4096);
    @memcpy(notify[hdr + 8 ..][0..16], &fid);
    wire.put32(&notify, hdr + 24, 0x17);
    signMessage(&notify, s.signKey());
    out.clear();
    _ = try processChain(t.conn, &notify, &out);
    try testing.expectEqual(Status.pending, statusAt(&out, 0));
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed == 0);
    try testing.expectEqual(@as(usize, 1), t.conn.notifies.items.len);
    const k = t.conn.notifies.items[0].protection.sign;
    try testing.expectEqual(SignAlg.gmac, k.alg);
}

test "an AES-CMAC session leaves its interims unsigned too" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testShare(&t, &tmp);
    const s = t.conn.sessions.get(7).?;
    s.protect = .sign;
    s.sign_alg = .cmac;
    s.signing_key = @splat(0x5A);
    t.conn.credits.high = 8;
    var out = Buf.init(gpa);
    defer out.deinit();
    var create: Buf = .init(gpa);
    defer create.deinit();
    try create.zeros(hdr);
    testHeader(create.items(), .create, 1, 0, 0);
    wire.put64(create.items(), 40, 7);
    wire.put32(create.items(), 36, 3);
    try create.u16_(57);
    try create.zeros(22);
    try create.u32_(proto.Access.read_data);
    try create.u32_(0);
    try create.u32_(7);
    try create.u32_(1); // open
    try create.u32_(proto.CreateOptions.directory_file);
    try create.u16_(hdr + 56);
    try create.u16_(0);
    try create.u32_(0);
    try create.u32_(0);
    try create.u8_(0);
    signMessage(create.items(), s.signKey());
    _ = try processChain(t.conn, create.items(), &out);
    try testing.expectEqual(Status.success, statusAt(&out, 0));
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed != 0);
    const fid = out.items()[hdr + 64 ..][0..16].*;
    var notify: [hdr + 32]u8 = @splat(0);
    testHeader(&notify, .change_notify, 2, 0, 0);
    wire.put64(&notify, 40, 7);
    wire.put32(&notify, 36, 3);
    wire.put16(&notify, hdr, 32);
    wire.put32(&notify, hdr + 4, 4096);
    @memcpy(notify[hdr + 8 ..][0..16], &fid);
    wire.put32(&notify, hdr + 24, 0x17);
    signMessage(&notify, s.signKey());
    out.clear();
    _ = try processChain(t.conn, &notify, &out);
    try testing.expectEqual(Status.pending, statusAt(&out, 0));
    try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed == 0);
    try testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), out.items()[48..64]);
}

test "a notify completed in its own compound waits for the interim" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testShare(&t, &tmp);
    t.conn.credits.high = 8;

    var create: Buf = .init(gpa);
    defer create.deinit();
    try create.u16_(57);
    try create.zeros(22);
    try create.u32_(proto.Access.read_data); // FILE_LIST_DIRECTORY
    try create.u32_(0);
    try create.u32_(7);
    try create.u32_(1); // open
    try create.u32_(proto.CreateOptions.directory_file);
    try create.u16_(hdr + 56);
    try create.u16_(0);
    try create.u32_(0);
    try create.u32_(0);
    try create.u8_(0);
    var notify: [32]u8 = @splat(0xFF);
    wire.put16(&notify, 0, 32);
    wire.put16(&notify, 2, 0);
    wire.put32(&notify, 4, 4096);
    wire.put32(&notify, 24, 0x17); // name, attributes, size, last write
    wire.put32(&notify, 28, 0);
    var close_body: [24]u8 = @splat(0xFF);
    wire.put16(&close_body, 0, 24);
    wire.put16(&close_body, 2, 0);
    wire.put32(&close_body, 4, 0);

    var f: Buf = .init(gpa);
    defer f.deinit();
    var last: ?usize = null;
    try chainAppend(&f, &last, .create, 0, create.items());
    try chainAppend(&f, &last, .change_notify, 1, &notify);
    try chainAppend(&f, &last, .close, 2, &close_body);
    var out: Buf = .init(gpa);
    defer out.deinit();
    // Nothing is written while the chain runs (the test connection has no
    // socket); the CLOSE's cleanup waits for the interim.
    _ = try processChain(t.conn, f.items(), &out);
    const second = wire.get32(out.items(), 20);
    const third = second + wire.get32(out.items(), second + 20);
    try testing.expectEqual(Status.success, statusAt(&out, 0));
    try testing.expectEqual(Status.pending, statusAt(&out, second));
    try testing.expectEqual(Status.success, statusAt(&out, third));
    try testing.expectEqual(@as(usize, 1), t.conn.notifies.items.len);
    const held = t.conn.notifies.items[0];
    try testing.expect(held.held);
    try testing.expectEqual(@as(?u32, Status.notify_cleanup), held.done);
}

test "a client trickling a frame is dropped at the frame's deadline" {
    const gpa = testing.allocator;
    const io = testing.io;
    var th: TestHost = .{ .gpa = gpa };
    defer th.deinit();
    var srv: Server = try .init(gpa, io, th.host(), .{ .server_name = "hal9000" });
    defer srv.deinit();
    // Each byte comes well within `io_timeout`, so only a deadline for the
    // whole frame ends it (the sign-in deadline is a minute off).
    srv.io_timeout = .{ .raw = .fromMilliseconds(300), .clock = .awake };
    srv.frame_rate = 1 << 20;
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    try srv.adopt(try listener.accept(io));
    defer {
        srv.stop();
        srv.wait() catch {};
    }
    const start: Io.Clock.Timestamp = .now(io, .awake);
    var wbuf: [16]u8 = undefined;
    var w = client.writer(io, &wbuf);
    try w.interface.writeAll(&.{ 0, 0, 0, 100 });
    try w.interface.flush();
    // A byte every 50 ms would take 5 s; give up after 2.
    var sent: usize = 0;
    while (sent < 40) : (sent += 1) {
        try io.sleep(.fromMilliseconds(50), .awake);
        w.interface.writeByte(0xFE) catch break;
        w.interface.flush() catch break;
    }
    // Ended, or reset by the bytes sent after the end.
    var buf: [1]u8 = undefined;
    var r = client.reader(io, &buf);
    if (r.interface.takeByte()) |_| return error.TestUnexpectedResult else |e| switch (e) {
        error.EndOfStream, error.ReadFailed => {},
    }
    const took = start.untilNow(io).raw.toMilliseconds();
    try testing.expect(took >= 250 and took < 1500);
}

test "a client taking a frame slowly is dropped at the frame's deadline" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    t.conn.stream = try listener.accept(io);
    defer t.conn.stream.close(io);
    // 12 MiB, far past the socket buffers, by 325 ms; read at about
    // 1.3 MB/s, each write makes progress well within `io_timeout`, so
    // only the frame's deadline ends it.
    t.srv.io_timeout = .{ .raw = .fromMilliseconds(200), .clock = .awake };
    t.srv.frame_rate = 96 << 20;
    const big = try gpa.alloc(u8, 12 << 20);
    defer gpa.free(big);
    @memset(big, 0x42);
    const Slow = struct {
        fn read(i: Io, s: Io.net.Stream, done: *std.atomic.Value(bool)) usize {
            var b: [64 * 1024]u8 = undefined;
            var r = s.reader(i, &.{});
            var got: usize = 0;
            while (!done.load(.acquire)) {
                const n = r.interface.readSliceShort(&b) catch return got;
                if (n == 0) return got;
                got += n;
                i.sleep(.fromMilliseconds(50), .awake) catch return got;
            }
            return got;
        }
    };
    var done: std.atomic.Value(bool) = .init(false);
    var reader = try io.concurrent(Slow.read, .{ io, client, &done });
    const start: Io.Clock.Timestamp = .now(io, .awake);
    const res = t.conn.writeFrame(big, null);
    const took = start.untilNow(io).raw.toMilliseconds();
    done.store(true, .release);
    _ = reader.await(io);
    try testing.expectError(error.WriteFailed, res);
    try testing.expect(took < 2000);
    // Logged once, saying why.
    try testing.expectEqual(@as(usize, 1), t.srv.event_count);
    try testing.expectEqualStrings("dropped: a write timed out", t.srv.events[0].msgStr());
    // The socket was shut down: what is left to read ends.
    var rb: [64 * 1024]u8 = undefined;
    var r = client.reader(io, &rb);
    _ = try r.interface.discardRemaining();
}

test "a failed write is logged once, with its cause" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const io = testing.io;
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    t.conn.stream = try listener.accept(io);
    defer t.conn.stream.close(io);
    // The client is gone; writing to it fails (at once, or once the reset
    // comes back).
    client.close(io);
    const msg: [hdr]u8 = @splat(0);
    for (0..100) |_| {
        t.conn.writeFrame(&msg, null) catch break;
        try io.sleep(.fromMilliseconds(5), .awake);
    } else return error.TestUnexpectedResult;
    // Later writes, such as notifies completed at stop, fail unlogged.
    try testing.expectError(error.WriteFailed, t.conn.writeFrame(&msg, null));
    try testing.expectEqual(@as(usize, 1), t.srv.event_count);
    const logged = t.srv.events[0].msgStr();
    try testing.expect(std.mem.startsWith(u8, logged, "dropped while writing: "));
    try testing.expect(std.mem.indexOf(u8, logged, "WriteFailed") == null);
}

/// `msg` sealed in a transform frame for session `sid`.
fn sealFrame(cipher: Cipher, key: [16]u8, sid: u64, msg: []const u8) ![]u8 {
    const f = try testing.allocator.alloc(u8, transform_size + msg.len);
    seal(testing.io, cipher, key, sid, msg, f[0..transform_size], f[transform_size..]);
    return f;
}

test "seal and unseal round-trip with both ciphers" {
    const msg = "open the pod bay doors, hal";
    for ([_]Cipher{ .aes128_gcm, .aes128_ccm }) |cipher| {
        const f = try sealFrame(cipher, @splat(9), 7, msg);
        defer testing.allocator.free(f);
        try testing.expectEqual(@as(u64, 7), wire.get64(f, 44));
        try testing.expectEqual(@as(u32, msg.len), wire.get32(f, 36));
        var p: [msg.len]u8 = undefined;
        try unseal(cipher, @splat(9), f, &p);
        try testing.expectEqualStrings(msg, &p);
        try testing.expectError(error.AuthenticationFailed, unseal(cipher, @splat(8), f, &p));
        f[44] ^= 1; // the header is associated data
        try testing.expectError(error.AuthenticationFailed, unseal(cipher, @splat(9), f, &p));
    }
}

test "encrypted requests: decryption, sealed replies, and refusals" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();
    const s = try t.addSession();
    s.protect = .seal;
    s.dec_key = @splat(1);
    s.enc_key = @splat(2);
    t.conn.neg.cipher = .aes128_ccm;
    var out = Buf.init(testing.allocator);
    defer out.deinit();
    var m: [hdr + 4]u8 = @splat(0);
    var id: u64 = 0;

    // A plain request on an encrypting session is refused.
    testHeader(&m, .tree_disconnect, id, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    _ = try handleFrame(t.conn, &m, &out);
    id += 1;
    try testing.expectEqual(Status.access_denied, statusAt(&out, 0));

    // Sealed with the client's key, it reaches the handler, and the reply
    // is to be sealed with the server's key, unsigned.
    for ([_]Cipher{ .aes128_ccm, .aes128_gcm }) |cipher| {
        t.conn.neg.cipher = cipher;
        out.clear();
        testHeader(&m, .tree_disconnect, id, 0, 0);
        wire.put64(&m, 40, 7);
        wire.put32(&m, 36, 9);
        const f = try sealFrame(cipher, s.dec_key, 7, &m);
        defer testing.allocator.free(f);
        const r = try handleFrame(t.conn, f, &out);
        id += 1;
        try testing.expect(r.keep);
        try testing.expectEqual(@as(u64, 7), r.seal.?.session_id);
        try testing.expectEqualSlices(u8, &s.enc_key, &r.seal.?.key);
        try testing.expectEqual(Status.network_name_deleted, statusAt(&out, 0));
        try testing.expect(wire.get32(out.items(), 16) & proto.Flags.signed == 0);
    }

    // Tampering, a wrong key, an unknown session, a size mismatch, a request
    // naming another session, and no cipher each close the connection.
    testHeader(&m, .tree_disconnect, id, 0, 0);
    wire.put64(&m, 40, 7);
    wire.put32(&m, 36, 9);
    const good = try sealFrame(t.conn.neg.cipher.?, s.dec_key, 7, &m);
    defer testing.allocator.free(good);
    const f = try testing.allocator.dupe(u8, good);
    defer testing.allocator.free(f);
    f[transform_size + 5] ^= 1;
    try testing.expectError(error.DecryptionFailed, handleFrame(t.conn, f, &out));
    const wrong = try sealFrame(t.conn.neg.cipher.?, s.enc_key, 7, &m);
    defer testing.allocator.free(wrong);
    try testing.expectError(error.DecryptionFailed, handleFrame(t.conn, wrong, &out));
    @memcpy(f, good);
    wire.put64(f, 44, 8);
    try testing.expectError(error.UnknownSession, handleFrame(t.conn, f, &out));
    @memcpy(f, good);
    wire.put32(f, 36, m.len - 1);
    try testing.expectError(error.Malformed, handleFrame(t.conn, f, &out));
    wire.put64(&m, 40, 8);
    const other = try sealFrame(t.conn.neg.cipher.?, s.dec_key, 7, &m);
    defer testing.allocator.free(other);
    try testing.expectError(error.SessionMismatch, handleFrame(t.conn, other, &out));
    const saved = t.conn.neg.cipher;
    t.conn.neg.cipher = null;
    try testing.expectError(error.NoCipher, handleFrame(t.conn, good, &out));
    t.conn.neg.cipher = saved;
    s.anonymous = true;
    try testing.expectError(error.UnknownSession, handleFrame(t.conn, good, &out));
    s.anonymous = false;

    // An encrypted LOGOFF frees the session, and the reply keeps its key.
    out.clear();
    testHeader(&m, .logoff, id, 0, 0);
    wire.put64(&m, 40, 7);
    const lo = try sealFrame(t.conn.neg.cipher.?, s.dec_key, 7, &m);
    defer testing.allocator.free(lo);
    const r = try handleFrame(t.conn, lo, &out);
    try testing.expectEqual(Status.success, statusAt(&out, 0));
    try testing.expectEqual(@as(u32, 0), t.conn.sessions.count());
    try testing.expectEqualSlices(u8, &@as([16]u8, @splat(2)), &r.seal.?.key);
}

test "fuzz: frames, compound chains, and credits" {
    var t: TestConn = undefined;
    try t.init();
    defer t.deinit();

    var echo2: [72 + 68]u8 = @splat(0);
    testHeader(echo2[0..], .echo, 0, 72, 0);
    wire.put16(&echo2, hdr, 4);
    testHeader(echo2[72..], .echo, 1, 0, proto.Flags.related_operations);
    wire.put16(&echo2, 72 + hdr, 4);
    var td_logoff: [72 + 68]u8 = @splat(0);
    testHeader(td_logoff[0..], .tree_disconnect, 0, 72, 0);
    wire.put64(&td_logoff, 40, 7);
    wire.put32(&td_logoff, 36, 3);
    testHeader(td_logoff[72..], .logoff, 1, 0, proto.Flags.related_operations);
    var cancel_msg: [hdr + 4]u8 = @splat(0);
    testHeader(&cancel_msg, .cancel, 0, 0, proto.Flags.async_command);
    wire.put64(&cancel_msg, 40, 7);
    var smb1: [35 + 11]u8 = @splat(0);
    @memcpy(smb1[0..5], "\xFFSMB\x72");
    wire.put16(&smb1, 33, 11);
    @memcpy(smb1[35..], "\x02SMB 2.???\x00");
    const sealed = try sealFrame(.aes128_gcm, @splat(1), 7, &echo2);
    defer testing.allocator.free(sealed);
    // Two copy-chunk IOCTLs, unrelated, so the frame's copy budget
    // (`copyBytes`) parses both.
    var copies: Buf = .init(testing.allocator);
    defer copies.deinit();
    {
        var big: Buf = .init(testing.allocator);
        defer big.deinit();
        try copyRequest(&big, 16, 1 << 20);
        var small: Buf = .init(testing.allocator);
        defer small.deinit();
        try copyRequest(&small, 2, 4096);
        var last: ?usize = null;
        try chainAppend(&copies, &last, .ioctl, 0, big.items());
        try chainAppend(&copies, &last, .ioctl, 1, small.items());
        wire.put32(copies.items(), last.? + 16, 0);
    }
    const seeds = [_][]const u8{ &echo2, &td_logoff, &cancel_msg, &smb1, sealed, copies.items() };

    try @import("../shared/fuzz.zig").run(&t, struct {
        fn one(tc: *TestConn, in: []const u8) !void {
            (try tc.addSession()).dec_key = @splat(1);
            defer tc.dropSessions();
            tc.conn.neg.cipher = .aes128_gcm;
            tc.conn.credits = .{ .high = Credits.window };
            var out = Buf.init(testing.allocator);
            defer out.deinit();
            _ = handleFrame(tc.conn, in, &out) catch return;
        }
    }.one, &seeds);
}

test "a notify's wipe leaves no key copy" {
    var n: Notify = undefined;
    @memset(std.mem.asBytes(&n.protection), 0x5c);
    n.wipe();
    for (std.mem.asBytes(&n.protection)) |b| try testing.expectEqual(@as(u8, 0), b);
}
