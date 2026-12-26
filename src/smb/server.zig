//! The server, shared by SMB connection tasks and the host: its lifecycle
//! (`start`, `adopt`, `stop`), configuration snapshot, live connection
//! registry, the table of open file nodes (share modes, delete-pending,
//! byte-range locks), an activity log ring, and the view of who is signed in
//! to what (`activity`, a snapshot; activity_json.zig serializes it).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const host_mod = @import("host.zig");
const Host = host_mod.Host;
const Share = host_mod.Share;
const Kick = host_mod.Kick;
const Level = host_mod.Level;
const conn_mod = @import("conn.zig");
const Conn = conn_mod.Conn;
const Open = conn_mod.Open;
const activity_json = @import("activity_json.zig");
const accept = @import("../shared/accept.zig");
const vfs = @import("vfs.zig");
const fold = @import("../shared/fold.zig");
const secret = @import("../shared/secret.zig");

/// The settings a host chooses. `setConfig` copies them.
pub const Config = struct {
    /// NetBIOS name shown to clients (upper-cased; at most 15 characters).
    server_name: []const u8,
    workgroup: []const u8 = "WORKGROUP",
    signing_required: bool = true,
    /// Every session must encrypt.
    encrypt: bool = false,

    pub fn free(cfg: Config, gpa: Allocator) void {
        gpa.free(cfg.server_name);
        gpa.free(cfg.workgroup);
    }
};

/// A file's identity, which keys its node.
pub const NodeKey = vfs.Ident;

pub const Lock = struct {
    off: u64,
    len: u64,
    exclusive: bool,
    owner: *Open,

    pub fn overlaps(l: Lock, off: u64, len: u64) bool {
        if (len == 0 or l.len == 0) return false;
        // Inclusive last bytes, so a range ending at byte 2^64 - 1 has one.
        const a_last = l.off +| (l.len - 1);
        const b_last = off +| (len - 1);
        return l.off <= b_last and off <= a_last;
    }
};

/// A lease on a file (MS-SMB2 3.3.1.4), held by one connection under one
/// lease key, by the opens there that name it (`Open.lease_key`); it ends
/// with the last of them. Scoped to the connection rather than the
/// client's GUID: with no multichannel or durable handles, a
/// connection's opens end with it.
pub const Lease = struct {
    conn: *Conn,
    key: [16]u8,
    /// `READ_CACHING` is held, the only caching zsmbd grants; false once
    /// broken, until an open asks again.
    read: bool,
    /// Asked for with a V2 context, so answered with one, epochs counted.
    v2: bool,
    epoch: u16,
    /// The ParentLeaseKey of the V2 context that made it, echoed in each
    /// reply (MS-SMB2 3.3.5.9.11).
    parent: ?[16]u8 = null,
};

/// A file system object that has at least one open handle: the state its
/// opens share. It has no path: each open keeps its own (`Open.path`),
/// since hard links, bind mounts, and spellings name one file many ways.
pub const Node = struct {
    key: NodeKey,
    is_dir: bool,
    opens: std.ArrayList(*Open) = .empty,
    locks: std.ArrayList(Lock) = .empty,
    /// At most one per open, and `max_node_leases` per connection.
    leases: std.ArrayList(Lease) = .empty,
    /// How many of `leases` hold `READ_CACHING`, or are about to; written
    /// under the server lock, read without it, so a change to a file
    /// nobody caches takes no lock (`files.beginChange`).
    reads: std.atomic.Value(u32) = .init(0),
    /// Changes to the data under way, each past its lease breaks but not
    /// yet done; while any is, no read lease is granted, since its holder
    /// could cache what's about to change and hear no break. Changed
    /// without the server lock.
    changing: std.atomic.Value(u32) = .init(0),
    /// A delete is pending: the host path of the name to remove at the
    /// last close, that of the open that asked (`Open.namePath`), so one
    /// hard link's delete removes no other.
    delete_path: ?[:0]u8 = null,

    pub fn deletePending(n: *const Node) bool {
        return n.delete_path != null;
    }
};

pub const Event = struct {
    time_ms: i64,
    conn_id: u64,
    kind: EventKind,
    msg: [200]u8,
    msg_len: u8,

    pub fn kindStr(e: *const Event) []const u8 {
        return @tagName(e.kind);
    }
    pub fn msgStr(e: *const Event) []const u8 {
        return e.msg[0..e.msg_len];
    }
};

/// What an event is about, as the activity view and the host's log name it.
pub const EventKind = host_mod.EventKind;

/// The counters at one moment.
pub const Counters = struct {
    connections_now: u64 = 0,
    connections_total: u64 = 0,
    bytes_in: u64 = 0,
    bytes_out: u64 = 0,
    data_read: u64 = 0,
    data_written: u64 = 0,
    requests: u64 = 0,
    logon_failures: u64 = 0,
};

/// The activity view at one moment (`Server.activity`): the server, its
/// connections with their sessions and trees, the event log (oldest
/// first), and the counters. Past `Server.max_activity_rows`, sessions
/// and trees are left out: each connection's `sessions_omitted` and each
/// session's `trees_omitted` count them (a left-out session's trees
/// aside), and `truncated` says whether any were. Everything is in
/// `arena`; free it with `deinit`.
pub const Activity = struct {
    arena: std.heap.ArenaAllocator,
    /// The server's NetBIOS name.
    name: []const u8,
    /// The port `Server.start` listens on; 0 without one.
    port: u16,
    start_ms: i64,
    now_ms: i64,
    connections: []Connection,
    truncated: bool,
    events: []Event,
    counters: Counters,

    pub const Connection = struct {
        id: u64,
        /// The client's address and port.
        peer: []const u8,
        connected_ms: i64,
        /// Its file, directory, and pipe opens (`IPC$` included).
        opens: u32,
        sessions: []Session,
        sessions_omitted: u32,
    };

    pub const Session = struct {
        id: u64,
        /// Empty for an anonymous session.
        user: []const u8,
        anonymous: bool,
        since_ms: i64,
        trees: []Tree,
        trees_omitted: u32,
    };

    pub const Tree = struct {
        id: u32,
        share: []const u8,
        read_only: bool,
        since_ms: i64,
    };

    pub fn deinit(a: *Activity) void {
        a.arena.deinit();
    }
};

/// A share root held open for the trees that reach it (`Server.holdRoot`).
const HeldRoot = struct {
    dev: u64,
    ino: u64,
    /// The physical path it was opened by, owned: some file systems
    /// (overlayfs without `xino`, some FUSE mounts) give two directories
    /// one device and inode.
    path: []u8,
    fd: vfs.Fd,
    trees: usize,
};

/// One row of the activity view: a valid session or one of its trees. The
/// rows mirror `Conn.sessions`, which only the connection's thread may read.
const Watch = struct {
    conn_id: u64,
    session_id: u64,
    since_ms: i64,
    row: Row,

    const Row = union(enum) {
        /// `user` is empty for an anonymous session. `digest` is
        /// `Server.hashDigest` of the NT hash it signed in with (zeros when
        /// anonymous), so `reconcileUser` sees a changed password without
        /// keeping the hash.
        session: struct { user: []const u8, digest: [32]u8 },
        /// `path` is the share's path as configured when the client
        /// connected.
        tree: struct { id: u32, share: []const u8, path: []const u8, read_only: bool },
    };

    /// Which rows `dropWatch` removes: a connection's, a session's (with
    /// its trees), or one tree's.
    const Scope = union(enum) {
        conn: u64,
        session: struct { conn: u64, session: u64 },
        tree: struct { conn: u64, session: u64, tree: u32 },

        fn connId(scope: Scope) u64 {
            return switch (scope) {
                .conn => |c| c,
                .session => |s| s.conn,
                .tree => |t| t.conn,
            };
        }
    };

    fn in(w: *const Watch, scope: Scope) bool {
        return switch (scope) {
            .conn => |c| w.conn_id == c,
            .session => |s| w.conn_id == s.conn and w.session_id == s.session,
            .tree => |t| w.conn_id == t.conn and w.session_id == t.session and w.row == .tree and w.row.tree.id == t.tree,
        };
    }

    /// Whether this is the row of an anonymous session.
    fn anonymous(w: *const Watch) bool {
        return w.row == .session and w.row.session.user.len == 0;
    }

    /// Frees the row's strings; the caller wipes the row itself.
    fn free(w: Watch, gpa: Allocator) void {
        switch (w.row) {
            .session => |s| gpa.free(s.user),
            .tree => |t| {
                gpa.free(t.share);
                gpa.free(t.path);
            },
        }
    }

    /// One connection's rows. Session rows hold digests, so no buffer is
    /// given back unwiped: growth and freeing go through `secret`, and
    /// removal (`Server.dropWatch`) wipes the slots it leaves.
    const Rows = std.ArrayList(Watch);

    /// Frees and wipes every row of `rows`, and its buffer.
    fn freeRows(rows: *Rows, gpa: Allocator) void {
        for (rows.items) |w| w.free(gpa);
        secret.deinit(Watch, gpa, rows);
    }
};

/// The process's soft descriptor limit (RLIMIT_NOFILE), or 1,024, Linux's
/// usual one, when it can't be read. libsmbd only reads it; raising it is
/// the embedder's call.
pub fn descriptorLimit() u64 {
    return if (std.posix.getrlimit(.NOFILE)) |r| r.cur else |_| 1024;
}

/// Descriptors kept from file opens beyond each connection's socket: the
/// listeners, the host's (a control socket and its clients, its files and
/// log), and those a CREATE, a listing, or a copy takes for a moment.
pub const descriptor_reserve = 64;

/// File and directory opens every connection together may hold under a
/// descriptor limit of `nofile` with up to `conns` connections: what a
/// socket per connection and `descriptor_reserve` leave, so `accept`
/// still works for everyone; yet a quarter at least, for a limit too low
/// for that many sockets anyway.
pub fn fileLimitFor(nofile: u64, conns: usize) usize {
    const n: usize = @intCast(@min(nofile, std.math.maxInt(usize)));
    return @max(n -| (conns + descriptor_reserve), n / 4);
}

/// What `max_host_connections` and the failed-logon budget count a peer as:
/// an IPv4 address (an IPv4-mapped IPv6 one included), or an IPv6 /64,
/// since one host is usually given a whole /64 and can pick any address in
/// it.
pub const HostKey = union(enum) {
    ip4: [4]u8,
    ip6: [8]u8,

    pub fn of(a: Io.net.IpAddress) HostKey {
        return switch (a) {
            .ip4 => |x| .{ .ip4 = x.bytes },
            .ip6 => |x| if (std.mem.eql(u8, x.bytes[0..12], &ip4_mapped))
                .{ .ip4 = x.bytes[12..16].* }
            else
                .{ .ip6 = x.bytes[0..8].* },
        };
    }

    /// The prefix of an IPv4-mapped IPv6 address, ::ffff:0:0/96.
    const ip4_mapped: [12]u8 = @as([10]u8, @splat(0)) ++ [_]u8{ 0xff, 0xff };

    fn eql(a: HostKey, b: HostKey) bool {
        return switch (a) {
            .ip4 => |x| b == .ip4 and std.mem.eql(u8, &x, &b.ip4),
            .ip6 => |x| b == .ip6 and std.mem.eql(u8, &x, &b.ip6),
        };
    }
};

/// Whether two peers count as the same host (the port aside).
fn sameHost(a: Io.net.IpAddress, b: Io.net.IpAddress) bool {
    return HostKey.of(a).eql(.of(b));
}

test "peers count per IPv4 address and per IPv6 /64" {
    const P = struct {
        fn ip(s: []const u8) !Io.net.IpAddress {
            return Io.net.IpAddress.parse(s, 445);
        }
    };
    try testing.expect(sameHost(try P.ip("192.0.2.1"), try .parse("192.0.2.1", 50000)));
    try testing.expect(!sameHost(try P.ip("192.0.2.1"), try P.ip("192.0.2.2")));
    try testing.expect(sameHost(try P.ip("2001:db8:1:2::1"), try P.ip("2001:db8:1:2:ffff:1:2:3")));
    try testing.expect(!sameHost(try P.ip("2001:db8:1:2::1"), try P.ip("2001:db8:1:3::1")));
    try testing.expect(sameHost(try P.ip("::ffff:192.0.2.1"), try P.ip("192.0.2.1")));
    try testing.expect(!sameHost(try P.ip("::ffff:192.0.2.1"), try P.ip("::ffff:192.0.2.2")));
    try testing.expect(!sameHost(try P.ip("::1"), try P.ip("127.0.0.1")));
}

/// `s` made safe to log: client-chosen names (user, workstation) could hold
/// newlines or terminal escapes that forge log lines, so control characters
/// become `?`; a message cut at the buffer's end loses its partial last
/// character; and each byte of any other invalid UTF-8 sequence (a host's
/// Latin-1 share path, say) becomes `?`, so the text is UTF-8 throughout,
/// its length unchanged.
fn cleanText(s: []u8) []u8 {
    var i: usize = 0;
    while (i < s.len) {
        const b = s[i];
        if (b < 0x80) {
            if (b < 0x20 or b == 0x7f) s[i] = '?';
            i += 1;
            continue;
        }
        const n = std.unicode.utf8ByteSequenceLength(b) catch 0;
        // A character cut short at the end: its lead and the rest are
        // continuation bytes.
        if (n > s.len - i and b >= 0xC0) {
            for (s[i + 1 ..]) |x| {
                if (x & 0xC0 != 0x80) break;
            } else return s[0..i];
        }
        const valid = n != 0 and n <= s.len - i and if (std.unicode.utf8Decode(s[i..][0..n])) |_| true else |_| false;
        if (valid) {
            i += n;
        } else {
            s[i] = '?';
            i += 1;
        }
    }
    return s;
}

test "log text loses control characters and cut characters" {
    var a = "hal\n[0] auth: admin logged on\x1b[2J".*;
    try std.testing.expectEqualStrings("hal?[0] auth: admin logged on?[2J", cleanText(&a));
    var b = "caf\xc3".*;
    try std.testing.expectEqualStrings("caf", cleanText(&b));
    var c = "caf\xc3\xa9".*;
    try std.testing.expectEqualStrings("caf\xc3\xa9", cleanText(&c));
    var d = "\xe2\x98".*;
    try std.testing.expectEqualStrings("", cleanText(&d));
    // Latin-1, an overlong slash, and a surrogate, not at the end.
    var e = "caf\xe9 \xc0\xaf \xed\xa0\x80 ok".*;
    try std.testing.expectEqualStrings("caf? ?? ??? ok", cleanText(&e));
}

/// Take `n` bytes of `room`, if there are that many.
fn takeRoom(room: *usize, n: usize) bool {
    if (n > room.*) return false;
    room.* -= n;
    return true;
}

pub const Stats = struct {
    connections_total: std.atomic.Value(u64) = .init(0),
    bytes_in: std.atomic.Value(u64) = .init(0),
    bytes_out: std.atomic.Value(u64) = .init(0),
    data_read: std.atomic.Value(u64) = .init(0),
    data_written: std.atomic.Value(u64) = .init(0),
    requests: std.atomic.Value(u64) = .init(0),
    logon_failures: std.atomic.Value(u64) = .init(0),
};

/// Which files with more than one hard link a server refuses to open.
pub const LinkedFiles = enum {
    /// Every one: root may read and write any file, so a link from
    /// anywhere on the volume would be served.
    refuse,
    /// Those whose directory someone other than root or the server's user
    /// can write (`trust.linksTrusted`), who could have linked in a file
    /// of the server's user's from elsewhere; links the server's user made
    /// are served.
    refuse_where_others_write,
};

/// Directories one share root path may hold at once (`holdRoot`): the
/// one it names, and those it named before, while trees still use them.
pub const max_roots_per_path = 8;

pub const Server = struct {
    gpa: Allocator,
    io: Io,
    host: Host,
    guid: [16]u8,
    /// Keys `hashDigest`; random per server, so a digest can't be matched
    /// against one precomputed from a guessed password.
    digest_key: [32]u8,
    start_ms: i64,
    /// The port `start` listens on, for the activity view; 0 before.
    smb_port: u16 = 0,
    /// The accept loop and one task per connection.
    group: Io.Group = .init,
    /// Set when `stop` has finished.
    stopped: Io.Event = .unset,

    /// Protects everything below.
    mutex: Io.Mutex = .init,
    cfg: Config,
    /// No connection starts once set.
    stopping: bool = false,
    /// `max_connections`, lowered by tests.
    conn_limit: usize = max_connections,
    /// `max_host_connections`, lowered by tests.
    host_conn_limit: usize = max_host_connections,
    /// How long a failed logon (a wrong password or unknown user) waits
    /// before its answer, after the host's previous one (`logonWait`;
    /// shortened by tests).
    logon_delay: Io.Duration = .fromMilliseconds(500),
    /// When each host's latest failed logon is answered, for hosts with
    /// one still waiting or in the future (`logonWait`).
    logon_slots: std.ArrayList(LogonSlot) = .empty,
    /// Counts `reconcileUser` calls, each before it looks the user up, so
    /// a logon that saw it change since its own lookup checks the hash
    /// again (`userEpoch`).
    user_epoch: u64 = 0,
    /// How long a client may take to send a frame at all after logging off
    /// its last session, and, beyond its size at `frame_rate`, to send a
    /// frame once its first byte came, or take one written to it
    /// (shortened by tests).
    io_timeout: Io.Clock.Duration = default_timeout,
    /// `min_frame_rate`, raised by tests.
    frame_rate: u64 = min_frame_rate,
    /// How long a client has from accept to sign in or reach a guest share,
    /// whatever it sends meanwhile (shortened by tests).
    signin_timeout: Io.Clock.Duration = default_timeout,
    conns: std.ArrayList(*Conn) = .empty,
    nodes: std.AutoHashMapUnmanaged(NodeKey, *Node) = .empty,
    /// File and directory opens of every connection, those being made
    /// included (`takeFile`).
    files: usize = 0,
    /// How many `files` may be: null until the first file open, which
    /// reads RLIMIT_NOFILE (`fileLimitFor`); lowered by tests.
    file_limit: ?usize = null,
    events: [512]Event = undefined,
    event_head: usize = 0,
    event_count: usize = 0,
    /// The activity view's rows by connection ID, each connection's in the
    /// order they came, so dropping or listing a connection's rows costs
    /// only its own, however many other connections hold (`Watch.Rows`).
    watch: std.AutoArrayHashMapUnmanaged(u64, Watch.Rows) = .empty,
    /// Rows the activity view's upkeep has looked at, counted in tests
    /// only, so they can check its cost.
    watch_visits: usize = 0,

    /// Which files with more than one hard link opens refuse, so that a
    /// local user who links one in from elsewhere on the share's volume
    /// (which needs no permission on it on macOS, or on Linux without
    /// fs.protected_hardlinks) can't have it served. Null, the default,
    /// asks at each open (`linkedFiles`), so a host that drops root after
    /// `init` (`serve --run-as`) gets the rule for its user; tests set it.
    linked_files: ?LinkedFiles = null,
    /// Bumped by every directory rename, under the lock: a rename that walked
    /// to its names before the lock checks it there, and walks again if
    /// another rename (of a directory on its path) came between.
    renames: u64 = 0,
    /// Share roots held open, one per directory, for the trees reaching it.
    roots: std.ArrayList(HeldRoot) = .empty,
    stats: Stats = .{},
    next_id: std.atomic.Value(u64) = .init(1),

    /// A server that serves nothing until `start` or `adopt`. It must not
    /// move after that.
    pub fn init(gpa: Allocator, io: Io, host: Host, cfg: Config) Allocator.Error!Server {
        var srv: Server = .{
            .gpa = gpa,
            .io = io,
            .host = host,
            .guid = undefined,
            .digest_key = undefined,
            .start_ms = Io.Clock.real.now(io).toMilliseconds(),
            .cfg = .{ .server_name = &.{}, .workgroup = &.{} },
        };
        io.random(&srv.guid);
        io.random(&srv.digest_key);
        // This frame's copy, once returned (or abandoned).
        defer std.crypto.secureZero(u8, &srv.digest_key);
        _ = try srv.setConfig(cfg);
        return srv;
    }

    /// Frees the server; after `stop`, if it was started.
    pub fn deinit(srv: *Server) void {
        srv.cfg.free(srv.gpa);
        srv.conns.deinit(srv.gpa);
        srv.nodes.deinit(srv.gpa);
        for (srv.watch.values()) |*rows| Watch.freeRows(rows, srv.gpa);
        srv.watch.deinit(srv.gpa);
        srv.logon_slots.deinit(srv.gpa);
        for (srv.roots.items) |r| {
            vfs.closeFd(r.fd);
            srv.gpa.free(r.path);
        }
        srv.roots.deinit(srv.gpa);
        std.crypto.secureZero(u8, &srv.digest_key);
    }

    /// Which files with other hard links opens refuse (see
    /// `linked_files`): as root, all; else those in directories others
    /// can write.
    pub fn linkedFiles(srv: *const Server) LinkedFiles {
        return srv.linked_files orelse if (std.c.geteuid() == 0) .refuse else .refuse_where_others_write;
    }

    /// Hold share root `path` open for a tree, so resolving a name beneath
    /// it starts at a descriptor rather than walking the root from `/`
    /// again (`vfs.resolveAt`). One descriptor serves every tree that
    /// reaches the same directory (device, inode, and path), counted against the
    /// server's opens; a directory the root's path no longer names (a share
    /// moved, or its root replaced) gets its own. Release with
    /// `releaseRoot`.
    pub fn holdRoot(srv: *Server, path: []const u8) (vfs.Error || error{TooManyOpens})!vfs.Fd {
        const fd = try vfs.openStrict(path);
        const i = vfs.statFd(fd) catch |e| {
            vfs.closeFd(fd);
            return e;
        };
        srv.lock();
        defer srv.unlock();
        var same_path: usize = 0;
        for (srv.roots.items) |*r| if (std.mem.eql(u8, r.path, path)) {
            if (r.dev == i.dev and r.ino == i.ino) {
                vfs.closeFd(fd);
                r.trees += 1;
                return r.fd;
            }
            same_path += 1;
        };
        // Directories a root's path named before, still held by their
        // trees: a client of an outer share replacing a nested share's
        // root over and over could otherwise hold one per tree it connects.
        if (same_path >= max_roots_per_path) {
            vfs.closeFd(fd);
            return error.TooManyOpens;
        }
        const limit = srv.file_limit orelse fileLimitFor(descriptorLimit(), srv.conn_limit);
        srv.file_limit = limit;
        if (srv.files >= limit) {
            vfs.closeFd(fd);
            return error.TooManyOpens;
        }
        const owned = srv.gpa.dupe(u8, path) catch {
            vfs.closeFd(fd);
            return error.OutOfMemory;
        };
        srv.roots.append(srv.gpa, .{ .dev = i.dev, .ino = i.ino, .path = owned, .fd = fd, .trees = 1 }) catch {
            srv.gpa.free(owned);
            vfs.closeFd(fd);
            return error.OutOfMemory;
        };
        srv.files += 1;
        return fd;
    }

    /// A tree is done with root descriptor `fd` (`holdRoot`); the last
    /// closes it.
    pub fn releaseRoot(srv: *Server, fd: vfs.Fd) void {
        srv.lock();
        defer srv.unlock();
        for (srv.roots.items, 0..) |*r, k| if (r.fd == fd) {
            r.trees -= 1;
            if (r.trees == 0) {
                vfs.closeFd(r.fd);
                srv.gpa.free(r.path);
                _ = srv.roots.swapRemove(k);
                srv.files -= 1;
            }
            return;
        };
    }

    /// Root descriptors held, for tests.
    pub fn heldRoots(srv: *Server) usize {
        srv.lock();
        defer srv.unlock();
        return srv.roots.items.len;
    }

    /// A keyed SHA-256 of NT hash `nt`, which a session keeps in place of
    /// the hash, so `reconcileUser` can tell that its password changed.
    pub fn hashDigest(srv: *const Server, nt: *const [16]u8) [32]u8 {
        var h: std.crypto.auth.hmac.sha2.HmacSha256 = .init(&srv.digest_key);
        // Its buffer holds the NT hash, and its outer pad the key.
        defer std.crypto.secureZero(u8, std.mem.asBytes(&h));
        h.update(nt);
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }

    /// When a host's latest failed logon is answered, and when this run
    /// of its slots began (`logonRelease` gives back only to its own).
    pub const LogonSlot = struct { host: HostKey, at: Io.Timestamp, since: Io.Timestamp };

    /// Takes a slot for a logon from `host` at `now` (awake clock), before
    /// its proof is checked: how long it waits if it fails, until
    /// `logon_delay` after the same host's previous slot, so a host's
    /// failures are answered at most one per `logon_delay` however many
    /// connections it opens (its proofs are checked as they come, so a
    /// burst is checked at once, but each failure is learned only at its
    /// slot, and guesses average one per `logon_delay`). Null, taking nothing, when that is past `by`
    /// (the connection's sign-in deadline): the proof isn't checked at
    /// all, so connections dropped at their deadline can't each check a
    /// guess. A logon that doesn't fail gives its slot back
    /// (`logonRelease`). A connection without a host (a test's) waits
    /// `logon_delay`.
    pub fn logonWait(srv: *Server, host: ?HostKey, now: Io.Timestamp, by: ?Io.Timestamp) ?Io.Duration {
        const key = host orelse return srv.logon_delay;
        srv.lock();
        defer srv.unlock();
        // Hosts whose last answer is past wait no more than anyone.
        var i: usize = 0;
        while (i < srv.logon_slots.items.len) {
            if (srv.logon_slots.items[i].at.compare(.lte, now)) {
                _ = srv.logon_slots.swapRemove(i);
            } else i += 1;
        }
        for (srv.logon_slots.items) |*s| if (s.host.eql(key)) {
            const at = s.at.addDuration(srv.logon_delay);
            if (by) |b| if (at.compare(.gt, b)) return null;
            s.at = at;
            return now.durationTo(at);
        };
        if (by) |b| if (now.addDuration(srv.logon_delay).compare(.gt, b)) return null;
        // Each slot is a host with a failure answered in the future, so a
        // connection's worth bounds them; past that, a host just waits.
        if (srv.logon_slots.items.len < max_connections)
            srv.logon_slots.append(srv.gpa, .{ .host = key, .at = now.addDuration(srv.logon_delay), .since = now }) catch {};
        return srv.logon_delay;
    }

    /// A logon from `host` that took a slot at `taken` (`logonWait`'s
    /// `now`) didn't fail: the host's queue is one `logon_delay` shorter,
    /// unless its slots ran out since and a newer run began, which owes
    /// this logon nothing.
    pub fn logonRelease(srv: *Server, host: ?HostKey, taken: Io.Timestamp) void {
        const key = host orelse return;
        srv.lock();
        defer srv.unlock();
        for (srv.logon_slots.items) |*s| if (s.host.eql(key)) {
            if (s.since.compare(.gt, taken)) return;
            s.at = s.at.addDuration(.{ .nanoseconds = -srv.logon_delay.nanoseconds });
            return;
        };
    }

    pub fn nowMs(srv: *Server) i64 {
        return Io.Clock.real.now(srv.io).toMilliseconds();
    }

    pub fn newId(srv: *Server) u64 {
        return srv.next_id.fetchAdd(1, .monotonic);
    }

    pub fn lock(srv: *Server) void {
        srv.mutex.lockUncancelable(srv.io);
    }
    pub fn unlock(srv: *Server) void {
        srv.mutex.unlock(srv.io);
    }

    /// Count a file or directory open about to take a descriptor; false
    /// when every connection's together are at the limit. The open gives
    /// it back on close; one never made, with `putFile`.
    pub fn takeFile(srv: *Server) bool {
        srv.lock();
        defer srv.unlock();
        const limit = srv.file_limit orelse fileLimitFor(descriptorLimit(), srv.conn_limit);
        srv.file_limit = limit;
        if (srv.files >= limit) return false;
        srv.files += 1;
        return true;
    }

    /// Give back a `takeFile` whose open was never made.
    pub fn putFile(srv: *Server) void {
        srv.lock();
        defer srv.unlock();
        srv.files -= 1;
    }

    /// Replaces the settings. NEGOTIATE uses them from then on; a session
    /// keeps the signing rule its NEGOTIATE promised. Returns how many
    /// connections a tightened setting dropped. Fails only if memory runs
    /// out, copying the settings (which then don't apply) or finding the
    /// connections a tightened setting shuts out (they apply even so).
    pub fn setConfig(srv: *Server, cfg: Config) Allocator.Error!usize {
        const name = try srv.gpa.dupe(u8, cfg.server_name);
        for (name) |*ch| ch.* = std.ascii.toUpper(ch.*);
        // No errdefer: once swapped in, `name` belongs to `srv.cfg`.
        const wg = srv.gpa.dupe(u8, cfg.workgroup) catch |e| {
            srv.gpa.free(name);
            return e;
        };
        srv.lock();
        const old = srv.cfg;
        srv.cfg = .{ .server_name = name, .workgroup = wg, .signing_required = cfg.signing_required, .encrypt = cfg.encrypt };
        srv.unlock();
        defer old.free(srv.gpa);
        // A tightened setting shuts out clients that met the old one, so
        // they reconnect under the new: every client whose NEGOTIATE didn't
        // require signing once it is required (its guests could reach
        // shares, its users don't sign), and every signed-in client once
        // encryption is.
        const ids = try srv.staleOnSettings(srv.gpa, !old.signing_required and cfg.signing_required, !old.encrypt and cfg.encrypt);
        defer srv.gpa.free(ids);
        const n = srv.kickAll(ids);
        if (n > 0) srv.log(0, .smb, "settings tightened: {d} connection(s) dropped", .{n});
        return n;
    }

    /// Connections a tightened setting shuts out: with `signing`, those
    /// whose NEGOTIATE didn't require signing; with `encryption`, every one
    /// with a session. Caller frees the slice.
    pub fn staleOnSettings(srv: *Server, gpa: Allocator, signing: bool, encryption: bool) Allocator.Error![]u64 {
        srv.lock();
        defer srv.unlock();
        var ids: std.ArrayList(u64) = .empty;
        errdefer ids.deinit(gpa);
        if (signing) for (srv.conns.items) |c| {
            if (c.signing_optional) try ids.append(gpa, c.id);
        };
        if (encryption) for (srv.watch.keys(), srv.watch.values()) |id, rows| {
            for (rows.items) |w| if (w.row == .session) {
                if (std.mem.indexOfScalar(u64, ids.items, id) == null) try ids.append(gpa, id);
                break;
            };
        };
        return ids.toOwnedSlice(gpa);
    }

    /// The signing rule a NEGOTIATE on `c` promises, now: read and recorded
    /// on `c` under one lock, so a `setConfig` requiring signing either
    /// comes first or finds `c` to drop.
    pub fn negotiateSigning(srv: *Server, c: *Conn) bool {
        srv.lock();
        defer srv.unlock();
        c.signing_optional = !srv.cfg.signing_required;
        return srv.cfg.signing_required;
    }

    /// Records session `session_id` that just signed in (`user` empty for
    /// anonymous, `digest` its NT hash's `hashDigest`), sealed or not:
    /// refused if encryption became required since that was decided, as
    /// checking and recording under one lock means a `setConfig` requiring
    /// it either comes first or finds the session to drop.
    pub fn admitSession(srv: *Server, conn_id: u64, session_id: u64, user: []const u8, digest: [32]u8, sealed: bool) error{ OutOfMemory, EncryptionRequired }!void {
        const u = try srv.gpa.dupe(u8, user);
        const w: Watch = .{ .conn_id = conn_id, .session_id = session_id, .since_ms = srv.nowMs(), .row = .{ .session = .{ .user = u, .digest = digest } } };
        errdefer w.free(srv.gpa);
        srv.lock();
        defer srv.unlock();
        if (srv.cfg.encrypt and !sealed) return error.EncryptionRequired;
        try srv.addRow(w);
    }

    /// How many `reconcileUser` calls have begun. A logon reads it before
    /// looking up its NT hash, and again after `admitSession`; if it
    /// changed, a user change may have scanned the rows before the
    /// session's was added, so the logon looks the hash up again and gives
    /// up the session if it differs.
    pub fn userEpoch(srv: *Server) u64 {
        srv.lock();
        defer srv.unlock();
        return srv.user_epoch;
    }

    /// Copy of the current configuration; caller frees with Config.free.
    pub fn configCopy(srv: *Server, gpa: Allocator) !Config {
        srv.lock();
        defer srv.unlock();
        const n = try gpa.dupe(u8, srv.cfg.server_name);
        errdefer gpa.free(n);
        return .{ .server_name = n, .workgroup = try gpa.dupe(u8, srv.cfg.workgroup), .signing_required = srv.cfg.signing_required, .encrypt = srv.cfg.encrypt };
    }

    pub fn signingRequired(srv: *Server) bool {
        srv.lock();
        defer srv.unlock();
        return srv.cfg.signing_required;
    }

    pub fn encryptRequired(srv: *Server) bool {
        srv.lock();
        defer srv.unlock();
        return srv.cfg.encrypt;
    }

    /// Records an event for the activity view and passes it to the host.
    pub fn log(srv: *Server, conn_id: u64, kind: EventKind, comptime fmt: []const u8, args: anytype) void {
        srv.logAt(.info, conn_id, kind, fmt, args);
    }

    pub fn logAt(srv: *Server, level: Level, conn_id: u64, kind: EventKind, comptime fmt: []const u8, args: anytype) void {
        var e: Event = undefined;
        e.time_ms = srv.nowMs();
        e.conn_id = conn_id;
        e.kind = kind;
        const m = cleanText(std.fmt.bufPrint(&e.msg, fmt, args) catch e.msg[0..]);
        e.msg_len = @intCast(m.len);
        srv.host.log(level, conn_id, kind, m);
        srv.lock();
        defer srv.unlock();
        srv.events[srv.event_head] = e;
        srv.event_head = (srv.event_head + 1) % srv.events.len;
        if (srv.event_count < srv.events.len) srv.event_count += 1;
    }

    // ------------------------------------------------------------ lifecycle

    /// Serves the clients that connect to `listener` until `stop`, which the
    /// host calls before closing `listener`.
    pub fn start(srv: *Server, listener: *Io.net.Server) Io.ConcurrentError!void {
        srv.smb_port = listener.socket.address.getPort();
        try srv.group.concurrent(srv.io, acceptLoop, .{ srv, listener });
    }

    /// `io_timeout` and `signin_timeout`: a minute is ample for a client on
    /// a slow link to send a frame or sign in, yet frees a stuck slot soon.
    /// A client whose user takes longer at a password prompt reconnects.
    pub const default_timeout: Io.Clock.Duration = .{ .raw = .fromSeconds(60), .clock = .awake };

    /// The slowest a frame may move, in bytes a second, beyond
    /// `io_timeout`: 16 KiB/s (128 kbit/s) is below any link a client
    /// sends 4 MiB writes on, and a frame of the largest size
    /// (`conn.max_frame`, about 4.06 MiB) then has 60 s plus about 260 s,
    /// some 5.3 min; a small one, about 60 s. A whole frame has one
    /// deadline, so a peer sending or taking a few bytes at a time can hold
    /// its connection, and the writes waiting on it, no longer.
    pub const min_frame_rate = 16 * 1024;

    /// Each connection is a task with its own buffers, so their number is
    /// capped; a client past it is refused at once.
    pub const max_connections = 1024;
    /// Connections from one host (`HostKey`: an IPv4 address or an IPv6
    /// /64), so one host can't take them all. A client uses one or two; NAT
    /// or a VM host can put many behind one.
    pub const max_host_connections = 256;

    fn acceptLoop(srv: *Server, listener: *Io.net.Server) void {
        var last_refusal_ms: i64 = std.math.minInt(i64) / 2;
        while (true) {
            // The rules of the console's and control socket's loops, logged
            // to the host instead.
            const stream = listener.accept(srv.io) catch |e| switch (accept.classify(e)) {
                .stop => return,
                .back_off => {
                    srv.logAt(.warn, 0, .smb, "accept: {s}; retrying in {d} ms", .{ @errorName(e), accept.backoff_ms });
                    srv.io.sleep(.fromMilliseconds(accept.backoff_ms), .awake) catch return;
                    continue;
                },
                .retry => {
                    srv.logAt(.warn, 0, .smb, "accept: {s}", .{@errorName(e)});
                    continue;
                },
            };
            srv.adopt(stream) catch |e| {
                // One line per burst, not one per refused client.
                const now = srv.nowMs();
                if (e != error.TooManyConnections or now - last_refusal_ms > 10_000)
                    srv.logAt(.warn, 0, .smb, "connection not started: {s}", .{@errorName(e)});
                if (e == error.TooManyConnections) last_refusal_ms = now;
                stream.close(srv.io);
            };
        }
    }

    /// Serves one client the host accepted; the server closes `stream`
    /// when the client leaves. On error the host still owns `stream`.
    pub fn adopt(srv: *Server, stream: Io.net.Stream) (Allocator.Error || Io.ConcurrentError || error{ Stopped, TooManyConnections })!void {
        noDelay(stream.socket.handle);
        const c = try srv.gpa.create(Conn);
        c.* = .{ .gpa = srv.gpa, .srv = srv, .id = srv.newId(), .stream = stream };
        c.connected_ms = srv.nowMs();
        c.signin_deadline = .fromNow(srv.io, srv.signin_timeout);
        const peer = std.fmt.bufPrint(&c.peer, "{f}", .{stream.socket.address}) catch c.peer[0..0];
        c.peer_len = @intCast(peer.len);
        c.host = .of(stream.socket.address);
        errdefer srv.gpa.destroy(c);
        // Register and spawn under one lock, so a `stop` either refuses the
        // connection or finds its task in the group: one between the two
        // would return (an empty group's cancel doesn't wait) and leave the
        // task running.
        srv.lock();
        defer srv.unlock();
        if (srv.stopping) return error.Stopped;
        if (srv.conns.items.len >= srv.conn_limit) return error.TooManyConnections;
        var same_host: usize = 0;
        for (srv.conns.items) |x| {
            if (sameHost(x.stream.socket.address, stream.socket.address)) same_host += 1;
        }
        if (same_host >= srv.host_conn_limit) return error.TooManyConnections;
        try srv.conns.append(srv.gpa, c);
        errdefer _ = srv.conns.pop();
        try srv.group.concurrent(srv.io, conn_mod.serve, .{c});
        _ = srv.stats.connections_total.fetchAdd(1, .monotonic);
    }

    /// Sends each reply as soon as it's written. With Nagle's algorithm, a
    /// reply written while a small one is unacknowledged waits for the
    /// client's delayed ACK, about 40 ms. A socket that isn't TCP (a host's
    /// socket pair) refuses the option, which changes nothing.
    fn noDelay(fd: Io.net.Socket.Handle) void {
        if (builtin.os.tag == .windows) return;
        const one: c_int = 1;
        _ = std.posix.system.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one), @sizeOf(c_int));
    }

    /// Stops accepting, drops every client, and returns once their tasks
    /// have finished (their opens closed). Call once, not from a callback.
    pub fn stop(srv: *Server) void {
        srv.lock();
        srv.stopping = true;
        for (srv.conns.items) |c| c.stream.shutdown(srv.io, .both) catch {};
        srv.unlock();
        srv.group.cancel(srv.io);
        srv.stopped.set(srv.io);
    }

    /// Blocks until `stop` has finished.
    pub fn wait(srv: *Server) Io.Cancelable!void {
        return srv.stopped.wait(srv.io);
    }

    pub fn removeConn(srv: *Server, c: *Conn) void {
        srv.lock();
        defer srv.unlock();
        srv.dropWatch(.{ .conn = c.id });
        for (srv.conns.items, 0..) |x, i| if (x == c) {
            _ = srv.conns.swapRemove(i);
            break;
        };
    }

    // ------------------------------------------------------------ activity view

    pub fn watchTree(srv: *Server, conn_id: u64, session_id: u64, tree_id: u32, share: []const u8, path: []const u8, read_only: bool) void {
        const s = srv.gpa.dupe(u8, share) catch return;
        const p = srv.gpa.dupe(u8, path) catch {
            srv.gpa.free(s);
            return;
        };
        srv.addWatch(conn_id, session_id, .{ .tree = .{ .id = tree_id, .share = s, .path = p, .read_only = read_only } });
    }

    pub fn unwatchSession(srv: *Server, conn_id: u64, session_id: u64) void {
        srv.lock();
        defer srv.unlock();
        srv.dropWatch(.{ .session = .{ .conn = conn_id, .session = session_id } });
    }

    pub fn unwatchTree(srv: *Server, conn_id: u64, session_id: u64, tree_id: u32) void {
        srv.lock();
        defer srv.unlock();
        srv.dropWatch(.{ .tree = .{ .conn = conn_id, .session = session_id, .tree = tree_id } });
    }

    /// Adds a row whose strings `srv.gpa` owns, or frees them.
    fn addWatch(srv: *Server, conn_id: u64, session_id: u64, row: Watch.Row) void {
        const w: Watch = .{ .conn_id = conn_id, .session_id = session_id, .since_ms = srv.nowMs(), .row = row };
        srv.lock();
        defer srv.unlock();
        srv.addRow(w) catch w.free(srv.gpa);
    }

    /// Adds `w` to its connection's rows; on failure the caller still owns
    /// its strings. Caller holds the lock.
    fn addRow(srv: *Server, w: Watch) Allocator.Error!void {
        const gop = try srv.watch.getOrPut(srv.gpa, w.conn_id);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        secret.append(Watch, srv.gpa, gop.value_ptr, w) catch |e| {
            if (gop.value_ptr.items.len == 0) srv.dropRows(w.conn_id);
            return e;
        };
    }

    /// Frees and forgets connection `conn_id`'s rows. Caller holds the lock.
    fn dropRows(srv: *Server, conn_id: u64) void {
        var kv = srv.watch.fetchSwapRemove(conn_id) orelse return;
        srv.visit(kv.value.items.len);
        Watch.freeRows(&kv.value, srv.gpa);
    }

    /// Rows held, of every connection; for tests.
    pub fn watchRows(srv: *Server) usize {
        var n: usize = 0;
        for (srv.watch.values()) |rows| n += rows.items.len;
        return n;
    }

    /// Counts `n` rows looked at, in tests (`watch_visits`).
    fn visit(srv: *Server, n: usize) void {
        if (@import("builtin").is_test) srv.watch_visits += n;
    }

    /// Removes the rows in `scope`, looking only at its connection's.
    /// Caller holds the lock.
    fn dropWatch(srv: *Server, scope: Watch.Scope) void {
        const conn_id = scope.connId();
        if (scope == .conn) return srv.dropRows(conn_id);
        const rows = srv.watch.getPtr(conn_id) orelse return;
        // Keep the rows outside `scope` in order, in one pass.
        var kept: usize = 0;
        for (rows.items) |w| {
            srv.visit(1);
            if (w.in(scope)) {
                w.free(srv.gpa);
            } else {
                rows.items[kept] = w;
                kept += 1;
            }
        }
        // The slots the rows moved out of keep no digest.
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(rows.items[kept..]));
        rows.items.len = kept;
        if (kept == 0) srv.dropRows(conn_id);
    }

    /// Bytes of session and tree rows `activity` keeps at most, as
    /// activity_json.zig writes them; clients can open far more (64
    /// sessions of 256 trees a connection). With every connection (about
    /// 200 bytes each) and event (about 500) at its longest, the whole view
    /// stays under about 720 KiB as JSON, within the 1 MiB that zsmbd's
    /// console reads.
    pub const max_activity_rows = 256 * 1024;

    /// The activity view now, allocated with `gpa` (see `Activity`).
    pub fn activity(srv: *Server, gpa: Allocator) Allocator.Error!Activity {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        const now = srv.nowMs();
        srv.lock();
        defer srv.unlock();

        // Each connection's rows grouped by session, in one pass over them:
        // `groups` holds a session row's index and its trees' (scratch,
        // reused per connection).
        var scratch: std.heap.ArenaAllocator = .init(gpa);
        defer scratch.deinit();
        const Group = struct { row: usize, trees: std.ArrayList(usize) };

        var room: usize = max_activity_rows;
        var truncated = false;
        const conns = try a.alloc(Activity.Connection, srv.conns.items.len);
        for (srv.conns.items, conns) |c, *out| {
            _ = scratch.reset(.retain_capacity);
            const sa = scratch.allocator();
            const rows: []const Watch = if (srv.watch.get(c.id)) |r| r.items else &.{};
            var groups: std.ArrayList(Group) = .empty;
            var group_of: std.AutoHashMapUnmanaged(u64, usize) = .empty;
            for (rows, 0..) |r, i| if (r.row == .session) {
                srv.visit(1);
                const gop = try group_of.getOrPut(sa, r.session_id);
                if (gop.found_existing) continue;
                gop.value_ptr.* = groups.items.len;
                try groups.append(sa, .{ .row = i, .trees = .empty });
            };
            for (rows, 0..) |r, i| if (r.row == .tree) {
                srv.visit(1);
                const k = group_of.get(r.session_id) orelse continue;
                try groups.items[k].trees.append(sa, i);
            };

            var sessions: std.ArrayList(Activity.Session) = .empty;
            var sessions_omitted: u32 = 0;
            for (groups.items) |g| {
                const s = rows[g.row];
                if (!takeRoom(&room, activity_json.session_row_bytes + activity_json.textBytes(s.row.session.user))) {
                    sessions_omitted += 1;
                    continue;
                }
                var trees: std.ArrayList(Activity.Tree) = .empty;
                var trees_omitted: u32 = 0;
                for (g.trees.items) |i| {
                    const r = rows[i];
                    const t = r.row.tree;
                    if (!takeRoom(&room, activity_json.tree_row_bytes + activity_json.textBytes(t.share))) {
                        trees_omitted += 1;
                        continue;
                    }
                    try trees.append(a, .{ .id = t.id, .share = try a.dupe(u8, t.share), .read_only = t.read_only, .since_ms = r.since_ms });
                }
                if (trees_omitted > 0) truncated = true;
                try sessions.append(a, .{
                    .id = s.session_id,
                    .user = try a.dupe(u8, s.row.session.user),
                    .anonymous = s.anonymous(),
                    .since_ms = s.since_ms,
                    .trees = trees.items,
                    .trees_omitted = trees_omitted,
                });
            }
            if (sessions_omitted > 0) truncated = true;
            out.* = .{
                .id = c.id,
                .peer = try a.dupe(u8, c.peer[0..c.peer_len]),
                .connected_ms = c.connected_ms,
                // Its table changes only under the lock held here.
                .opens = @intCast(c.opens.map.count()),
                .sessions = sessions.items,
                .sessions_omitted = sessions_omitted,
            };
        }

        const events = try a.alloc(Event, srv.event_count);
        const first = (srv.event_head + srv.events.len - srv.event_count) % srv.events.len;
        for (events, 0..) |*e, k| e.* = srv.events[(first + k) % srv.events.len];
        const name = try a.dupe(u8, srv.cfg.server_name);

        // The arena is copied out last, once nothing more is allocated.
        return .{
            .arena = arena,
            .name = name,
            .port = srv.smb_port,
            .start_ms = srv.start_ms,
            .now_ms = now,
            .connections = conns,
            .truncated = truncated,
            .events = events,
            .counters = srv.counters(),
        };
    }

    /// The counters now. Caller holds the lock.
    fn counters(srv: *Server) Counters {
        return .{
            .connections_now = srv.conns.items.len,
            .connections_total = srv.stats.connections_total.load(.monotonic),
            .bytes_in = srv.stats.bytes_in.load(.monotonic),
            .bytes_out = srv.stats.bytes_out.load(.monotonic),
            .data_read = srv.stats.data_read.load(.monotonic),
            .data_written = srv.stats.data_written.load(.monotonic),
            .requests = srv.stats.requests.load(.monotonic),
            .logon_failures = srv.stats.logon_failures.load(.monotonic),
        };
    }

    /// The counters now.
    pub fn countersNow(srv: *Server) Counters {
        srv.lock();
        defer srv.unlock();
        return srv.counters();
    }

    /// IDs of the connections whose rights on `share` the share as it is now
    /// (`cur`; null when it is gone) no longer allows: a tree opened writable
    /// on a share now read-only, a tree on a share that moved, or an
    /// anonymous session on a share without guests. Relaxing a share makes
    /// none stale, unless `relax` asks for them: `.writable` adds the trees
    /// opened read-only on a share now writable, `.guests` the connections
    /// with an anonymous session on a share now open to guests. Caller frees
    /// the slice.
    pub fn staleOnShare(srv: *Server, gpa: Allocator, share: []const u8, cur: ?Share, relax: Kick) ![]u64 {
        srv.lock();
        defer srv.unlock();
        var ids: std.ArrayList(u64) = .empty;
        errdefer ids.deinit(gpa);
        // A connection's anonymous sessions, gathered once per connection.
        var anonymous: std.ArrayList(u64) = .empty;
        defer anonymous.deinit(gpa);
        for (srv.watch.keys(), srv.watch.values()) |id, rows| {
            anonymous.clearRetainingCapacity();
            for (rows.items) |s| if (s.anonymous()) try anonymous.append(gpa, s.session_id);
            for (rows.items) |w| {
                if (w.row != .tree) continue;
                const t = w.row.tree;
                // As TREE_CONNECT matches names (`host.findShare`).
                if (!fold.eql(t.share, share)) continue;
                const stale = if (cur) |c|
                    (!t.read_only and c.read_only) or !std.mem.eql(u8, t.path, c.path) or
                        (!c.guest_ok and std.mem.indexOfScalar(u64, anonymous.items, w.session_id) != null) or
                        (relax == .writable and t.read_only and !c.read_only)
                else
                    true;
                if (stale) {
                    try ids.append(gpa, id);
                    break;
                }
            }
        }
        // A refused anonymous session has no tree, so it is found by name.
        if (relax == .guests) if (cur) |c| if (c.guest_ok) for (srv.watch.keys(), srv.watch.values()) |id, rows| {
            for (rows.items) |s| if (s.anonymous()) {
                if (std.mem.indexOfScalar(u64, ids.items, id) == null) try ids.append(gpa, id);
                break;
            };
        };
        return ids.toOwnedSlice(gpa);
    }

    /// Call after the host changed (or deleted) share `name`: drops the
    /// connections whose access it now tightens, so each client reconnects
    /// under the new rules (`relax`: see staleOnShare). Returns how many
    /// were dropped.
    /// Fails if the host can't list its shares, or memory runs out.
    pub fn reconcileShare(srv: *Server, name: []const u8, relax: Kick) !usize {
        const shares = try srv.host.listShares(srv.gpa);
        defer host_mod.freeShares(srv.gpa, shares);
        const cur = host_mod.findShare(shares, name);
        const ids = try srv.staleOnShare(srv.gpa, name, cur, relax);
        defer srv.gpa.free(ids);
        const n = srv.kickAll(ids);
        if (n > 0) srv.log(0, .share, "{s} changed: {d} connection(s) dropped", .{ name, n });
        return n;
    }

    /// IDs of the connections with a session of user `name` (any case) that
    /// signed in with an NT hash other than the one `digest` is of
    /// (`hashDigest`); with no digest (no password), every one. Caller
    /// frees the slice.
    pub fn staleOnUser(srv: *Server, gpa: Allocator, name: []const u8, digest: ?[32]u8) ![]u64 {
        srv.lock();
        defer srv.unlock();
        var ids: std.ArrayList(u64) = .empty;
        errdefer ids.deinit(gpa);
        for (srv.watch.keys(), srv.watch.values()) |id, rows| for (rows.items) |w| {
            if (w.row != .session or w.anonymous() or !std.ascii.eqlIgnoreCase(w.row.session.user, name)) continue;
            if (digest) |d| if (std.crypto.timing_safe.eql([32]u8, d, w.row.session.digest)) continue;
            try ids.append(gpa, id);
            break;
        };
        return ids.toOwnedSlice(gpa);
    }

    /// Call after the host changed user `name`: drops their connections
    /// that signed in with another password than the user has now, or all
    /// of them when the user has no SMB password (or no longer exists), so
    /// a changed password shuts out whoever knew the old one. Fails if the
    /// host can't look the user up, or memory runs out.
    pub fn reconcileUser(srv: *Server, name: []const u8) !usize {
        // Before the lookup: a logon whose row this scan misses sees the
        // count change, and looks the hash up again after this one did
        // (`userEpoch`).
        srv.lock();
        srv.user_epoch +%= 1;
        srv.unlock();
        var nt = try srv.host.ntHash(name);
        defer if (nt) |*h| std.crypto.secureZero(u8, h);
        var digest: ?[32]u8 = if (nt) |*h| srv.hashDigest(h) else null;
        defer if (digest) |*d| std.crypto.secureZero(u8, d);
        const ids = try srv.staleOnUser(srv.gpa, name, digest);
        defer srv.gpa.free(ids);
        const n = srv.kickAll(ids);
        if (n > 0) {
            const why = if (digest == null) "lost SMB access" else "changed password";
            srv.log(0, .user, "{s} {s}: {d} connection(s) dropped", .{ name, why, n });
        }
        return n;
    }

    fn kickAll(srv: *Server, ids: []const u64) usize {
        var n: usize = 0;
        for (ids) |id| if (srv.kick(id)) {
            n += 1;
        };
        return n;
    }

    /// Request that a connection be dropped (from the admin UI).
    pub fn kick(srv: *Server, conn_id: u64) bool {
        srv.lock();
        defer srv.unlock();
        for (srv.conns.items) |c| if (c.id == conn_id) {
            c.stream.shutdown(srv.io, .both) catch {};
            return true;
        };
        return false;
    }

    // ------------------------------------------------------------ nodes (caller holds lock)

    pub fn getNode(srv: *Server, key: NodeKey, is_dir: bool) !*Node {
        const gop = try srv.nodes.getOrPut(srv.gpa, key);
        if (gop.found_existing) return gop.value_ptr.*;
        errdefer srv.nodes.removeByPtr(gop.key_ptr);
        const n = try srv.gpa.create(Node);
        n.* = .{ .key = key, .is_dir = is_dir };
        gop.value_ptr.* = n;
        return n;
    }

    pub fn dropNodeIfUnused(srv: *Server, n: *Node) void {
        if (n.opens.items.len != 0) return;
        _ = srv.nodes.remove(n.key);
        n.opens.deinit(srv.gpa);
        n.locks.deinit(srv.gpa);
        n.leases.deinit(srv.gpa);
        if (n.delete_path) |p| srv.gpa.free(p);
        srv.gpa.destroy(n);
    }

    /// Directory opens `ids` (volatile IDs, unique server-wide) moved to
    /// `new`: their pending CHANGE_NOTIFYs, on every connection, follow.
    pub fn dirRenamed(srv: *Server, ids: []const u64, new: []const u8) void {
        if (ids.len == 0) return;
        const conns = srv.refConns() orelse return;
        defer srv.unrefConns(conns);
        for (conns) |c| c.renameNotifies(ids, new);
    }

    /// Notify connections with CHANGE_NOTIFY requests pending on `dir_path`
    /// (an absolute host path) that its contents changed.
    pub fn dirChanged(srv: *Server, dir_path: []const u8, origin: *Conn) void {
        const conns = srv.refConns() orelse return;
        defer srv.unrefConns(conns);
        for (conns) |c| c.completeNotifies(dir_path, origin);
    }

    /// The connections, each referenced so it outlives the server lock;
    /// null when memory runs out.
    fn refConns(srv: *Server) ?[]*Conn {
        srv.lock();
        defer srv.unlock();
        const conns = srv.gpa.dupe(*Conn, srv.conns.items) catch return null;
        for (conns) |c| c.ref();
        return conns;
    }

    fn unrefConns(srv: *Server, conns: []*Conn) void {
        for (conns) |c| c.unref();
        srv.gpa.free(conns);
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "stop drops the clients and ends their tasks" {
    const gpa = testing.allocator;
    const io = testing.io;
    var th: host_mod.TestHost = .{ .gpa = gpa };
    defer th.deinit();
    var srv: Server = try .init(gpa, io, th.host(), .{ .server_name = "hal9000" });
    defer srv.deinit();
    try testing.expectEqualStrings("HAL9000", srv.cfg.server_name);
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    try srv.start(&listener);
    try testing.expect(srv.smb_port != 0);

    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    // Until the server has registered the client.
    for (0..1000) |_| {
        srv.lock();
        const n = srv.conns.items.len;
        srv.unlock();
        if (n == 1) break;
        try io.sleep(.fromMilliseconds(2), .awake);
    } else return error.TestUnexpectedResult;

    srv.stop();
    try srv.wait();
    try testing.expectEqual(@as(usize, 0), srv.conns.items.len);
    var buf: [1]u8 = undefined;
    var r = client.reader(io, &buf);
    try testing.expectError(error.EndOfStream, r.interface.takeByte());
    try testing.expectError(error.Stopped, srv.adopt(client));
}

test "stop ends a host-adopted connection's task" {
    const gpa = testing.allocator;
    const io = testing.io;
    var th: host_mod.TestHost = .{ .gpa = gpa };
    defer th.deinit();
    var srv: Server = try .init(gpa, io, th.host(), .{ .server_name = "hal9000" });
    defer srv.deinit();
    // The host accepts; the server has no listener of its own, so the
    // adopted task is the group's only one.
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    try srv.adopt(try listener.accept(io));
    // ARCHITECTURE.md, 7.2, No delay: replies go out without Nagle's delay.
    if (builtin.os.tag != .windows) {
        var on: c_int = 0;
        var len: std.posix.socklen_t = @sizeOf(c_int);
        _ = std.posix.system.getsockopt(srv.conns.items[0].stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&on), &len);
        try testing.expect(on != 0);
    }
    // Past a limit, a client is refused and its socket left to the host:
    // one from the same address, then one at all.
    srv.host_conn_limit = 1;
    {
        const again = try listener.socket.address.connect(io, .{ .mode = .stream });
        defer again.close(io);
        const refused = try listener.accept(io);
        defer refused.close(io);
        try testing.expectError(error.TooManyConnections, srv.adopt(refused));
    }
    srv.host_conn_limit = Server.max_host_connections;
    srv.conn_limit = 1;
    const extra = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer extra.close(io);
    const refused = try listener.accept(io);
    defer refused.close(io);
    try testing.expectError(error.TooManyConnections, srv.adopt(refused));
    srv.stop();
    try srv.wait();
    try testing.expectEqual(@as(usize, 0), srv.conns.items.len);
    var buf: [1]u8 = undefined;
    var r = client.reader(io, &buf);
    try testing.expectError(error.EndOfStream, r.interface.takeByte());
}

test "a client that never signs in is dropped after the timeout" {
    const gpa = testing.allocator;
    const io = testing.io;
    var th: host_mod.TestHost = .{ .gpa = gpa };
    defer th.deinit();
    var srv: Server = try .init(gpa, io, th.host(), .{ .server_name = "hal9000" });
    defer srv.deinit();
    srv.io_timeout = .{ .raw = .fromMilliseconds(100), .clock = .awake };
    srv.signin_timeout = srv.io_timeout;
    const addr: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    // One sends nothing; one sends half a frame.
    const idle = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer idle.close(io);
    try srv.adopt(try listener.accept(io));
    const partial = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer partial.close(io);
    try srv.adopt(try listener.accept(io));
    var wbuf: [16]u8 = undefined;
    var w = partial.writer(io, &wbuf);
    try w.interface.writeAll(&.{ 0, 0, 0, 100, 0xFE });
    try w.interface.flush();
    for ([_]Io.net.Stream{ idle, partial }) |s| {
        var buf: [1]u8 = undefined;
        var r = s.reader(io, &buf);
        try testing.expectError(error.EndOfStream, r.interface.takeByte());
    }
    srv.stop();
    try srv.wait();
}

test "the activity view lists connections, sessions, trees, and events" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const c = t.conn;
    c.connected_ms = 5;
    const peer = "127.0.0.1:50000";
    @memcpy(c.peer[0..peer.len], peer);
    c.peer_len = peer.len;
    try t.srv.conns.append(testing.allocator, c);
    try t.srv.admitSession(c.id, 7, "hal", @splat(0), false);
    t.srv.watchTree(c.id, 7, 3, "data", "/srv/data", true);
    try t.srv.admitSession(c.id, 8, "", @splat(0), false);
    t.srv.log(c.id, .auth, "hal logged on from {s}", .{"HAL9000"});
    _ = t.srv.stats.bytes_in.fetchAdd(68, .monotonic);
    try testing.expectEqual(@as(usize, 0), try t.srv.setConfig(.{ .server_name = "hal9000" }));

    var a = try t.srv.activity(testing.allocator);
    defer a.deinit();
    try testing.expectEqualStrings("HAL9000", a.name);
    try testing.expectEqual(@as(u16, 445), a.port);
    try testing.expect(a.now_ms >= a.start_ms);
    try testing.expect(!a.truncated);
    try testing.expectEqual(@as(usize, 1), a.connections.len);
    const conn = a.connections[0];
    try testing.expectEqual(c.id, conn.id);
    try testing.expectEqualStrings(peer, conn.peer);
    try testing.expectEqual(@as(i64, 5), conn.connected_ms);
    try testing.expectEqual(@as(u32, 0), conn.opens);
    try testing.expectEqual(@as(u32, 0), conn.sessions_omitted);
    const sessions = conn.sessions;
    try testing.expectEqual(@as(usize, 2), sessions.len);
    try testing.expectEqual(@as(u64, 7), sessions[0].id);
    try testing.expectEqualStrings("hal", sessions[0].user);
    try testing.expect(!sessions[0].anonymous and sessions[1].anonymous);
    try testing.expectEqual(@as(usize, 1), sessions[0].trees.len);
    const tree = sessions[0].trees[0];
    try testing.expectEqual(@as(u32, 3), tree.id);
    try testing.expectEqualStrings("data", tree.share);
    try testing.expect(tree.read_only);
    try testing.expectEqual(@as(usize, 0), sessions[1].trees.len);
    try testing.expectEqual(@as(usize, 1), a.events.len);
    try testing.expectEqual(EventKind.auth, a.events[0].kind);
    try testing.expectEqualStrings("hal logged on from HAL9000", a.events[0].msgStr());
    try testing.expectEqual(@as(u64, 1), a.counters.connections_now);
    try testing.expectEqual(@as(u64, 68), a.counters.bytes_in);
    // The snapshot is a copy: the rows can go while it is read.

    // Trees, sessions, and finally the connection drop their rows.
    t.srv.unwatchTree(c.id, 7, 3);
    t.srv.unwatchSession(c.id, 8);
    try testing.expectEqual(@as(usize, 1), t.srv.watchRows());
    t.srv.removeConn(c);
    try testing.expectEqual(@as(usize, 0), t.srv.watchRows());
    try testing.expectEqualStrings("hal", sessions[0].user);
    try testing.expectEqualStrings("data", tree.share);
}

test "the event log is written oldest first after it wraps" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    for (0..t.srv.events.len + 3) |i| t.srv.log(1, .smb, "event {d}", .{i});
    var a = try t.srv.activity(testing.allocator);
    defer a.deinit();
    const events = a.events;
    try testing.expectEqual(t.srv.events.len, events.len);
    try testing.expectEqualStrings("event 3", events[0].msgStr());
    try testing.expectEqualStrings("event 514", events[events.len - 1].msgStr());
}

test "which connections a changed share leaves stale" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const srv = &t.srv;
    const gpa = testing.allocator;
    // Connection 1: hal and a guest on Data; 2: art on data, read-only;
    // 3: art on another share.
    try srv.admitSession(1, 7, "hal", @splat(0), false);
    srv.watchTree(1, 7, 3, "Data", "/srv/data", false);
    try srv.admitSession(1, 8, "", @splat(0), false);
    srv.watchTree(1, 8, 4, "Data", "/srv/data", false);
    try srv.admitSession(2, 9, "art", @splat(0), false);
    srv.watchTree(2, 9, 5, "data", "/srv/data", true);
    try srv.admitSession(3, 10, "art", @splat(0), false);
    srv.watchTree(3, 10, 6, "other", "/srv/other", false);

    const open: Share = .{ .name = "data", .path = "/srv/data", .guest_ok = true };
    // Unchanged, or relaxed, leaves nobody stale.
    const same = try srv.staleOnShare(gpa, "DATA", open, .none);
    defer gpa.free(same);
    try testing.expectEqual(@as(usize, 0), same.len);
    // Read-only turned on: the writable trees (connection 1 only).
    var cur = open;
    cur.read_only = true;
    const ro = try srv.staleOnShare(gpa, "data", cur, .none);
    defer gpa.free(ro);
    try testing.expectEqualSlices(u64, &.{1}, ro);
    // Guests turned off: only the guest session's connection.
    cur = open;
    cur.guest_ok = false;
    const noguest = try srv.staleOnShare(gpa, "data", cur, .none);
    defer gpa.free(noguest);
    try testing.expectEqualSlices(u64, &.{1}, noguest);
    // Moved, or deleted: every connection using it.
    cur = open;
    cur.path = "/srv/elsewhere";
    const moved = try srv.staleOnShare(gpa, "data", cur, .none);
    defer gpa.free(moved);
    try testing.expectEqualSlices(u64, &.{ 1, 2 }, moved);
    const gone = try srv.staleOnShare(gpa, "data", null, .none);
    defer gpa.free(gone);
    try testing.expectEqualSlices(u64, &.{ 1, 2 }, gone);
    // Kicking after a relaxing change: connection 2 holds a read-only tree
    // (found once the share is writable); connections with an anonymous
    // session (1) are found once the share admits guests. Each kick finds
    // only its own kind, and none at all while the share is unchanged.
    const rw = try srv.staleOnShare(gpa, "data", open, .writable);
    defer gpa.free(rw);
    try testing.expectEqualSlices(u64, &.{2}, rw);
    var tight = open;
    tight.read_only = true;
    const rw_tight = try srv.staleOnShare(gpa, "data", tight, .writable);
    defer gpa.free(rw_tight);
    try testing.expectEqualSlices(u64, &.{1}, rw_tight);
    const guests = try srv.staleOnShare(gpa, "data", open, .guests);
    defer gpa.free(guests);
    try testing.expectEqualSlices(u64, &.{1}, guests);
    var closed = open;
    closed.guest_ok = false;
    const guests_closed = try srv.staleOnShare(gpa, "data", closed, .guests);
    defer gpa.free(guests_closed);
    try testing.expectEqualSlices(u64, &.{1}, guests_closed); // the usual noguest rule
    // Nothing is registered as a live connection, so nothing is dropped.
    try testing.expectEqual(@as(usize, 0), try srv.reconcileShare("data", .none));
    // A share named in another case, Unicode too, is the same share, as
    // TREE_CONNECT reaches it.
    srv.watchTree(3, 30, 9, "\u{c9}t\u{e9}", "/srv/ete", false);
    const folded = try srv.staleOnShare(gpa, "\u{e9}T\u{c9}", null, .none);
    defer gpa.free(folded);
    try testing.expectEqualSlices(u64, &.{3}, folded);

    // Tightened settings: requiring signing shuts out each connection
    // whose NEGOTIATE didn't require it (connection 1, registered here, and
    // not one negotiated otherwise); requiring encryption, everyone with a
    // session.
    try srv.conns.append(gpa, t.conn);
    defer _ = srv.conns.pop();
    try testing.expect(srv.negotiateSigning(t.conn) == false);
    const signing = try srv.staleOnSettings(gpa, true, false);
    defer gpa.free(signing);
    try testing.expectEqualSlices(u64, &.{1}, signing);
    srv.cfg.signing_required = true;
    try testing.expect(srv.negotiateSigning(t.conn));
    const signed = try srv.staleOnSettings(gpa, true, false);
    defer gpa.free(signed);
    try testing.expectEqual(@as(usize, 0), signed.len);
    const sealing = try srv.staleOnSettings(gpa, false, true);
    defer gpa.free(sealing);
    try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, sealing);
    const neither = try srv.staleOnSettings(gpa, false, false);
    defer gpa.free(neither);
    try testing.expectEqual(@as(usize, 0), neither.len);

    const art = try srv.staleOnUser(gpa, "ART", null);
    defer gpa.free(art);
    try testing.expectEqualSlices(u64, &.{ 2, 3 }, art);
    const anon = try srv.staleOnUser(gpa, "", null);
    defer gpa.free(anon);
    try testing.expectEqual(@as(usize, 0), anon.len);
}

test "a changed password makes the user's sessions stale" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const srv = &t.srv;
    const gpa = testing.allocator;
    try t.host.putUser("art", "daisy");
    const old = srv.hashDigest(&t.host.users.items[0].nt);
    // Connection 1 signed in with the password art has; 2 with an older one.
    try srv.admitSession(1, 7, "art", old, false);
    try srv.admitSession(2, 8, "ART", @splat(0x42), false);
    try srv.admitSession(3, 9, "hal", @splat(0x42), false);
    const same = try srv.staleOnUser(gpa, "art", old);
    defer gpa.free(same);
    try testing.expectEqualSlices(u64, &.{2}, same);
    // The password changes: everyone who signed in before is stale.
    t.host.users.items[0].nt = try @import("../shared/crypto.zig").ntHash(gpa, "pod bay doors");
    const changed = try srv.staleOnUser(gpa, "art", srv.hashDigest(&t.host.users.items[0].nt));
    defer gpa.free(changed);
    try testing.expectEqualSlices(u64, &.{ 1, 2 }, changed);
    // A digest is keyed per server, and isn't the hash.
    var other: Server = try .init(gpa, testing.io, t.host.host(), .{ .server_name = "" });
    defer other.deinit();
    try testing.expect(!std.mem.eql(u8, &old, &other.hashDigest(&t.host.users.items[0].nt)));
    // `reconcileUser` drops only registered connections: none here.
    try testing.expectEqual(@as(usize, 0), try srv.reconcileUser("art"));
}

test "a logon slot past the sign-in deadline isn't taken, and a success gives its slot back" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const srv = &t.srv;
    srv.logon_delay = .fromMilliseconds(500);
    const ms = Io.Duration.fromMilliseconds;
    const hal: HostKey = .of(try .parse("192.0.2.1", 445));
    const now: Io.Timestamp = .fromNanoseconds(1_000_000_000_000);
    const by = now.addDuration(ms(1200));
    try testing.expectEqual(ms(500), srv.logonWait(hal, now, by).?);
    try testing.expectEqual(ms(1000), srv.logonWait(hal, now, by).?);
    // The third would wait past the deadline: refused, taking nothing, so
    // a flood of connections checks no more guesses than the delay allows.
    try testing.expectEqual(@as(?Io.Duration, null), srv.logonWait(hal, now, by));
    try testing.expectEqual(@as(?Io.Duration, null), srv.logonWait(hal, now, by));
    // One that succeeded gives its slot back.
    srv.logonRelease(hal, now);
    try testing.expectEqual(ms(1000), srv.logonWait(hal, now, by).?);
    // A deadline that the delay alone passes takes no slot.
    srv.logonRelease(hal, now);
    srv.logonRelease(hal, now);
    try testing.expectEqual(@as(?Io.Duration, null), srv.logonWait(hal, now, now.addDuration(ms(100))));
}

test "a logon gives back only its own run of slots" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const srv = &t.srv;
    srv.logon_delay = .fromMilliseconds(500);
    const ms = Io.Duration.fromMilliseconds;
    const hal: HostKey = .of(try .parse("192.0.2.1", 445));
    const now: Io.Timestamp = .fromNanoseconds(1_000_000_000_000);
    // A slow logon takes a slot; its slots run out; another starts a run.
    try testing.expectEqual(ms(500), srv.logonWait(hal, now, null).?);
    const later = now.addDuration(ms(2000));
    try testing.expectEqual(ms(500), srv.logonWait(hal, later, null).?);
    // The first succeeds: the new run keeps its length.
    srv.logonRelease(hal, now);
    try testing.expectEqual(ms(1000), srv.logonWait(hal, later, null).?);
}

test "a host's failed logons are answered one per delay" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const srv = &t.srv;
    srv.logon_delay = .fromMilliseconds(500);
    const ms = Io.Duration.fromMilliseconds;
    const hal: HostKey = .of(try .parse("192.0.2.1", 445));
    const art: HostKey = .of(try .parse("192.0.2.2", 445));
    const now: Io.Timestamp = .fromNanoseconds(1_000_000_000_000);
    // Three at once from one host queue behind each other; another host
    // waits only its own delay.
    try testing.expectEqual(ms(500), srv.logonWait(hal, now, null).?);
    try testing.expectEqual(ms(1000), srv.logonWait(hal, now, null).?);
    try testing.expectEqual(ms(1500), srv.logonWait(hal, now, null).?);
    try testing.expectEqual(ms(500), srv.logonWait(art, now, null).?);
    // A second later, half a second of the queue is left.
    try testing.expectEqual(ms(1000), srv.logonWait(hal, now.addDuration(ms(1000)), null).?);
    // Once the queue has passed, a failure waits the delay again, and the
    // table forgets the hosts.
    const later = now.addDuration(ms(10_000));
    try testing.expectEqual(ms(500), srv.logonWait(art, later, null).?);
    try testing.expectEqual(@as(usize, 1), srv.logon_slots.items.len);
    try testing.expectEqual(ms(500), srv.logonWait(null, later, null).?);
}

test "a share root is held once for every tree that reaches it" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const srv = &t.srv;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(testing.io, "a", .default_dir);
    try tmp.dir.createDir(testing.io, "b", .default_dir);
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const base = buf[0..try tmp.dir.realPath(testing.io, &buf)];
    var pa: [std.fs.max_path_bytes]u8 = undefined;
    var pb: [std.fs.max_path_bytes]u8 = undefined;
    const a = try std.fmt.bufPrint(&pa, "{s}/a", .{base});
    const b = try std.fmt.bufPrint(&pb, "{s}/b", .{base});
    const files = srv.files;
    // Two trees on one directory share a descriptor, counted once.
    const fa = try srv.holdRoot(a);
    try testing.expectEqual(fa, try srv.holdRoot(a));
    const fb = try srv.holdRoot(b);
    try testing.expect(fb != fa);
    try testing.expectEqual(@as(usize, 2), srv.heldRoots());
    try testing.expectEqual(files + 2, srv.files);
    // The last tree's release closes it.
    srv.releaseRoot(fa);
    try testing.expectEqual(@as(usize, 2), srv.heldRoots());
    srv.releaseRoot(fa);
    srv.releaseRoot(fb);
    try testing.expectEqual(@as(usize, 0), srv.heldRoots());
    try testing.expectEqual(files, srv.files);
    // A root replaced since is another directory, with its own.
    const old = try srv.holdRoot(a);
    try tmp.dir.rename("a", tmp.dir, "a.old", testing.io);
    try tmp.dir.createDir(testing.io, "a", .default_dir);
    const new = try srv.holdRoot(a);
    try testing.expect(new != old);
    srv.releaseRoot(old);
    srv.releaseRoot(new);
    try testing.expectEqual(files, srv.files);
    // A root replaced over and over, its trees holding each directory it
    // named, holds at most `max_roots_per_path`.
    var held: [max_roots_per_path]vfs.Fd = undefined;
    for (&held, 0..) |*h, k| {
        h.* = try srv.holdRoot(a);
        var nb: [32]u8 = undefined;
        try tmp.dir.rename("a", tmp.dir, try std.fmt.bufPrint(&nb, "a.{d}", .{k}), testing.io);
        try tmp.dir.createDir(testing.io, "a", .default_dir);
    }
    try testing.expectError(error.TooManyOpens, srv.holdRoot(a));
    srv.releaseRoot(held[0]);
    srv.releaseRoot(try srv.holdRoot(a));
    for (held[1..]) |h| srv.releaseRoot(h);
    try testing.expectEqual(files, srv.files);
    // At the server's limit of opens, refused.
    srv.file_limit = srv.files;
    try testing.expectError(error.TooManyOpens, srv.holdRoot(a));
}

test "a connection's rows cost only the connection, however many others have" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const srv = &t.srv;
    const c = t.conn;
    try srv.conns.append(testing.allocator, c);
    // 200 connections (the test connection, 1, among them), each with 2
    // sessions of 20 trees: 8,400 rows, 42 a connection.
    for (1..201) |conn| for (1..3) |s| {
        try srv.admitSession(conn, s, "", @splat(0), false);
        for (1..21) |tree| srv.watchTree(conn, s, @intCast(tree), "IPC$", "", false);
    };
    const own = 42;
    // The activity view looks at each row once, or so.
    srv.watch_visits = 0;
    var a = try srv.activity(testing.allocator);
    defer a.deinit();
    try testing.expectEqual(@as(usize, 2), a.connections[0].sessions.len);
    try testing.expectEqual(@as(usize, 20), a.connections[0].sessions[1].trees.len);
    try testing.expect(srv.watch_visits <= 2 * own);
    // Dropping a tree, a session, and a connection looks at its rows only.
    srv.watch_visits = 0;
    srv.unwatchTree(100, 1, 5);
    srv.unwatchSession(100, 2);
    srv.lock();
    srv.dropWatch(.{ .conn = 100 });
    srv.unlock();
    try testing.expect(srv.watch_visits <= 3 * own);
    srv.watch_visits = 0;
    srv.removeConn(c);
    try testing.expect(srv.watch_visits <= own);
    try testing.expectEqual(@as(usize, 198 * own), srv.watchRows());
}

test "the activity view stays bounded however many trees clients open" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const c = t.conn;
    try t.srv.conns.append(gpa, c);
    const long_name: [80]u8 = @splat('x');
    // Far more trees than fit, then a second session.
    try t.srv.admitSession(c.id, 7, "hal", @splat(0), false);
    for (0..10_000) |i| t.srv.watchTree(c.id, 7, @intCast(i + 1), &long_name, "/srv/data", false);
    try t.srv.admitSession(c.id, 8, "art", @splat(0), false);

    var a = try t.srv.activity(gpa);
    defer a.deinit();
    var aw: Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try activity_json.write(&a, &aw.writer);
    try testing.expect(aw.written().len < Server.max_activity_rows + 4096);
    try testing.expect(a.truncated);
    const conn = a.connections[0];
    const first = conn.sessions[0];
    const shown = first.trees.len;
    try testing.expect(shown > 1000);
    try testing.expectEqual(@as(usize, 10_000), shown + first.trees_omitted);
    // The second session either fits or is counted.
    try testing.expectEqual(@as(usize, 1), conn.sessions.len - 1 + conn.sessions_omitted);
}

test "removing activity rows leaves no digest in the slots they vacate" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const c = t.conn;
    // Sessions 7 and 8; dropping 7 moves 8's row down a slot.
    try t.srv.admitSession(c.id, 7, "hal", @splat(0x5c), false);
    try t.srv.admitSession(c.id, 8, "art", @splat(0x5d), false);
    t.srv.unwatchSession(c.id, 7);
    const rows = t.srv.watch.getPtr(c.id).?;
    try testing.expectEqual(@as(usize, 1), rows.items.len);
    try testing.expectEqual(@as(u64, 8), rows.items[0].session_id);
    const spare = std.mem.sliceAsBytes(rows.allocatedSlice()[rows.items.len..]);
    for ([_]u8{ 0x5c, 0x5d }) |b| {
        const digest: [32]u8 = @splat(b);
        try testing.expect(std.mem.indexOf(u8, spare, &digest) == null);
    }
}

test "the activity view lists a reauthenticated session once" {
    var t: conn_mod.TestConn = undefined;
    try t.init();
    defer t.deinit();
    const c = t.conn;
    try t.srv.conns.append(testing.allocator, c);
    // A second SESSION_SETUP on session 7 adds a second row for it.
    try t.srv.admitSession(c.id, 7, "hal", @splat(1), false);
    t.srv.watchTree(c.id, 7, 3, "data", "/srv/data", false);
    try t.srv.admitSession(c.id, 7, "hal", @splat(2), false);
    try testing.expectEqual(@as(usize, 3), t.srv.watchRows());
    var a = try t.srv.activity(testing.allocator);
    defer a.deinit();
    const sessions = a.connections[0].sessions;
    try testing.expectEqual(@as(usize, 1), sessions.len);
    try testing.expectEqual(@as(u64, 7), sessions[0].id);
    try testing.expectEqual(@as(usize, 1), sessions[0].trees.len);
}
