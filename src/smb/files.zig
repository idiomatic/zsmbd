//! SMB2 file commands: CREATE, CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL,
//! QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, and SET_INFO, on top of
//! vfs.zig and the server's node table (share modes, delete-pending, and
//! byte-range locks).
//!
//! The connection handler verifies the session, tree, and signature, then
//! calls `dispatch` with the whole message (header and body) and an output
//! buffer that already holds the 64-byte response header. `dispatch` appends
//! the response body (or an error body) and returns the status; the handler
//! fills in the header.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const proto = @import("proto.zig");
const Status = proto.Status;
const Access = proto.Access;
const ShareAccess = proto.ShareAccess;
const Disposition = proto.Disposition;
const CreateOptions = proto.CreateOptions;
const FileInfo = proto.FileInfo;
const FsInfo = proto.FsInfo;
const Fsctl = proto.Fsctl;
const wire = @import("../shared/wire.zig");
const trust = @import("../shared/trust.zig");
const Buf = wire.Buf;
const vfs = @import("vfs.zig");
const rpc = @import("rpc.zig");
const conn_mod = @import("conn.zig");
const Conn = conn_mod.Conn;
const Session = conn_mod.Session;
const Tree = conn_mod.Tree;
const Open = conn_mod.Open;
const state = @import("server.zig");
const Server = state.Server;
const Node = state.Node;
const host_mod = @import("host.zig");

const max_io_size = conn_mod.max_io_size;
const hdr = proto.header_size;

pub const FileId = struct {
    persistent: u64,
    volatile_: u64,

    pub const none: FileId = .{ .persistent = std.math.maxInt(u64), .volatile_ = std.math.maxInt(u64) };

    pub fn isNone(f: FileId) bool {
        return f.persistent == none.persistent and f.volatile_ == none.volatile_;
    }

    fn get(b: []const u8, off: usize) FileId {
        return .{ .persistent = wire.get64(b, off), .volatile_ = wire.get64(b, off + 8) };
    }

    fn of(o: *const Open) FileId {
        return .{ .persistent = o.persistent_id, .volatile_ = o.volatile_id };
    }

    fn put(f: FileId, out: *Buf) !void {
        try out.u64_(f.persistent);
        try out.u64_(f.volatile_);
    }
};

/// A connection's open handles, keyed by volatile file ID. Only the
/// connection's own thread changes it, under the server lock. An array
/// map, so teardown closes them in one pass (`closeIf`).
pub const Opens = struct {
    map: std.AutoArrayHashMapUnmanaged(u64, *Open) = .empty,
    /// Pipe opens in `map`.
    pipes: u32 = 0,
    /// File and directory opens in `map` (each holds a host descriptor,
    /// unless the host refused an attribute-only open).
    files: u32 = 0,
    /// How many file and directory opens the connection may hold: null
    /// until its first, which reads RLIMIT_NOFILE (`fileLimitFor`); tests
    /// lower it.
    file_limit: ?u32 = null,

    fn fileLimit(opens: *Opens) u32 {
        const limit = opens.file_limit orelse fileLimitFor(state.descriptorLimit());
        opens.file_limit = limit;
        return limit;
    }
};

/// File and directory opens one connection may hold, whatever the
/// descriptor limit: Windows's limit on a session's opens. zsmbd's clients
/// carry one session per connection, so it is also the session's.
pub const max_files = 16_384;

/// At least this many file opens per connection, however low the
/// descriptor limit, so a client still works.
const min_files = 16;

/// Pipe opens one connection may hold: a client needs one or two (srvsvc,
/// for the share list), and each holds a buffer.
pub const max_pipes = 16;

/// File and directory opens a connection may hold under a descriptor limit
/// of `nofile`: a quarter of it, so one connection can't take most of the
/// server-wide allowance (`Server.takeFile`); within `min_files` and
/// `max_files`.
fn fileLimitFor(nofile: u64) u32 {
    return @intCast(std.math.clamp(nofile / 4, min_files, max_files));
}

/// Byte-range lock elements in one LOCK request: clients send one; each
/// is checked against the node's locks under the server lock.
pub const max_lock_elements = 64;

/// Byte-range locks on one file, which every READ, WRITE, and copy chunk
/// on it scans under the server lock.
pub const max_node_locks = 4_096;

/// Byte-range locks one open may hold, so one open can't take all of a
/// file's `max_node_locks`.
pub const max_open_locks = 1_024;

/// Leases (lease keys) one connection may hold on one file, which every
/// grant, break, and close scans under the server lock; a client uses one
/// key per file, so past it a CREATE gets none.
pub const max_node_leases = 8;

pub const Ctx = struct {
    conn: *Conn,
    session: *Session,
    tree: *Tree,
    /// File ID from the previous request of a related compound.
    related: ?FileId = null,
    /// The request arrived encrypted, so its responses go out sealed
    /// (MS-SMB2 3.3.4.1.4), the asynchronous ones included.
    encrypted: bool = false,

    fn gpa(ctx: *const Ctx) Allocator {
        return ctx.conn.gpa;
    }
    fn srv(ctx: *const Ctx) *Server {
        return ctx.conn.srv;
    }
};

pub const Reply = struct {
    status: u32,
    /// File ID for the next related request (set by CREATE).
    fid: ?FileId = null,
    /// A CHANGE_NOTIFY to queue with `Conn.queueNotify` (status is PENDING).
    notify: ?conn_mod.Notify = null,
    /// Keep the body written for an error status (copy-chunk limits,
    /// security descriptor size).
    keep_body: bool = false,
    /// Drop the connection (failed VALIDATE_NEGOTIATE_INFO).
    disconnect: bool = false,
};

fn st(s: u32) Reply {
    return .{ .status = s };
}

fn isError(s: u32) bool {
    return s >= 0xC0000000;
}

pub fn handles(cmd: proto.Command) bool {
    return switch (cmd) {
        .create, .close, .flush, .read, .write, .lock, .ioctl, .query_directory, .change_notify, .query_info, .set_info => true,
        else => false,
    };
}

pub fn dispatch(ctx: *Ctx, cmd: proto.Command, msg: []const u8, out: *Buf) Reply {
    std.debug.assert(out.len() == hdr and msg.len >= hdr);
    var r = run(ctx, cmd, msg, out) catch |e| st(vfs.status(e));
    if (isError(r.status) and !r.keep_body) out.list.shrinkRetainingCapacity(hdr);
    if (r.status != Status.success and out.len() == hdr) errorBody(out) catch {
        r = st(Status.insufficient_resources);
    };
    return r;
}

/// The SMB2 ERROR response body (also the body of interim responses).
pub fn errorBody(out: *Buf) !void {
    try out.u16_(9);
    try out.u16_(0);
    try out.u32_(0);
    try out.u8_(0);
}

/// Body of a CHANGE_NOTIFY completion with no change records.
pub fn notifyBody(out: *Buf) !void {
    try out.u16_(9);
    try out.u16_(hdr + 8);
    try out.u32_(0);
    try out.u8_(0);
}

fn run(ctx: *Ctx, cmd: proto.Command, msg: []const u8, out: *Buf) !Reply {
    const b = msg[hdr..];
    return switch (cmd) {
        .create => create(ctx, msg, b, out),
        .close => close(ctx, b, out),
        .flush => flush(ctx, b, out),
        .read => read(ctx, b, out),
        .write => write(ctx, msg, b, out),
        .lock => lock(ctx, b, out),
        .ioctl => ioctl(ctx, msg, b, out),
        .query_directory => queryDirectory(ctx, msg, b, out),
        .change_notify => changeNotify(ctx, msg, b),
        .query_info => queryInfo(ctx, b, out),
        .set_info => setInfo(ctx, msg, b, out),
        else => st(Status.not_supported),
    };
}

fn need(b: []const u8, n: usize) !void {
    if (b.len < n) return error.Malformed;
}

fn lookup(ctx: *Ctx, b: []const u8, off: usize) ?*Open {
    var fid = FileId.get(b, off);
    if (fid.isNone()) fid = ctx.related orelse return null;
    const o = ctx.conn.opens.map.get(fid.volatile_) orelse return null;
    if (o.persistent_id != fid.persistent or o.session_id != ctx.session.id or o.tree != ctx.tree) return null;
    return o;
}

fn utf16Arg(gpa: Allocator, msg: []const u8, off: usize, len: usize) ![]u8 {
    if (len == 0) return gpa.alloc(u8, 0);
    return wire.utf16ToUtf8(gpa, try wire.slice(msg, off, len));
}

/// Copy of an open's host path, taken under the server lock (renames on
/// other connections rewrite it).
fn openPath(srv: *Server, gpa: Allocator, o: *const Open) ![:0]u8 {
    srv.lock();
    defer srv.unlock();
    return gpa.dupeSentinel(u8, o.path, 0);
}

/// Copy of an open's share-relative name, taken under the server lock.
fn relPath(srv: *Server, gpa: Allocator, o: *const Open) ![]u8 {
    srv.lock();
    defer srv.unlock();
    return gpa.dupe(u8, o.rel_path);
}

fn statOpen(srv: *Server, gpa: Allocator, o: *Open) !vfs.Info {
    if (o.fd >= 0) return vfs.statFd(o.fd);
    if (o.node == null) return error.Invalid;
    const p = try openPath(srv, gpa, o);
    defer gpa.free(p);
    return vfs.statPath(p);
}

const pipe_info: vfs.Info = .{ .dev = 0, .ino = 0, .kind = .file, .mode = 0o600, .uid = 0, .nlink = 1, .size = 0, .alloc = 0, .atime = 0, .mtime = 0, .ctime = 0, .btime = 0 };

fn infoOf(ctx: *Ctx, o: *Open) !vfs.Info {
    if (o.kind == .pipe) return pipe_info;
    return statOpen(ctx.srv(), ctx.gpa(), o);
}

fn attrsOf(srv: *Server, i: vfs.Info, o: *const Open) u32 {
    if (o.kind == .pipe) return proto.Attr.normal;
    srv.lock();
    defer srv.unlock();
    return i.attributes(vfs.basename(o.rel_path));
}

/// End of file and allocation size as SMB reports them (zero for directories).
fn sizes(i: vfs.Info) struct { eof: u64, alloc: u64 } {
    if (i.isDir()) return .{ .eof = 0, .alloc = 0 };
    return .{ .eof = i.size, .alloc = i.alloc };
}

fn times(out: *Buf, i: vfs.Info) !void {
    try out.u64_(i.btime);
    try out.u64_(i.atime);
    try out.u64_(i.mtime);
    try out.u64_(i.ctime);
}

fn parentChanged(ctx: *Ctx, host_path: []const u8) void {
    ctx.srv().dirChanged(vfs.dirname(host_path), ctx.conn);
}

// ---------------------------------------------------------------- access

fn mapGeneric(a: u32) u32 {
    var r = a & ~(Access.generic_all | Access.generic_execute | Access.generic_write | Access.generic_read);
    if (a & Access.generic_all != 0) r |= Access.file_all;
    if (a & Access.generic_execute != 0) r |= Access.file_generic_execute;
    if (a & Access.generic_write != 0) r |= Access.file_generic_write;
    if (a & Access.generic_read != 0) r |= Access.file_generic_read;
    return r;
}

const read_rights = Access.read_data | Access.execute;
const write_rights = Access.write_data | Access.append_data;
/// The rights share modes govern.
const data_rights = read_rights | write_rights | Access.delete;
/// The rights that need a host descriptor: DELETE acts on the name, so an
/// open for it alone works on a file the host won't open.
const fd_rights = read_rights | write_rights;

/// What MAXIMUM_ALLOWED grants on the tree, and what MxAc reports: on a
/// file with the read-only attribute, less the rights MS-FSA 2.1.5.1.2.1
/// clears (FILE_ADD_SUBDIRECTORY is FILE_APPEND_DATA's bit), DELETE kept.
fn maximumAccess(tree: *const Tree, read_only_file: bool) u32 {
    const max = tree.maxAccess();
    return if (read_only_file) max & ~(write_rights | Access.delete_child) else max;
}

/// Whether `i` is a file with the read-only attribute (no write bits).
fn readOnlyFile(i: vfs.Info) bool {
    return !i.isDir() and i.mode & 0o222 == 0;
}

/// True when an open with `access`/`share` conflicts with the node's opens.
fn shareConflict(n: *const Node, access: u32, share: u32) bool {
    if (access & data_rights == 0) return false;
    for (n.opens.items) |e| {
        if (e.access & data_rights == 0) continue;
        if (access & read_rights != 0 and e.share_access & ShareAccess.read == 0) return true;
        if (access & write_rights != 0 and e.share_access & ShareAccess.write == 0) return true;
        if (access & Access.delete != 0 and e.share_access & ShareAccess.delete == 0) return true;
        if (e.access & read_rights != 0 and share & ShareAccess.read == 0) return true;
        if (e.access & write_rights != 0 and share & ShareAccess.write == 0) return true;
        if (e.access & Access.delete != 0 and share & ShareAccess.delete == 0) return true;
    }
    return false;
}

const Transfer = enum { read, write };

/// True when a read or write of the range conflicts with byte-range locks.
/// Exclusive locks of other opens block both; shared locks block writes,
/// including the owner's. Limit: the I/O runs after this hold ends, so a
/// lock another open takes meanwhile doesn't stop an I/O already checked;
/// accepted, as the locks are advisory to the host anyway.
fn lockConflict(srv: *Server, o: *Open, off: u64, len: u64, transfer: Transfer) bool {
    if (len == 0) return false;
    srv.lock();
    defer srv.unlock();
    const n = o.node orelse return false;
    for (n.locks.items) |l| {
        if (!l.overlaps(off, len)) continue;
        const blocks = switch (transfer) {
            .read => l.owner != o and l.exclusive,
            .write => l.owner != o or !l.exclusive,
        };
        if (blocks) return true;
    }
    return false;
}

// ---------------------------------------------------------------- CREATE

const CreateCtxs = struct { mxac: bool = false, qfid: bool = false, lease: ?LeaseRequest = null };

/// An `RqLs` create context (MS-SMB2 2.2.13.2.8, 2.2.13.2.10): exactly 32
/// bytes for V1, 52 for V2; any other DataLength is
/// `STATUS_INVALID_PARAMETER` (3.3.5.9, Create Context Validation).
const LeaseRequest = struct {
    key: [16]u8,
    state: u32,
    v2: bool,
    /// V2's ParentLeaseKey, when its flag says it's set.
    parent: ?[16]u8,
    epoch: u16,

    fn parse(d: []const u8) !LeaseRequest {
        const v2 = switch (d.len) {
            32 => false,
            52 => true,
            else => return error.Malformed,
        };
        const has_parent = v2 and wire.get32(d, 20) & proto.LeaseFlags.parent_lease_key_set != 0;
        return .{
            .key = d[0..16].*,
            .state = wire.get32(d, 16),
            .v2 = v2,
            .parent = if (has_parent) d[32..48].* else null,
            .epoch = if (v2) wire.get16(d, 48) else 0,
        };
    }
};

fn parseCreateContexts(blob: []const u8) !CreateCtxs {
    var r: CreateCtxs = .{};
    var p: usize = 0;
    while (true) {
        const c = try wire.slice(blob, p, 16);
        const name = try wire.slice(blob, p + wire.get16(c, 4), wire.get16(c, 6));
        if (std.mem.eql(u8, name, "MxAc")) r.mxac = true;
        if (std.mem.eql(u8, name, "QFid")) r.qfid = true;
        if (std.mem.eql(u8, name, "RqLs")) {
            // A second is refused, rather than either one picked.
            if (r.lease != null) return error.Malformed;
            r.lease = try .parse(try wire.slice(blob, p + wire.get16(c, 10), wire.get32(c, 12)));
        }
        const next = wire.get32(c, 0);
        if (next == 0) return r;
        if (next < 16) return error.Malformed;
        p += next;
    }
}

/// A status, or a value to go on with.
fn Checked(comptime T: type) type {
    return union(enum) { ok: T, fail: u32 };
}

/// CREATE's fixed fields.
const CreateRequest = struct {
    desired: u32,
    attrs: u32,
    share: u32,
    disp: u32,
    opts: u32,

    fn parse(b: []const u8) CreateRequest {
        return .{
            .desired = wire.get32(b, 24),
            .attrs = wire.get32(b, 28),
            .share = wire.get32(b, 32) & 7,
            .disp = wire.get32(b, 36),
            .opts = wire.get32(b, 40),
        };
    }

    fn has(r: CreateRequest, option: u32) bool {
        return r.opts & option != 0;
    }

    /// The status refusing a request no file could satisfy, or null.
    fn invalid(r: CreateRequest) ?u32 {
        if (r.disp > Disposition.overwrite_if) return Status.invalid_parameter;
        if (r.has(CreateOptions.directory_file) and r.has(CreateOptions.non_directory_file)) return Status.invalid_parameter;
        if (r.has(CreateOptions.open_by_file_id)) return Status.not_supported;
        if (r.desired & Access.access_system_security != 0) return Status.privilege_not_held;
        return null;
    }
};

/// What a CREATE does to the file it names.
const Plan = struct {
    action: u32,
    /// The file doesn't exist yet.
    make: bool,
    /// Overwriting empties it.
    trunc: bool,
    is_dir: bool,
};

/// The disposition applied to what exists (`old`, null for nothing).
fn plan(req: CreateRequest, old: ?vfs.Info) Checked(Plan) {
    const i = old orelse {
        if (req.disp == Disposition.open or req.disp == Disposition.overwrite) return .{ .fail = Status.object_name_not_found };
        const is_dir = req.has(CreateOptions.directory_file);
        if (is_dir and req.disp != Disposition.create and req.disp != Disposition.open_if) return .{ .fail = Status.invalid_parameter };
        return .{ .ok = .{ .action = proto.CreateAction.created, .make = true, .trunc = false, .is_dir = is_dir } };
    };
    if (req.has(CreateOptions.directory_file) and !i.isDir()) return .{ .fail = Status.not_a_directory };
    if (req.has(CreateOptions.non_directory_file) and i.isDir()) return .{ .fail = Status.file_is_a_directory };
    const action: u32, const trunc: bool = switch (req.disp) {
        Disposition.create => return .{ .fail = Status.object_name_collision },
        Disposition.supersede => .{ proto.CreateAction.superseded, true },
        Disposition.overwrite, Disposition.overwrite_if => .{ proto.CreateAction.overwritten, true },
        else => .{ proto.CreateAction.opened, false },
    };
    if (trunc and i.isDir()) return .{ .fail = Status.invalid_parameter };
    return .{ .ok = .{ .action = action, .make = false, .trunc = trunc, .is_dir = i.isDir() } };
}

/// The access an open of what `res` names gets.
fn grant(tree: *const Tree, req: CreateRequest, p: Plan, res: *const vfs.Resolved, rel: []const u8) Checked(u32) {
    const max = tree.maxAccess();
    const ro_attr = if (res.info) |i| readOnlyFile(i) else false;
    var access = mapGeneric(req.desired);
    if (access & Access.maximum_allowed != 0) {
        // Rights asked for besides are checked as they are, below.
        access = (access & ~Access.maximum_allowed) | maximumAccess(tree, ro_attr);
    }
    const denied: Checked(u32) = .{ .fail = Status.access_denied };
    if (access & ~max != 0) return denied;
    // Overwriting truncates, a write whatever access was asked for, and the
    // server (perhaps root) could otherwise do it to a read-only file.
    if (ro_attr and (access & write_rights != 0 or p.trunc)) return denied;
    if ((p.make or p.trunc) and tree.read_only) return denied;
    // MS-SMB2 3.3.5.9: an open for nothing SHOULD fail, as Windows's do.
    if (access == 0) return denied;
    if (req.has(CreateOptions.delete_on_close)) {
        if (access & Access.delete == 0) return denied;
        // A link's delete removes the link, whatever its target's
        // attribute, as `markDelete` does.
        if (ro_attr and res.link == null) return .{ .fail = Status.cannot_delete };
        if (rel.len == 0) return denied;
    }
    return .{ .ok = access };
}

fn create(ctx: *Ctx, msg: []const u8, b: []const u8, out: *Buf) !Reply {
    const gpa = ctx.gpa();
    try need(b, 56);
    const req: CreateRequest = .parse(b);
    if (req.invalid()) |s| return st(s);
    const name = try utf16Arg(gpa, msg, wire.get16(b, 44), wire.get16(b, 46));
    defer gpa.free(name);
    const ctxs: CreateCtxs = if (wire.get32(b, 52) == 0) .{} else try parseCreateContexts(try wire.slice(msg, wire.get32(b, 48), wire.get32(b, 52)));
    if (ctx.tree.ipc) return createPipe(ctx, name, req, out);
    if (ctx.conn.opens.files >= ctx.conn.opens.fileLimit()) return st(Status.insufficient_resources);
    // Counted before its descriptor is taken; the open owns the count once
    // registered, and `closeOpen` gives it back.
    if (!ctx.srv().takeFile()) return st(Status.insufficient_resources);
    var counted = true;
    defer if (counted) ctx.srv().putFile();

    const rel = vfs.normalize(gpa, name) catch |e| switch (e) {
        error.Invalid => return st(Status.object_name_invalid),
        else => |x| return x,
    };
    defer gpa.free(rel);
    const res = resolveIn(gpa, ctx.tree, rel) catch |e| return st(vfs.status(e));
    defer res.deinit(gpa);
    if (res.info) |i| if (i.kind == .other or i.kind == .symlink) return st(Status.access_denied);
    const p = switch (plan(req, res.info)) {
        .ok => |x| x,
        .fail => |s| return st(s),
    };
    const access = switch (grant(ctx.tree, req, p, &res, rel)) {
        .ok => |x| x,
        .fail => |s| return st(s),
    };

    const o = try newOpen(ctx, if (p.is_dir) .dir else .file, rel, res.path, access, req);
    o.link = if (res.link) |l| gpa.dupeSentinel(u8, l, 0) catch |e| {
        discardOpen(gpa, o);
        return e;
    } else null;
    var info = switch (attachFile(ctx, o, &res, p) catch |e| {
        discardOpen(gpa, o);
        return e;
    }) {
        .ok => |i| i,
        .fail => |s| {
            discardOpen(gpa, o);
            return st(s);
        },
    };
    counted = false;
    errdefer {
        closeOpen(ctx.conn, o);
        if (p.make) unmake(ctx.srv(), res.path, info);
    }

    // A lease asked for on a file, as OplockLevel says (MS-SMB2 3.3.5.9.8);
    // ignored on a directory, without directory leasing.
    const lease: ?Granted = if (ctxs.lease) |l| if (b[3] == proto.OplockLevel.lease and !p.is_dir) try takeLease(ctx.srv(), o, l) else null else null;
    if (p.trunc) {
        try beginChange(ctx.srv(), o);
        const truncated = vfs.truncate(o.fd, 0);
        endChange(o);
        truncated catch |e| {
            closeOpen(ctx.conn, o);
            return st(vfs.status(e));
        };
        o.modified = true;
    }
    if (p.make or p.trunc) {
        if (req.attrs & proto.Attr.readonly != 0 and !p.is_dir and o.fd >= 0) {
            vfs.chmod(o.fd, info.mode & ~@as(u32, 0o222)) catch {};
        }
        info = statOpen(ctx.srv(), gpa, o) catch info;
    }

    const fid: FileId = .of(o);
    const oplock = if (lease != null) proto.OplockLevel.lease else proto.OplockLevel.none;
    try createResponse(out, oplock, p.action, info, attrsOf(ctx.srv(), info, o), fid);
    if (ctxs.mxac or ctxs.qfid or lease != null) {
        try createContexts(out, ctxs, lease, maximumAccess(ctx.tree, readOnlyFile(info)), info, ctx.tree.dev);
    }
    // Last, once nothing can fail: a failed CREATE's close deletes nothing.
    o.delete_on_close = req.has(CreateOptions.delete_on_close);
    if (p.make) parentChanged(ctx, res.path);
    return .{ .status = Status.success, .fid = fid };
}

/// Client name `rel` resolved in `tree`: beneath the root descriptor the
/// server holds for it, or, for a tree without one, from `/`.
fn resolveIn(gpa: Allocator, tree: *const Tree, rel: []const u8) vfs.Error!vfs.Resolved {
    if (tree.root_fd >= 0) return vfs.resolveAt(gpa, tree.root, tree.root_fd, rel);
    return vfs.resolve(gpa, tree.root, rel);
}

/// A new open on the request's session and tree, in no table yet: until
/// it's registered `discardOpen` frees it, and then only `closeOpen`.
fn newOpen(ctx: *Ctx, kind: conn_mod.OpenKind, rel: []const u8, path: []const u8, access: u32, req: CreateRequest) !*Open {
    const gpa = ctx.gpa();
    const o = try gpa.create(Open);
    errdefer gpa.destroy(o);
    const rel_copy = try gpa.dupe(u8, rel);
    errdefer gpa.free(rel_copy);
    const path_copy = if (path.len == 0) no_path else try gpa.dupeSentinel(u8, path, 0);
    const id = ctx.srv().newId();
    o.* = .{
        .volatile_id = id,
        .persistent_id = id,
        .conn = ctx.conn,
        .session_id = ctx.session.id,
        .tree = ctx.tree,
        .kind = kind,
        .rel_path = rel_copy,
        .path = path_copy,
        .access = access,
        .share_access = req.share,
        .create_options = req.opts,
    };
    return o;
}

/// Open (or make) the file or directory `res` names for `o`, through the
/// directory descriptor `resolve` kept, and register `o`. Returns the
/// file's metadata, or the status refusing it. What it made is removed
/// again when this fails.
fn attachFile(ctx: *Ctx, o: *Open, res: *const vfs.Resolved, p: Plan) !Checked(vfs.Info) {
    const srv = ctx.srv();
    const path = res.path;
    // What was made, once known: a directory is made before it's opened,
    // so its open can fail after.
    var made: ?vfs.Info = if (p.make and p.is_dir) made: {
        try vfs.mkdirAt(res.dir, res.name);
        break :made vfs.lstatAt(res.dir, res.name) catch null;
    } else null;
    errdefer if (made) |m| unmake(srv, path, m);
    o.fd = try openHost(res.dir, res.name, p, o.access);
    // Limit: a file made here whose stat fails stays, unidentified.
    const info = if (o.fd >= 0) try vfs.statFd(o.fd) else try vfs.statAt(res.dir, res.name);
    if (p.make) made = info;
    // What is there now is what was planned for: not a FIFO or a directory
    // swapped in for a file since `resolve` looked.
    if (!p.make and info.kind != if (p.is_dir) vfs.Kind.dir else vfs.Kind.file) return .{ .fail = Status.access_denied };
    // Checked on what was opened, before anything (a truncation) acts on it.
    if (!p.make and info.kind != .dir and info.nlink > 1 and try refusesLinked(srv, res.dir)) return .{ .fail = Status.access_denied };
    if (try register(ctx, o, info)) |s| {
        if (made) |m| unmake(srv, path, m);
        return .{ .fail = s };
    }
    return .{ .ok = info };
}

/// Whether a file with another hard link, in directory `dir`, is refused
/// (`Server.linked_files`).
fn refusesLinked(srv: *const Server, dir: vfs.Fd) !bool {
    return switch (srv.linkedFiles()) {
        .refuse => true,
        .refuse_where_others_write => {
            const d = try vfs.statFd(dir);
            return !trust.linksTrusted(d.uid, d.mode, std.c.geteuid());
        },
    };
}

/// The host file or directory `name` in `dir` (made already, if it is
/// one to make), opened as `p` says; -1 when the host refuses an open that
/// needs no descriptor.
fn openHost(dir: vfs.Fd, name: [:0]const u8, p: Plan, access: u32) !vfs.Fd {
    const fd = if (p.is_dir) vfs.openDirAt(dir, name) else file: {
        const mode: vfs.OpenMode = if (access & write_rights != 0 or p.trunc) .read_write else .read;
        break :file if (p.make) vfs.createAt(dir, name, mode) else vfs.openAt(dir, name, mode);
    };
    return fd catch |e| switch (e) {
        // Overwriting truncates through the descriptor, so it needs one.
        error.AccessDenied => if (access & fd_rights == 0 and !p.make and !p.trunc) -1 else e,
        else => e,
    };
}

/// Remove what a failed CREATE made at `path`, under the server lock, as
/// `releaseNode` deletes: unless it is no longer what was made (`made`),
/// or another open has it now.
fn unmake(srv: *Server, path: [:0]const u8, made: vfs.Info) void {
    // Walked to before the lock, which covers only calls through it.
    const e = vfs.entryOf(path) catch return;
    defer e.close();
    srv.lock();
    defer srv.unlock();
    const now = vfs.lstatEntry(e) catch return;
    if (now.dev != made.dev or now.ino != made.ino) return;
    if (srv.nodes.contains(.{ .dev = made.dev, .ino = made.ino })) return;
    removeEntry(srv, e, made.isDir());
}

/// Add `o` to its node and the connection's table. Returns a failure status
/// (sharing violation, delete pending) or null.
fn register(ctx: *Ctx, o: *Open, info: vfs.Info) !?u32 {
    const srv = ctx.srv();
    srv.lock();
    defer srv.unlock();
    const n = try srv.getNode(.{ .dev = info.dev, .ino = info.ino }, info.isDir());
    errdefer srv.dropNodeIfUnused(n);
    if (n.deletePending() or shareConflict(n, o.access, o.share_access)) {
        const s = if (n.deletePending()) Status.delete_pending else Status.sharing_violation;
        srv.dropNodeIfUnused(n);
        return s;
    }
    try n.opens.append(srv.gpa, o);
    errdefer _ = n.opens.pop();
    try ctx.conn.opens.map.put(ctx.gpa(), o.volatile_id, o);
    ctx.conn.opens.files += 1;
    o.node = n;
    return null;
}

fn createResponse(out: *Buf, oplock: u8, action: u32, info: vfs.Info, attrs: u32, fid: FileId) !void {
    const sz = sizes(info);
    try out.u16_(89);
    try out.u8_(oplock);
    try out.u8_(0);
    try out.u32_(action);
    try times(out, info);
    try out.u64_(sz.alloc);
    try out.u64_(sz.eof);
    try out.u32_(attrs);
    try out.u32_(0);
    try fid.put(out);
    try out.u32_(0); // CreateContextsOffset (patched)
    try out.u32_(0); // CreateContextsLength (patched)
}

fn createContexts(out: *Buf, ctxs: CreateCtxs, lease: ?Granted, max_access: u32, info: vfs.Info, root_dev: u64) !void {
    const start = out.len();
    var prev: ?usize = null;
    if (lease) |g| {
        // SMB2_CREATE_RESPONSE_LEASE or _V2 (MS-SMB2 2.2.14.2.10, 2.2.14.2.11),
        // as asked, with the lease's own ParentLeaseKey (3.3.5.9.11).
        const r = g.req;
        try contextHeader(out, &prev, "RqLs", if (r.v2) 52 else 32);
        try out.bytes(&r.key);
        try out.u32_(g.state);
        try out.u32_(if (r.v2 and g.parent != null) proto.LeaseFlags.parent_lease_key_set else 0);
        try out.u64_(0); // LeaseDuration
        if (r.v2) {
            try out.bytes(&(g.parent orelse @as([16]u8, @splat(0))));
            try out.u16_(g.epoch);
            try out.u16_(0);
        }
    }
    if (ctxs.mxac) {
        try contextHeader(out, &prev, "MxAc", 8);
        try out.u32_(Status.success);
        try out.u32_(max_access);
    }
    if (ctxs.qfid) {
        try contextHeader(out, &prev, "QFid", 32);
        // The same file ID as directory listings and
        // FileInternalInformation, on the share's volume.
        try out.u64_(info.fileId(root_dev)); // DiskFileId
        try out.u64_(root_dev); // VolumeId
        try out.zeros(16); // Reserved
    }
    const first = std.mem.alignForward(usize, start, 8);
    out.set32(hdr + 80, @intCast(first));
    out.set32(hdr + 84, @intCast(out.len() - first));
}

/// A create context's header, aligned and linked from the previous one.
fn contextHeader(out: *Buf, prev: *?usize, tag: *const [4]u8, data_len: u32) !void {
    try out.alignTo(8);
    const at = out.len();
    if (prev.*) |p| out.set32(p, @intCast(at - p));
    prev.* = at;
    try out.u32_(0); // Next
    try out.u16_(16); // NameOffset
    try out.u16_(4);
    try out.u16_(0);
    try out.u16_(24); // DataOffset
    try out.u32_(data_len);
    try out.bytes(tag);
    try out.zeros(4);
}

fn createPipe(ctx: *Ctx, name: []const u8, req: CreateRequest, out: *Buf) !Reply {
    const gpa = ctx.gpa();
    var n = name;
    while (n.len > 0 and n[0] == '\\') n = n[1..];
    if (std.ascii.startsWithIgnoreCase(n, "PIPE\\")) n = n[5..];
    if (!std.ascii.eqlIgnoreCase(n, "srvsvc")) return st(Status.object_name_not_found);
    if (ctx.conn.opens.pipes >= max_pipes) return st(Status.insufficient_resources);
    const o = try newOpen(ctx, .pipe, "srvsvc", "", mapGeneric(req.desired) & ~Access.maximum_allowed, req);
    attachPipe(ctx, o) catch |e| {
        discardOpen(gpa, o);
        return e;
    };
    errdefer closeOpen(ctx.conn, o);
    const fid: FileId = .of(o);
    try createResponse(out, proto.OplockLevel.none, proto.CreateAction.opened, pipe_info, proto.Attr.normal, fid);
    return .{ .status = Status.success, .fid = fid };
}

/// Give `o` its pipe and add it to the connection's table.
fn attachPipe(ctx: *Ctx, o: *Open) !void {
    const gpa = ctx.gpa();
    const pipe = try gpa.create(rpc.Pipe);
    pipe.* = .init(gpa);
    o.pipe = pipe;
    const srv = ctx.srv();
    srv.lock();
    defer srv.unlock();
    try ctx.conn.opens.map.put(gpa, o.volatile_id, o);
    ctx.conn.opens.pipes += 1;
}

// ---------------------------------------------------------------- leases

/// A lease as a CREATE answers it.
const Granted = struct { req: LeaseRequest, state: u32, epoch: u16, parent: ?[16]u8 };

/// Give `o`, registered, the lease `req` names on its file, made if it's
/// new: `READ_CACHING` when asked for, else none (MS-SMB2 3.3.5.9.8,
/// 3.3.5.9.11). Not while the file has byte-range locks, which a cached
/// read would bypass, nor past the connection's `max_node_leases` on it.
fn takeLease(srv: *Server, o: *Open, req: LeaseRequest) !Granted {
    const want = req.state & proto.LeaseState.read_caching != 0;
    // Before the grant, so no break queued after it overtakes the reply.
    if (want) o.conn.holdBreaks();
    srv.lock();
    defer srv.unlock();
    const n = o.node.?;
    var others: usize = 0;
    const l = for (n.leases.items) |*l| {
        if (l.conn != o.conn) continue;
        if (std.mem.eql(u8, &l.key, &req.key)) break l;
        others += 1;
    } else l: {
        if (others >= max_node_leases) return .{ .req = req, .state = 0, .epoch = req.epoch, .parent = req.parent };
        try n.leases.append(srv.gpa, .{ .conn = o.conn, .key = req.key, .read = false, .v2 = req.v2, .epoch = req.epoch, .parent = req.parent });
        break :l &n.leases.items[n.leases.items.len - 1];
    };
    o.lease_key = req.key;
    if (!l.read and want and n.locks.items.len == 0 and countRead(n)) {
        l.read = true;
        if (l.v2) l.epoch +%= 1;
    }
    return .{ .req = req, .state = if (l.read) proto.LeaseState.read_caching else 0, .epoch = l.epoch, .parent = l.parent };
}

/// Under the server lock: count a read lease about to be granted on `n`,
/// unless a change is under way. `beginChange` counts its change, then
/// reads `reads`, without the lock; in that order on both sides, one sees
/// the other: a change counted first stops the grant, and one counted
/// after sees `reads`, so takes the lock and breaks the grant.
fn countRead(n: *Node) bool {
    _ = n.reads.fetchAdd(1, .seq_cst);
    if (n.changing.load(.seq_cst) == 0) return true;
    _ = n.reads.fetchSub(1, .seq_cst);
    return false;
}

/// Whether lease `l` is the one `o` was opened under.
fn ownLease(l: *const state.Lease, o: *const Open) bool {
    const k = o.lease_key orelse return false;
    return l.conn == o.conn and std.mem.eql(u8, &l.key, &k);
}

/// The lease breaks one change owes, collected under the server lock and
/// sent after it.
const Breaks = struct {
    const Due = struct { conn: *Conn, b: conn_mod.LeaseBreak };
    list: std.ArrayList(Due) = .empty,

    /// Under the server lock: break to none every read lease on node `n`
    /// but `o`'s own, as MS-FSA 2.1.4.12 lists for a change to the data
    /// (a write, a byte-range lock, setting the end of file or
    /// allocation, an overwriting open). All or nothing.
    fn collect(br: *Breaks, gpa: Allocator, n: *Node, o: *const Open) !void {
        if (n.reads.load(.monotonic) == 0) return;
        var count: usize = 0;
        for (n.leases.items) |*l| {
            if (l.read and !ownLease(l, o)) count += 1;
        }
        try br.list.ensureUnusedCapacity(gpa, count);
        for (n.leases.items) |*l| {
            if (!l.read or ownLease(l, o)) continue;
            l.read = false;
            _ = n.reads.fetchSub(1, .monotonic);
            if (l.v2) l.epoch +%= 1;
            // Held past the lock, which is all that keeps the holder's
            // opens, and so the connection, alive.
            l.conn.ref();
            br.list.appendAssumeCapacity(.{ .conn = l.conn, .b = .{ .key = l.key, .epoch = if (l.v2) l.epoch else 0 } });
        }
    }

    /// Outside the server lock: tell each holder. From `READ_CACHING` no
    /// acknowledgment is due (MS-SMB2 3.3.4.7), so the change goes on at
    /// once.
    fn post(br: *Breaks, gpa: Allocator) void {
        for (br.list.items) |d| {
            d.conn.postBreak(d.b);
            d.conn.unref();
        }
        br.list.deinit(gpa);
    }
};

/// Before `o` changes its file's data: break the other read leases on it,
/// and grant none until `endChange`, which the caller must call once the
/// change is done or failed (and not when this fails). Without the server
/// lock when nobody holds a read lease on the file (`countRead`).
fn beginChange(srv: *Server, o: *const Open) !void {
    const n = o.node orelse return;
    _ = n.changing.fetchAdd(1, .seq_cst);
    if (n.reads.load(.seq_cst) == 0) return;
    var br: Breaks = .{};
    {
        srv.lock();
        defer srv.unlock();
        br.collect(srv.gpa, n, o) catch |e| {
            br.list.deinit(srv.gpa);
            _ = n.changing.fetchSub(1, .seq_cst);
            return e;
        };
    }
    br.post(srv.gpa);
}

/// The change `beginChange` announced is over.
fn endChange(o: *const Open) void {
    const n = o.node orelse return;
    _ = n.changing.fetchSub(1, .seq_cst);
}

/// Under the server lock, as `o` leaves node `n`: end its lease when no
/// other open there holds it.
fn releaseLease(n: *Node, o: *const Open) void {
    const k = o.lease_key orelse return;
    for (n.opens.items) |x| {
        if (x.conn == o.conn and x.lease_key != null and std.mem.eql(u8, &x.lease_key.?, &k)) return;
    }
    for (n.leases.items, 0..) |*l, i| if (ownLease(l, o)) {
        if (l.read) _ = n.reads.fetchSub(1, .monotonic);
        _ = n.leases.swapRemove(i);
        return;
    };
}

// ---------------------------------------------------------------- CLOSE

/// Close a handle: release its node entry and locks, perform a pending
/// delete on the last close, complete its CHANGE_NOTIFYs, and free it.
pub fn closeOpen(conn: *Conn, o: *Open) void {
    const srv = conn.srv;
    // The parent of a file deleted or written, to notify.
    var changed: ?[:0]u8 = null;
    const walked = walkDoomed(srv, conn.gpa, o);
    defer walked.deinit(conn.gpa);
    {
        srv.lock();
        defer srv.unlock();
        if (conn.opens.map.swapRemove(o.volatile_id)) switch (o.kind) {
            .pipe => conn.opens.pipes -= 1,
            .file, .dir => {
                conn.opens.files -= 1;
                srv.files -= 1;
            },
        };
        if (o.node) |n| changed = releaseNode(srv, conn.gpa, n, o, &walked);
    }
    if (o.kind == .dir) conn.cleanupNotifies(o.volatile_id);
    discardOpen(conn.gpa, o);
    if (changed) |p| {
        srv.dirChanged(vfs.dirname(p), conn);
        conn.gpa.free(p);
    }
}

/// Take `o` off node `n`, under the server lock, deleting the pending
/// name on the last close. Returns a copy of the path when the file was
/// deleted or written (null if the copy fails).
fn releaseNode(srv: *Server, gpa: Allocator, n: *Node, o: *Open, walked: *const Doomed) ?[:0]u8 {
    defer srv.dropNodeIfUnused(n);
    for (n.opens.items, 0..) |x, i| if (x == o) {
        _ = n.opens.swapRemove(i);
        break;
    };
    releaseLease(n, o);
    var i: usize = 0;
    while (i < n.locks.items.len) {
        if (n.locks.items[i].owner == o) _ = n.locks.swapRemove(i) else i += 1;
    }
    const last = n.opens.items.len == 0;
    const doomed: ?[:0]const u8 = if (!last) null else if (o.delete_on_close) o.namePath() else n.delete_path;
    // Under the lock, so no CREATE finds the file between the node's end
    // and the unlink (a syscall, not socket I/O).
    if (doomed) |p| walked.remove(srv, p, n.is_dir);
    const changed: ?[:0]const u8 = doomed orelse if (o.modified) o.path else null;
    const copy = if (changed) |p| gpa.dupeSentinel(u8, p, 0) catch null else null;
    // Pending until the last close; this open's name is the one to go.
    if (o.delete_on_close and !last) handOver(srv, n, o);
    return copy;
}

/// Make `o`'s name the node's pending delete as `o` closes, without
/// allocating, so running out of memory can't lose the delete: the open,
/// about to be freed, gives the node its own string.
fn handOver(srv: *Server, n: *Node, o: *Open) void {
    // The node frees it with the server's allocator, which a connection's is.
    std.debug.assert(o.conn.gpa.ptr == srv.gpa.ptr and o.conn.gpa.vtable == srv.gpa.vtable);
    const name = if (o.link) |l| link: {
        o.link = null;
        break :link l;
    } else path: {
        const p = o.path;
        o.path = no_path;
        break :path p;
    };
    if (n.delete_path) |old| srv.gpa.free(old);
    n.delete_path = name;
}

/// An open's path that owns no memory: a pipe's, or one handed over.
const no_path: [:0]u8 = @constCast(@as([:0]const u8, ""));

/// Names removed without the server lock held, which tests check is none.
var removed_unlocked: usize = 0;
/// Paths walked under the server lock to remove a name, which tests check.
var removals_walked_locked: usize = 0;

/// The name a close would delete were it the last (its own on
/// delete-on-close, else the node's pending delete), copied and walked to
/// before the server lock is taken, so that the lock covers only the
/// unlink, not a walk from `/` (one `openat` per component, which a deep
/// tree or a slow file system makes long).
const Doomed = struct {
    path: ?[:0]u8 = null,
    /// Its directory, open, and its name there; null when the walk failed.
    entry: ?vfs.Entry = null,

    fn deinit(d: Doomed, gpa: Allocator) void {
        if (d.entry) |e| e.close();
        if (d.path) |p| gpa.free(p);
    }

    /// Remove `path`, the name the close deletes, under the server lock:
    /// through the entry walked to, when it is that name; else (it changed
    /// since: another handle's delete, or the copy failed) by walking now.
    fn remove(d: *const Doomed, srv: *Server, path: [:0]const u8, is_dir: bool) void {
        if (d.path) |p| if (std.mem.eql(u8, p, path)) {
            // A failed walk found no directory to remove it from.
            if (d.entry) |e| removeEntry(srv, e, is_dir);
            return;
        };
        removeName(srv, path, is_dir);
    }
};

/// `Doomed` for `o`, which is closing.
fn walkDoomed(srv: *Server, gpa: Allocator, o: *const Open) Doomed {
    const copy = copy: {
        srv.lock();
        defer srv.unlock();
        const n = o.node orelse return .{};
        const p: [:0]const u8 = if (o.delete_on_close) o.namePath() else n.delete_path orelse return .{};
        break :copy gpa.dupeSentinel(u8, p, 0) catch return .{};
    };
    return .{ .path = copy, .entry = vfs.entryOf(copy) catch null };
}

/// Remove the directory entry at `path`, walked to under the server lock.
fn removeName(srv: *Server, path: [:0]const u8, is_dir: bool) void {
    if (builtin.is_test) removals_walked_locked += 1;
    const e = vfs.entryOf(path) catch return;
    defer e.close();
    removeEntry(srv, e, is_dir);
}

/// Remove the directory entry `e`, under the server lock: a directory, or
/// a file or a symlink (to a directory too: rmdir(2) won't follow a final
/// link).
fn removeEntry(srv: *Server, e: vfs.Entry, is_dir: bool) void {
    if (builtin.is_test and srv.mutex.tryLock()) {
        srv.unlock();
        removed_unlocked += 1;
    }
    if (is_dir) vfs.rmdirEntry(e) catch |err| switch (err) {
        error.NotDir => vfs.unlinkEntry(e) catch {},
        else => {},
    } else vfs.unlinkEntry(e) catch {};
}

/// Make `o`'s name the node's pending delete, under the server lock.
fn markNode(srv: *Server, n: *Node, o: *const Open) !void {
    const p = try srv.gpa.dupeSentinel(u8, o.namePath(), 0);
    if (n.delete_path) |old| srv.gpa.free(old);
    n.delete_path = p;
}

/// Free an open and what it holds, without touching the tables: one never
/// registered, or (from `closeOpen`) one just taken out of them.
fn discardOpen(gpa: Allocator, o: *Open) void {
    if (o.fd >= 0) vfs.closeFd(o.fd);
    if (o.pipe) |p| {
        p.deinit();
        gpa.destroy(p);
    }
    if (o.dir_names) |names| vfs.freeList(gpa, names);
    gpa.free(o.dir_pattern);
    gpa.free(o.rel_path);
    if (o.path.len > 0) gpa.free(o.path);
    if (o.link) |l| gpa.free(l);
    gpa.destroy(o);
}

/// Close the opens for which `match(o, arg)` holds, in one pass from the
/// end: `closeOpen`'s swap-remove moves into the slot only an entry
/// already passed.
fn closeIf(conn: *Conn, arg: anytype, comptime match: fn (*const Open, @TypeOf(arg)) bool) void {
    var i = conn.opens.map.count();
    while (i > 0) {
        i -= 1;
        const o = conn.opens.map.values()[i];
        if (match(o, arg)) closeOpen(conn, o);
    }
}

fn ofSession(o: *const Open, session_id: u64) bool {
    return o.session_id == session_id;
}

fn onTree(o: *const Open, tree: *const Tree) bool {
    return o.tree == tree;
}

/// Close a session's opens, for LOGOFF.
pub fn closeSessionOpens(conn: *Conn, session_id: u64) void {
    closeIf(conn, session_id, ofSession);
}

/// Close a tree's opens, for TREE_DISCONNECT.
pub fn closeTreeOpens(conn: *Conn, tree: *const Tree) void {
    closeIf(conn, tree, onTree);
}

/// Close every open of the connection, for its teardown: the last entry
/// each time, so each swap-remove moves nothing.
pub fn closeEveryOpen(conn: *Conn) void {
    while (conn.opens.map.count() > 0) {
        const values = conn.opens.map.values();
        closeOpen(conn, values[values.len - 1]);
    }
}

fn close(ctx: *Ctx, b: []const u8, out: *Buf) !Reply {
    try need(b, 24);
    const flags = wire.get16(b, 2);
    const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
    const info: ?vfs.Info = if (flags & 1 != 0 and o.kind != .pipe) statOpen(ctx.srv(), ctx.gpa(), o) catch null else null;
    const attrs = if (info) |i| attrsOf(ctx.srv(), i, o) else 0;
    closeOpen(ctx.conn, o);
    try out.u16_(60);
    try out.u16_(if (info != null) 1 else 0);
    try out.u32_(0);
    if (info) |i| {
        const sz = sizes(i);
        try times(out, i);
        try out.u64_(sz.alloc);
        try out.u64_(sz.eof);
    } else try out.zeros(48);
    try out.u32_(attrs);
    return st(Status.success);
}

// ---------------------------------------------------------------- FLUSH

fn flush(ctx: *Ctx, b: []const u8, out: *Buf) !Reply {
    try need(b, 24);
    const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
    if (o.kind == .file) {
        if (o.access & write_rights == 0) return st(Status.access_denied);
        try vfs.sync(o.fd);
    }
    try out.u16_(4);
    try out.u16_(0);
    return st(Status.success);
}

// ---------------------------------------------------------------- READ / WRITE

fn read(ctx: *Ctx, b: []const u8, out: *Buf) !Reply {
    const gpa = ctx.gpa();
    try need(b, 48);
    const len = wire.get32(b, 4);
    const off = wire.get64(b, 8);
    const min = wire.get32(b, 32);
    const o = lookup(ctx, b, 16) orelse return st(Status.file_closed);
    if (len > max_io_size) return st(Status.invalid_parameter);
    try out.u16_(17);
    try out.u8_(hdr + 16); // DataOffset
    try out.u8_(0);
    try out.u32_(0); // DataLength (patched)
    try out.u32_(0); // DataRemaining
    try out.u32_(0);
    try out.list.ensureUnusedCapacity(gpa, len);
    const dest = out.list.unusedCapacitySlice()[0..len];
    var status = Status.success;
    var n: usize = 0;
    switch (o.kind) {
        .dir => return st(Status.invalid_device_request),
        .pipe => {
            n = o.pipe.?.read(dest);
            if (o.pipe.?.pending() > 0) status = Status.buffer_overflow;
        },
        .file => {
            if (o.access & read_rights == 0) return st(Status.access_denied);
            if (lockConflict(ctx.srv(), o, off, len, .read)) return st(Status.file_lock_conflict);
            n = try vfs.pread(o.fd, dest, off);
            if ((n == 0 and len > 0) or n < min) return st(Status.end_of_file);
            o.position = off + n;
            _ = ctx.srv().stats.data_read.fetchAdd(n, .monotonic);
        },
    }
    out.list.items.len += n;
    out.set32(hdr + 4, @intCast(n));
    return st(status);
}

/// srvsvc needs the share list for NetrShareEnum.
fn pipeWrite(ctx: *Ctx, pipe: *rpc.Pipe, data: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(ctx.gpa());
    defer arena.deinit();
    const a = arena.allocator();
    const shares = try ctx.srv().host.listShares(a);
    const entries = try a.alloc(rpc.ShareEntry, shares.len + 1);
    for (shares, entries[0..shares.len]) |s, *e| e.* = .{ .name = s.name, .comment = s.comment, .kind = rpc.stype_disktree };
    entries[shares.len] = .{ .name = "IPC$", .comment = "IPC Service", .kind = rpc.stype_ipc_special };
    try pipe.write(data, entries);
}

fn write(ctx: *Ctx, msg: []const u8, b: []const u8, out: *Buf) !Reply {
    try need(b, 48);
    const data_off = wire.get16(b, 2);
    const len = wire.get32(b, 4);
    var off = wire.get64(b, 8);
    const flags = wire.get32(b, 44);
    const o = lookup(ctx, b, 16) orelse return st(Status.file_closed);
    if (len > max_io_size) return st(Status.invalid_parameter);
    const data = try wire.slice(msg, data_off, len);
    switch (o.kind) {
        .dir => return st(Status.invalid_device_request),
        .pipe => try pipeWrite(ctx, o.pipe.?, data),
        .file => {
            if (o.access & write_rights == 0) return st(Status.access_denied);
            if (off == std.math.maxInt(u64)) off = (try vfs.statFd(o.fd)).size;
            if (lockConflict(ctx.srv(), o, off, len, .write)) return st(Status.file_lock_conflict);
            try beginChange(ctx.srv(), o);
            defer endChange(o);
            try vfs.pwriteAll(o.fd, data, off);
            if (flags & 1 != 0 or o.create_options & CreateOptions.write_through != 0) try vfs.sync(o.fd) else vfs.startWriteback(o.fd, off, len) catch {};
            o.position = off + len;
            if (len > 0) o.modified = true;
            _ = ctx.srv().stats.data_written.fetchAdd(len, .monotonic);
        },
    }
    try out.u16_(17);
    try out.u16_(0);
    try out.u32_(len);
    try out.u32_(0);
    try out.u16_(0);
    try out.u16_(0);
    return st(Status.success);
}

// ---------------------------------------------------------------- LOCK

fn lock(ctx: *Ctx, b: []const u8, out: *Buf) !Reply {
    const srv = ctx.srv();
    try need(b, 24);
    const count = wire.get16(b, 2);
    const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
    if (count == 0) return st(Status.invalid_parameter);
    if (count > max_lock_elements) return st(Status.insufficient_resources);
    const elems = try wire.slice(b, 24, @as(usize, count) * 24);
    if (o.kind != .file) return st(Status.invalid_parameter);
    const unlocking = wire.get32(elems, 16) & proto.LockFlags.unlock != 0;
    // Locking needs read or write data access, as NtLockFile and
    // LockFileEx require (MS-SMB2 3.3.5.14 lists STATUS_ACCESS_DENIED;
    // MS-FSA 2.1.5.8 leaves the check to the I/O manager). Unlocking needs
    // only the lock.
    if (!unlocking and o.access & (Access.read_data | Access.write_data) == 0) return st(Status.access_denied);
    // MS-FSA 2.1.5.8 and 2.1.5.9: no range may reach past byte 2^64 - 1.
    for (0..count) |k| {
        const off = wire.get64(elems, k * 24);
        const len = wire.get64(elems, k * 24 + 8);
        if (len != 0 and off +% (len - 1) < off) return st(Status.invalid_lock_range);
    }
    // Leases break once the locks are in, under the same hold, so none is
    // granted in between; the breaks go out after it.
    var br: Breaks = .{};
    defer br.post(srv.gpa);
    srv.lock();
    defer srv.unlock();
    const n = o.node.?;
    const before = n.locks.items.len;
    var owned: usize = 0;
    if (!unlocking) for (n.locks.items) |l| {
        if (l.owner == o) owned += 1;
    };
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const e = elems[i * 24 ..][0..24];
        const off = wire.get64(e, 0);
        const len = wire.get64(e, 8);
        const f = wire.get32(e, 16);
        if (unlocking) {
            // MS-SMB2 3.3.5.14.1: only SHARED or EXCLUSIVE is wrong on an
            // unlock; FAIL_IMMEDIATELY may be ignored.
            if (f & ~proto.LockFlags.fail_immediately != proto.LockFlags.unlock) return st(Status.invalid_parameter);
            const k = for (n.locks.items, 0..) |l, k| {
                if (l.owner == o and l.off == off and l.len == len) break k;
            } else return st(Status.range_not_locked);
            _ = n.locks.orderedRemove(k);
            continue;
        }
        const kind = f & ~proto.LockFlags.fail_immediately;
        const exclusive = kind == proto.LockFlags.exclusive;
        const bad = (kind != proto.LockFlags.shared and !exclusive) or (count > 1 and f & proto.LockFlags.fail_immediately == 0);
        const conflict = for (n.locks.items) |l| {
            if (l.overlaps(off, len) and (exclusive or l.exclusive)) break true;
        } else false;
        const full = n.locks.items.len >= max_node_locks or owned >= max_open_locks;
        if (bad or conflict or full) {
            n.locks.shrinkRetainingCapacity(before);
            return st(if (bad) Status.invalid_parameter else if (conflict) Status.lock_not_granted else Status.insufficient_resources);
        }
        n.locks.append(srv.gpa, .{ .off = off, .len = len, .exclusive = exclusive, .owner = o }) catch {
            n.locks.shrinkRetainingCapacity(before);
            return st(Status.insufficient_resources);
        };
        owned += 1;
    }
    if (!unlocking) br.collect(srv.gpa, n, o) catch {
        n.locks.shrinkRetainingCapacity(before);
        return st(Status.insufficient_resources);
    };
    try out.u16_(4);
    try out.u16_(0);
    return st(Status.success);
}

// ---------------------------------------------------------------- QUERY_DIRECTORY

fn dirEntryFixed(class: u8) ?usize {
    return switch (class) {
        FileInfo.directory => 64,
        FileInfo.full_directory => 68,
        FileInfo.both_directory => 94,
        FileInfo.id_both_directory => 104,
        FileInfo.id_full_directory => 80,
        FileInfo.names => 12,
        else => null,
    };
}

fn dirEntry(out: *Buf, class: u8, name: []const u8, i: vfs.Info, root_dev: u64) !void {
    const name_len: u32 = @intCast(wire.utf16Len(name));
    try out.u32_(0); // NextEntryOffset (patched)
    try out.u32_(0); // FileIndex
    if (class == FileInfo.names) {
        try out.u32_(name_len);
        _ = try out.utf16(name);
        return;
    }
    const sz = sizes(i);
    try times(out, i);
    try out.u64_(sz.eof);
    try out.u64_(sz.alloc);
    try out.u32_(i.attributes(name));
    try out.u32_(name_len);
    switch (class) {
        FileInfo.full_directory => try out.u32_(0),
        FileInfo.both_directory => {
            try out.u32_(0);
            try out.zeros(26); // ShortNameLength, Reserved, ShortName
        },
        FileInfo.id_both_directory => {
            try out.u32_(0);
            try out.zeros(28); // ShortNameLength, Reserved1, ShortName, Reserved2
            try out.u64_(i.fileId(root_dev));
        },
        FileInfo.id_full_directory => {
            try out.u32_(0);
            try out.u32_(0);
            try out.u64_(i.fileId(root_dev));
        },
        else => {},
    }
    _ = try out.utf16(name);
}

/// Metadata for a directory entry; null when it vanished or is a symlink
/// that leaves the share.
fn entryInfo(ctx: *Ctx, o: *Open, name: []const u8) !?vfs.Info {
    const gpa = ctx.gpa();
    if (std.mem.eql(u8, name, ".")) return try vfs.statFd(o.fd);
    if (std.mem.eql(u8, name, "..")) {
        // The share root's `..` is itself, however it was reached (also as
        // a symlink to the root): nothing above the share shows.
        const self = try vfs.statFd(o.fd);
        if (isRoot(ctx.srv(), o)) return self;
        // The directory the tree connected to (held), not what its path
        // names now.
        const root = if (ctx.tree.root_fd >= 0) try vfs.statFd(ctx.tree.root_fd) else try vfs.statPath(ctx.tree.root);
        if (self.dev == root.dev and self.ino == root.ino) return self;
        // By its path, physical and beneath the root, not the kernel's
        // `..`: the directory may have been moved out of the share.
        const p = try openPath(ctx.srv(), gpa, o);
        defer gpa.free(p);
        const parent = try gpa.dupeSentinel(u8, vfs.dirname(p), 0);
        defer gpa.free(parent);
        return vfs.statPath(parent) catch null;
    }
    const z = try gpa.dupeSentinel(u8, name, 0);
    defer gpa.free(z);
    const i = vfs.lstatAt(o.fd, z) catch return null;
    if (i.kind != .symlink) return if (i.kind == .other) null else i;
    const dir = try relPath(ctx.srv(), gpa, o);
    defer gpa.free(dir);
    const rel = if (dir.len == 0) try gpa.dupe(u8, name) else try std.fmt.allocPrint(gpa, "{s}/{s}", .{ dir, name });
    defer gpa.free(rel);
    const r = resolveIn(gpa, ctx.tree, rel) catch return null;
    defer r.deinit(gpa);
    return r.info;
}

fn queryDirectory(ctx: *Ctx, msg: []const u8, b: []const u8, out: *Buf) !Reply {
    const gpa = ctx.gpa();
    try need(b, 32);
    const class = b[2];
    const flags = b[3];
    const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
    const out_len = @min(wire.get32(b, 28), max_io_size);
    if (o.kind != .dir) return st(Status.invalid_parameter);
    // FILE_LIST_DIRECTORY is FILE_READ_DATA's bit.
    if (o.access & Access.read_data == 0 or o.fd < 0) return st(Status.access_denied);
    const fixed = dirEntryFixed(class) orelse return st(Status.invalid_info_class);

    const restart = flags & (proto.QueryDirFlags.restart_scans | proto.QueryDirFlags.reopen) != 0;
    if (restart or o.dir_names == null) {
        const pattern = try utf16Arg(gpa, msg, wire.get16(b, 24), wire.get16(b, 26));
        errdefer gpa.free(pattern);
        const listed = try vfs.listDir(gpa, o.fd);
        defer gpa.free(listed);
        // The names move into `names` below; until then they are ours.
        errdefer for (listed) |x| gpa.free(x);
        var names = try gpa.alloc([]u8, listed.len + 2);
        errdefer gpa.free(names);
        names[0] = try gpa.dupe(u8, ".");
        errdefer gpa.free(names[0]);
        names[1] = try gpa.dupe(u8, "..");
        @memcpy(names[2..], listed);
        if (o.dir_names) |old| vfs.freeList(gpa, old);
        gpa.free(o.dir_pattern);
        o.dir_names = names;
        o.dir_pattern = pattern;
        o.dir_pos = 0;
        o.dir_any = false;
    }
    const names = o.dir_names.?;

    try out.u16_(9);
    try out.u16_(hdr + 8);
    try out.u32_(0); // OutputBufferLength (patched)
    const base = out.len();
    var last: ?usize = null;
    while (o.dir_pos < names.len) {
        const name = names[o.dir_pos];
        if (!vfs.wildcardMatch(o.dir_pattern, name)) {
            o.dir_pos += 1;
            continue;
        }
        const info = try entryInfo(ctx, o, name) orelse {
            o.dir_pos += 1;
            continue;
        };
        const pad = if (last == null) 0 else (8 - (out.len() - base) % 8) % 8;
        const size = fixed + wire.utf16Len(name);
        if (out.len() - base + pad + size > out_len) {
            if (last == null) return st(Status.info_length_mismatch);
            break;
        }
        try out.zeros(pad);
        const at = out.len();
        if (last) |l| out.set32(l, @intCast(at - l));
        try dirEntry(out, class, name, info, ctx.tree.dev);
        last = at;
        o.dir_pos += 1;
        o.dir_any = true;
        if (flags & proto.QueryDirFlags.return_single_entry != 0) break;
    }
    if (last == null) {
        out.list.shrinkRetainingCapacity(hdr);
        return st(if (o.dir_any) Status.no_more_files else Status.no_such_file);
    }
    out.set32(hdr + 4, @intCast(out.len() - base));
    return st(Status.success);
}

// ---------------------------------------------------------------- CHANGE_NOTIFY

fn changeNotify(ctx: *Ctx, msg: []const u8, b: []const u8) !Reply {
    try need(b, 32);
    const flags = wire.get16(b, 2);
    const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
    if (o.kind != .dir) return st(Status.invalid_parameter);
    // MS-SMB2 3.3.5.19: a handle that can't list the directory can't watch it.
    if (o.access & Access.read_data == 0) return st(Status.access_denied);
    const s = ctx.session;
    return .{ .status = Status.pending, .notify = .{
        .async_id = 0,
        .msg_id = wire.get64(msg, 24),
        .session_id = s.id,
        .tree_id = ctx.tree.id,
        .volatile_id = o.volatile_id,
        .dir_path = try openPath(ctx.srv(), ctx.gpa(), o),
        .watch_tree = flags & 1 != 0,
        .protection = s.protection(ctx.encrypted),
    } };
}

// ---------------------------------------------------------------- QUERY_INFO

fn queryInfo(ctx: *Ctx, b: []const u8, out: *Buf) !Reply {
    try need(b, 40);
    const info_type = b[2];
    const class = b[3];
    const out_len = wire.get32(b, 4);
    const addl = wire.get32(b, 16);
    const o = lookup(ctx, b, 24) orelse return st(Status.file_closed);
    try out.u16_(9);
    try out.u16_(hdr + 8);
    try out.u32_(0); // OutputBufferLength (patched)
    const base = out.len();
    // The fixed part of a variable-size class; a buffer that holds it gets
    // as much of the rest as fits.
    var fixed_part: ?usize = null;
    switch (info_type) {
        proto.InfoType.file => {
            fixed_part = switch (class) {
                FileInfo.all => 100,
                FileInfo.stream => 24,
                FileInfo.normalized_name, FileInfo.name => 4,
                else => null,
            };
            const attr_class = switch (class) {
                FileInfo.basic, FileInfo.all, FileInfo.network_open, FileInfo.attribute_tag => true,
                else => false,
            };
            if (attr_class and o.access & Access.read_attributes == 0) return st(Status.access_denied);
            if (try queryFile(ctx, o, class, out)) |s| return st(s);
        },
        proto.InfoType.filesystem => {
            fixed_part = switch (class) {
                FsInfo.volume => 18,
                FsInfo.attribute => 12,
                else => null,
            };
            if (try queryFs(ctx, o, class, out)) |s| return st(s);
        },
        proto.InfoType.security => {
            try securityDescriptor(out, addl, ctx.tree.maxAccess(), o.kind == .dir);
            const n = out.len() - base;
            if (n > out_len) {
                out.list.shrinkRetainingCapacity(hdr);
                try out.u16_(9);
                try out.u16_(0);
                try out.u32_(4); // ByteCount
                try out.u32_(@intCast(n)); // required size
                return .{ .status = Status.buffer_too_small, .keep_body = true };
            }
        },
        else => return st(Status.invalid_parameter),
    }
    var n = out.len() - base;
    var status = Status.success;
    if (n > out_len) {
        if (out_len < fixed_part orelse n) return st(Status.info_length_mismatch);
        out.list.shrinkRetainingCapacity(base + out_len);
        n = out_len;
        status = Status.buffer_overflow;
    }
    out.set32(hdr + 4, @intCast(n));
    return st(status);
}

fn queryFile(ctx: *Ctx, o: *Open, class: u8, out: *Buf) !?u32 {
    const srv = ctx.srv();
    const gpa = ctx.gpa();
    const i = try infoOf(ctx, o);
    const attrs = attrsOf(srv, i, o);
    const sz = sizes(i);
    const pending = blk: {
        const n = o.node orelse break :blk false;
        srv.lock();
        defer srv.unlock();
        break :blk n.deletePending();
    };
    const rel = try relPath(srv, gpa, o);
    defer gpa.free(rel);
    switch (class) {
        FileInfo.basic => {
            try times(out, i);
            try out.u32_(attrs);
            try out.u32_(0);
        },
        FileInfo.standard => try standardInfo(out, i, pending),
        FileInfo.internal => try out.u64_(i.fileId(ctx.tree.dev)),
        FileInfo.ea, FileInfo.alignment => try out.u32_(0),
        FileInfo.access => try out.u32_(o.access),
        FileInfo.position => try out.u64_(o.position),
        FileInfo.mode => try out.u32_(o.create_options & 0x3E),
        FileInfo.all => {
            try times(out, i);
            try out.u32_(attrs);
            try out.u32_(0);
            try standardInfo(out, i, pending);
            try out.u64_(i.fileId(ctx.tree.dev));
            try out.u32_(0); // EaSize
            try out.u32_(o.access);
            try out.u64_(o.position);
            try out.u32_(o.create_options & 0x3E);
            try out.u32_(0); // AlignmentRequirement
            try nameInfo(out, "\\", rel);
        },
        FileInfo.network_open => {
            try times(out, i);
            try out.u64_(sz.alloc);
            try out.u64_(sz.eof);
            try out.u32_(attrs);
            try out.u32_(0);
        },
        FileInfo.attribute_tag => {
            try out.u32_(attrs);
            try out.u32_(0);
        },
        FileInfo.stream => if (!i.isDir()) {
            try out.u32_(0);
            try out.u32_(@intCast(wire.utf16Len("::$DATA")));
            try out.u64_(sz.eof);
            try out.u64_(sz.alloc);
            _ = try out.utf16("::$DATA");
        },
        FileInfo.normalized_name => try nameInfo(out, "", rel),
        FileInfo.name => try nameInfo(out, "\\", rel),
        // Extended attributes aren't stored; the kernel client lists them
        // for `ls -l` and reads this status as "none" (anything else is EIO).
        FileInfo.full_ea => return Status.no_eas_on_file,
        else => return Status.invalid_info_class,
    }
    return null;
}

fn standardInfo(out: *Buf, i: vfs.Info, pending: bool) !void {
    const sz = sizes(i);
    try out.u64_(sz.alloc);
    try out.u64_(sz.eof);
    try out.u32_(i.nlink);
    try out.u8_(@intFromBool(pending));
    try out.u8_(@intFromBool(i.isDir()));
    try out.u16_(0);
}

/// FILE_NAME_INFORMATION: `prefix`, then the share-relative path in
/// Windows form ("dir\file").
fn nameInfo(out: *Buf, prefix: []const u8, rel: []const u8) !void {
    const len_at = try out.reserve(4);
    const start = out.len();
    _ = try out.utf16(prefix);
    const path = out.len();
    _ = try out.utf16(rel);
    // '/' is one UTF-16 unit, and no other unit equals it.
    var i = path;
    while (i < out.len()) : (i += 2) {
        if (wire.get16(out.items(), i) == '/') out.set16(i, '\\');
    }
    out.set32(len_at, @intCast(out.len() - start));
}

fn queryFs(ctx: *Ctx, o: *Open, class: u8, out: *Buf) !?u32 {
    if (o.kind == .pipe) return Status.invalid_parameter;
    // The open's file system, else (an attribute-only open) the share's,
    // through the root the tree connected to.
    const opened = o.fd < 0 and ctx.tree.root_fd < 0;
    const fd = if (o.fd >= 0) o.fd else if (ctx.tree.root_fd >= 0) ctx.tree.root_fd else try vfs.openDir(ctx.tree.root);
    defer if (opened) vfs.closeFd(fd);
    const bps: u32 = 512;
    switch (class) {
        FsInfo.volume => {
            try out.u64_(0); // VolumeCreationTime
            try out.u32_(std.hash.Crc32.hash(ctx.tree.share));
            try out.u32_(@intCast(wire.utf16Len(ctx.tree.share)));
            try out.u8_(0);
            try out.u8_(0);
            _ = try out.utf16(ctx.tree.share);
        },
        FsInfo.size, FsInfo.full_size => {
            const v = try vfs.volInfo(fd);
            const spu: u32 = @intCast(@max(1, v.block_size / bps));
            try out.u64_(v.total);
            try out.u64_(v.avail);
            if (class == FsInfo.full_size) try out.u64_(v.free);
            try out.u32_(spu);
            try out.u32_(bps);
        },
        FsInfo.device => {
            try out.u32_(7); // FILE_DEVICE_DISK
            try out.u32_(0);
        },
        FsInfo.attribute => {
            // FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
            try out.u32_(0x2 | 0x4);
            try out.u32_(255);
            try out.u32_(@intCast(wire.utf16Len("NTFS")));
            _ = try out.utf16("NTFS");
        },
        FsInfo.sector_size => {
            for (0..4) |_| try out.u32_(bps);
            try out.u32_(0x3); // aligned device and partition
            try out.u32_(0);
            try out.u32_(0);
        },
        else => return Status.invalid_info_class,
    }
    return null;
}

/// Self-relative security descriptor: Everyone owns the object and is
/// granted `mask` (what the tree allows).
fn securityDescriptor(out: *Buf, addl: u32, mask: u32, inherit: bool) !void {
    const everyone = [_]u8{ 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    const start = out.len();
    const dacl = addl & 4 != 0;
    try out.u8_(1); // Revision
    try out.u8_(0);
    try out.u16_(0x8000 | @as(u16, if (dacl) 0x0004 else 0)); // SELF_RELATIVE, DACL_PRESENT
    const offs = try out.reserve(16); // Owner, Group, Sacl, Dacl
    if (addl & 1 != 0) {
        out.set32(offs, @intCast(out.len() - start));
        try out.bytes(&everyone);
    }
    if (addl & 2 != 0) {
        out.set32(offs + 4, @intCast(out.len() - start));
        try out.bytes(&everyone);
    }
    if (dacl) {
        out.set32(offs + 12, @intCast(out.len() - start));
        try out.u8_(2); // ACL revision
        try out.u8_(0);
        try out.u16_(8 + 8 + everyone.len);
        try out.u16_(1);
        try out.u16_(0);
        try out.u8_(0); // ACCESS_ALLOWED_ACE_TYPE
        try out.u8_(if (inherit) 0x3 else 0); // OBJECT_INHERIT | CONTAINER_INHERIT
        try out.u16_(8 + everyone.len);
        try out.u32_(mask);
        try out.bytes(&everyone);
    }
}

// ---------------------------------------------------------------- SET_INFO

fn setInfo(ctx: *Ctx, msg: []const u8, b: []const u8, out: *Buf) !Reply {
    try need(b, 32);
    const info_type = b[2];
    const class = b[3];
    const data = try wire.slice(msg, wire.get16(b, 8), wire.get32(b, 4));
    const o = lookup(ctx, b, 16) orelse return st(Status.file_closed);
    const s: ?u32 = switch (info_type) {
        // Security descriptors are synthesized; changes are accepted and ignored.
        proto.InfoType.security => null,
        proto.InfoType.file => if (o.kind == .pipe) Status.not_supported else try setFile(ctx, o, class, data),
        else => Status.not_supported,
    };
    if (s) |x| return st(x);
    try out.u16_(2);
    return st(Status.success);
}

fn ntTime(v: u64) ?u64 {
    // 0 leaves the time alone; -1 and -2 suspend and resume automatic updates.
    return if (v == 0 or v >= std.math.maxInt(u64) - 1) null else v;
}

fn setFile(ctx: *Ctx, o: *Open, class: u8, data: []const u8) !?u32 {
    switch (class) {
        FileInfo.basic => return setBasic(ctx, o, data),
        FileInfo.end_of_file, FileInfo.allocation => {
            if (data.len < 8) return Status.info_length_mismatch;
            if (o.access & Access.write_data == 0) return Status.access_denied;
            if (o.kind != .file) return Status.invalid_parameter;
            const v = wire.get64(data, 0);
            if (class == FileInfo.allocation and v >= (try vfs.statFd(o.fd)).size) return null;
            try beginChange(ctx.srv(), o);
            defer endChange(o);
            try vfs.truncate(o.fd, v);
            o.modified = true;
        },
        FileInfo.disposition => {
            if (data.len < 1) return Status.info_length_mismatch;
            return if (data[0] != 0) markDelete(ctx, o, .refuse) else unmarkDelete(ctx, o);
        },
        FileInfo.disposition_ex => {
            if (data.len < 4) return Status.info_length_mismatch;
            const flags = wire.get32(data, 0);
            if (flags & proto.DispositionFlags.delete == 0) return unmarkDelete(ctx, o);
            const ro: ReadOnly = if (flags & proto.DispositionFlags.ignore_readonly_attribute != 0) .ignore else .refuse;
            return markDelete(ctx, o, ro);
        },
        FileInfo.rename => return rename(ctx, o, data),
        FileInfo.position => {
            if (data.len < 8) return Status.info_length_mismatch;
            o.position = wire.get64(data, 0);
        },
        FileInfo.mode => {},
        FileInfo.link => return Status.not_supported,
        FileInfo.full_ea => return Status.eas_not_supported,
        else => return Status.invalid_info_class,
    }
    return null;
}

/// FileBasicInformation: times, and the read-only attribute as the mode's
/// write bits (directories keep theirs).
fn setBasic(ctx: *Ctx, o: *Open, data: []const u8) !?u32 {
    const gpa = ctx.gpa();
    const srv = ctx.srv();
    if (data.len < 36) return Status.info_length_mismatch;
    if (o.access & Access.write_attributes == 0) return Status.access_denied;
    const at = ntTime(wire.get64(data, 8));
    const mt = ntTime(wire.get64(data, 16));
    const attrs = wire.get32(data, 32);
    const i = try statOpen(srv, gpa, o);
    const mode = if (attrs == 0 or i.isDir())
        i.mode
    else if (attrs & proto.Attr.readonly != 0)
        i.mode & ~@as(u32, 0o222)
    else if (i.mode & 0o222 == 0)
        i.mode | 0o200
    else
        i.mode;
    const set_times = at != null or mt != null;
    if (o.fd >= 0) {
        if (set_times) try vfs.setTimes(o.fd, at, mt);
        if (mode != i.mode) try vfs.chmod(o.fd, mode);
    } else if (set_times or mode != i.mode) {
        const p = try openPath(srv, gpa, o);
        defer gpa.free(p);
        // Still the file this open found: a hard link to another, renamed
        // in since, is refused.
        const id = o.node.?.key;
        if (set_times) try vfs.setTimesPathOf(p, at, mt, id);
        if (mode != i.mode) try vfs.chmodPathOf(p, mode, id);
    }
    return null;
}

/// Whether `o` may delete (or rename) its file: never the share root.
fn mayDelete(srv: *Server, o: *const Open) bool {
    return o.access & Access.delete != 0 and !isRoot(srv, o);
}

/// Whether `o` is its tree's root.
fn isRoot(srv: *Server, o: *const Open) bool {
    srv.lock();
    defer srv.unlock();
    return o.rel_path.len == 0;
}

/// What a delete makes of the read-only attribute: FileDispositionInformation
/// is refused by it; FileDispositionInformationEx may ask to ignore it
/// (FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE, MS-FSCC 2.4.11.2).
const ReadOnly = enum { refuse, ignore };

/// Mark the file for deletion when its last handle closes: this open's
/// name (the link itself, when it is one, whatever its target holds).
fn markDelete(ctx: *Ctx, o: *Open, ro: ReadOnly) !?u32 {
    if (!mayDelete(ctx.srv(), o)) return Status.access_denied;
    const gpa = ctx.gpa();
    const srv = ctx.srv();
    const is_link = link: {
        srv.lock();
        defer srv.unlock();
        break :link o.link != null;
    };
    if (!is_link) {
        const i = try statOpen(srv, gpa, o);
        if (ro == .refuse and readOnlyFile(i)) return Status.cannot_delete;
        if (i.isDir()) {
            // An open for DELETE alone may have no descriptor: list by
            // path, which fails as the host refused it (ACCESS_DENIED).
            const fd = if (o.fd >= 0) o.fd else fd: {
                const p = try openPath(srv, gpa, o);
                defer gpa.free(p);
                break :fd try vfs.openDir(p);
            };
            defer if (fd != o.fd) vfs.closeFd(fd);
            const names = try vfs.listDir(gpa, fd);
            defer vfs.freeList(gpa, names);
            if (names.len > 0) return Status.directory_not_empty;
        }
    }
    srv.lock();
    defer srv.unlock();
    try markNode(srv, o.node.?, o);
    return null;
}

/// Cancel a pending delete, this handle's delete-on-close included.
fn unmarkDelete(ctx: *Ctx, o: *Open) ?u32 {
    if (!mayDelete(ctx.srv(), o)) return Status.access_denied;
    o.delete_on_close = false;
    const srv = ctx.srv();
    srv.lock();
    defer srv.unlock();
    const n = o.node.?;
    if (n.delete_path) |p| srv.gpa.free(p);
    n.delete_path = null;
    return null;
}

fn rename(ctx: *Ctx, o: *Open, data: []const u8) !?u32 {
    const gpa = ctx.gpa();
    const srv = ctx.srv();
    if (data.len < 20) return Status.info_length_mismatch;
    // SMB2 names the target from the share root (MS-SMB2 3.3.5.21.1).
    if (wire.get64(data, 8) != 0) return Status.invalid_parameter;
    const replace = data[0] != 0;
    if (!mayDelete(ctx.srv(), o)) return Status.access_denied;
    const name = try wire.utf16ToUtf8(gpa, try wire.slice(data, 20, wire.get32(data, 16)));
    defer gpa.free(name);
    const new_rel = vfs.normalize(gpa, name) catch |e| switch (e) {
        error.Invalid => return Status.object_name_invalid,
        else => |x| return x,
    };
    defer gpa.free(new_rel);
    if (new_rel.len == 0) return Status.object_name_invalid;

    var tries: usize = max_rename_walks;
    while (true) : (tries -= 1) {
        const old_path, const gen = old: {
            srv.lock();
            defer srv.unlock();
            break :old .{ try gpa.dupeSentinel(u8, o.namePath(), 0), srv.renames };
        };
        defer gpa.free(old_path);
        const res = resolveIn(gpa, ctx.tree, new_rel) catch |e| return vfs.status(e);
        defer res.deinit(gpa);
        const target = switch (try renameTarget(gpa, o, res, new_rel, old_path, replace)) {
            .ok => |t| t orelse return null,
            .fail => |s| return s,
        };
        defer gpa.free(target.path);
        var moved: std.ArrayList(u64) = .empty;
        defer moved.deinit(gpa);
        if (moveFile(ctx, o, old_path, gen, target, new_rel, &moved) catch |e| switch (e) {
            error.Stale => if (tries > 1) continue else return Status.access_denied,
            else => |x| return x,
        }) |s| return s;

        srv.dirRenamed(moved.items, target.path);
        parentChanged(ctx, old_path);
        if (!std.mem.eql(u8, vfs.dirname(old_path), vfs.dirname(target.path))) parentChanged(ctx, target.path);
        return null;
    }
}

const RenameTarget = struct {
    /// Host path, the caller's to free.
    path: [:0]u8,
    how: enum {
        /// The same file under another spelling.
        case_only,
        /// Nothing was there; one that appears since stays.
        no_replace,
        /// Whatever is there goes.
        replace,
    },
};

/// Where `o`'s file goes, given the resolved new name: null when it's the
/// name it has, or the status refusing the rename.
fn renameTarget(gpa: Allocator, o: *Open, res: vfs.Resolved, new_rel: []const u8, old_path: []const u8, replace: bool) !Checked(?RenameTarget) {
    // A symlink there is replaced itself, not its target.
    const ti = res.info orelse return .{ .ok = .{
        .path = try gpa.dupeSentinel(u8, res.entry(), 0),
        .how = if (replace) .replace else .no_replace,
    } };
    const self = o.node.?.key;
    // Only a spelling of its own name: another name of the same file (a
    // link to it, a hard link) is a name like any other.
    if (ti.dev == self.dev and ti.ino == self.ino) case: {
        const path = try std.fmt.allocPrintSentinel(gpa, "{s}/{s}", .{ vfs.dirname(res.entry()), vfs.basename(new_rel) }, 0);
        if (std.mem.eql(u8, path, old_path)) {
            gpa.free(path);
            return .{ .ok = null };
        }
        if (!vfs.eqlFold(path, old_path)) {
            gpa.free(path);
            break :case;
        }
        return .{ .ok = .{ .path = path, .how = .case_only } };
    }
    if (!replace) return .{ .fail = Status.object_name_collision };
    // `moveFile` checks what it replaces, under the lock it renames in.
    return .{ .ok = .{ .path = try gpa.dupeSentinel(u8, res.entry(), 0), .how = .replace } };
}

/// What a replacing rename would replace, judged before the server lock
/// (the judging walks from the share's root, following links): the entry
/// there, and what it leads to in the share.
const Replaced = struct {
    /// The entry itself (a symlink, not its target); null for none.
    entry: ?state.NodeKey,
    /// What it leads to in the share; null for nothing (gone, dangling, or
    /// a link out of the share), which no open has.
    leads: ?vfs.Info,

    /// Judge what is at `to`, host path `path` in the share at `root`;
    /// the status refusing the rename outright, or what is there.
    fn judge(gpa: Allocator, tree: *const Tree, to: vfs.Entry, path: [:0]const u8) !Checked(Replaced) {
        const rel = relUnder(tree.root, path) orelse return .{ .fail = Status.access_denied };
        const entry = try keyAt(to);
        const r = resolveIn(gpa, tree, rel) catch |e| switch (e) {
            error.NotFound, error.PathNotFound, error.AccessDenied => return .{ .ok = .{ .entry = entry, .leads = null } },
            else => |x| return x,
        };
        defer r.deinit(gpa);
        return .{ .ok = .{ .entry = entry, .leads = r.info } };
    }

    /// Under the server lock, so nothing opens it before the rename: the
    /// status refusing it, or null. Never a directory, nor a file that is
    /// open (its opens' paths would then name the renamed file), a symlink
    /// there judged by what it leads to; nor an entry changed since it was
    /// judged.
    fn refusal(r: Replaced, srv: *Server, to: vfs.Entry) ?u32 {
        const now = keyAt(to) catch return Status.access_denied;
        const same = if (now) |k| if (r.entry) |was| k.dev == was.dev and k.ino == was.ino else false else r.entry == null;
        if (!same) return Status.access_denied;
        const i = r.leads orelse return null;
        if (i.isDir() or srv.nodes.contains(.{ .dev = i.dev, .ino = i.ino })) return Status.access_denied;
        return null;
    }

    /// The identity of the entry `e` names, a symlink itself; null for none.
    fn keyAt(e: vfs.Entry) !?state.NodeKey {
        const i = vfs.lstatEntry(e) catch |err| switch (err) {
            error.NotFound => return null,
            else => |x| return x,
        };
        return .{ .dev = i.dev, .ino = i.ino };
    }
};

/// Rename `o`'s name on the host, and every open of its file that the
/// name named. Both names are walked to (and a replaced one judged)
/// first; the server lock then covers only checks of the tables and
/// calls through the descriptors walked to. Appends to `moved` the
/// directory opens whose path moved (for their notifies). Returns the
/// status refusing it, or null; error.Stale when a rename since `gen`
/// (`Server.renames`, read before the walks) may have moved a directory
/// on either path, so the caller walks again.
fn moveFile(ctx: *Ctx, o: *Open, old_path: [:0]const u8, gen: u64, target: RenameTarget, new_rel: []const u8, moved: *std.ArrayList(u64)) !?u32 {
    const srv = ctx.srv();
    const gpa = ctx.gpa();
    const from = try vfs.entryOf(old_path);
    defer from.close();
    const to = try vfs.entryOf(target.path);
    defer to.close();
    const replaced: ?Replaced = if (target.how != .replace) null else switch (try Replaced.judge(gpa, ctx.tree, to, target.path)) {
        .ok => |r| r,
        .fail => |s| return s,
    };
    srv.lock();
    defer srv.unlock();
    // The walks may have reached a directory renamed since: the file
    // would land in it, its handles naming where it was.
    if (srv.renames != gen) return error.Stale;
    // Moved by another connection since `old_path` was read.
    if (!std.mem.eql(u8, o.namePath(), old_path)) return Status.access_denied;
    // A directory can't be renamed while anything beneath it is open, or
    // pending delete: that name would then name something else.
    var it = srv.nodes.valueIterator();
    while (it.next()) |n| {
        for (n.*.opens.items) |e| {
            if (vfs.underFold(e.path, old_path)) return Status.access_denied;
            if (e.link) |l| if (vfs.underFold(l, old_path)) return Status.access_denied;
        }
        if (n.*.delete_path) |d| if (vfs.underFold(d, old_path)) return Status.access_denied;
    }
    var moves: Moves = .{ .gpa = gpa };
    defer moves.deinit();
    try moves.plan(srv, o.node.?, ctx.tree, old_path, target.path, new_rel);
    switch (target.how) {
        .case_only => try renameCase(srv.io, from, to, vfs.renameNewEntry),
        .no_replace => vfs.renameNewEntry(from, to) catch |e| switch (e) {
            error.Exists => return Status.object_name_collision,
            else => |x| return x,
        },
        .replace => {
            if (replaced.?.refusal(srv, to)) |s| return s;
            try vfs.renameEntry(from, to);
        },
    }
    // Only a directory's rename can move a path another rename walked;
    // counting files too would let one client renaming in a loop make
    // everyone's renames walk again, and fail.
    if (o.kind == .dir) srv.renames +%= 1;
    moves.apply(o.node.?, old_path, from, target.how == .case_only, moved);
    return null;
}

/// The host paths of one file's opens (and its pending delete) that a
/// rename of `old` may move, their replacements allocated before the
/// rename so that applying them can't fail. Each open keeps its own
/// path, so only those reached through the renamed name move: never
/// another hard link's, nor one outside the open's tree.
const Moves = struct {
    gpa: Allocator,
    list: std.ArrayList(Move) = .empty,

    const Field = enum {
        /// `Open.path`, and `rel_path` too unless the open is a link's.
        path,
        /// `Open.link` and `rel_path`.
        link,
        /// `Node.delete_path`.
        delete,
    };

    const Move = struct {
        /// Null for the node's pending delete.
        open: ?*Open,
        field: Field,
        /// It is the renamed name, spelled the same; else another spelling
        /// of it, which moves only where the file system folds case.
        exact: bool,
        /// The new values, owned until applied; `gpa` is their allocator.
        path: ?[:0]u8,
        rel: ?[]u8 = null,
        gpa: Allocator,
    };

    fn deinit(m: *Moves) void {
        for (m.list.items) |x| {
            if (x.path) |p| x.gpa.free(p);
            if (x.rel) |r| x.gpa.free(r);
        }
        m.list.deinit(m.gpa);
    }

    /// Every path of node `n`'s opens that is `old` in any spelling, and
    /// whose tree holds `new`. `tree` and `new_rel` are the renaming
    /// open's.
    fn plan(m: *Moves, srv: *Server, n: *Node, tree: *const Tree, old: []const u8, new: [:0]const u8, new_rel: []const u8) !void {
        for (n.opens.items) |e| {
            try m.add(e, .path, e.path, tree, old, new, new_rel);
            if (e.link) |l| try m.add(e, .link, l, tree, old, new, new_rel);
        }
        const d = n.delete_path orelse return;
        if (!vfs.eqlFold(d, old)) return;
        try m.list.ensureUnusedCapacity(m.gpa, 1);
        m.list.appendAssumeCapacity(.{
            .open = null,
            .field = .delete,
            .exact = std.mem.eql(u8, d, old),
            .path = try srv.gpa.dupeSentinel(u8, new, 0),
            .gpa = srv.gpa,
        });
    }

    fn add(m: *Moves, e: *Open, field: Field, cur: []const u8, tree: *const Tree, old: []const u8, new: [:0]const u8, new_rel: []const u8) !void {
        if (!vfs.eqlFold(cur, old)) return;
        const names = field == .link or e.link == null;
        const rel: ?[]const u8 = if (std.mem.eql(u8, e.tree.root, tree.root)) new_rel else relUnder(e.tree.root, new) orelse return;
        try m.list.ensureUnusedCapacity(m.gpa, 1);
        const g = e.conn.gpa;
        const path = try g.dupeSentinel(u8, new, 0);
        errdefer g.free(path);
        const rel_copy = if (names) try g.dupe(u8, rel.?) else null;
        m.list.appendAssumeCapacity(.{ .open = e, .field = field, .exact = std.mem.eql(u8, cur, old), .path = path, .rel = rel_copy, .gpa = g });
    }

    /// After the host rename: move the exact matches, and the other
    /// spellings where the file system folds case (the old name is gone
    /// for them, or, after a case-only rename, still answers).
    /// `from` is the old name's entry, walked to before the lock.
    fn apply(m: *Moves, n: *Node, old: [:0]const u8, from: vfs.Entry, case_only: bool, moved: *std.ArrayList(u64)) void {
        const folds = case_only and !gone(from, old, old);
        for (m.list.items) |*x| {
            const slot: *[:0]u8 = if (x.open) |e| switch (x.field) {
                .path => &e.path,
                .link => &e.link.?,
                .delete => unreachable,
            } else &n.delete_path.?;
            const go = x.exact or if (case_only) folds else gone(from, old, slot.*);
            if (!go) continue;
            const g = x.gpa;
            g.free(slot.*);
            slot.* = x.path.?;
            x.path = null;
            const e = x.open orelse continue;
            if (x.rel) |r| {
                g.free(e.rel_path);
                e.rel_path = r;
                x.rel = null;
            }
            if (x.field == .path and e.kind == .dir) moved.append(m.gpa, e.volatile_id) catch {};
        }
    }

    /// Whether nothing is at `p`, a spelling of `old`, whose entry is
    /// `from`: looked up in `from`'s directory when only their last names
    /// differ, as host paths built from the names on disk (macOS) always
    /// do. Otherwise, as only in a Linux casefolding directory, `p` is
    /// walked, under the server lock (a `Limit:` in docs/reference.md).
    fn gone(from: vfs.Entry, old: []const u8, p: [:0]const u8) bool {
        if (!std.mem.eql(u8, vfs.dirname(p), vfs.dirname(old))) return vfs.absent(p);
        const name = p[p.len - vfs.basename(p).len ..];
        _ = vfs.lstatAt(from.dir, name) catch |e| return e == error.NotFound;
        return false;
    }
};

/// Host path `p` relative to `root`, when it is strictly beneath it (an
/// open never becomes its tree's root).
fn relUnder(root: []const u8, p: []const u8) ?[]const u8 {
    if (!vfs.underRoot(root, p) or p.len == root.len) return null;
    return if (std.mem.eql(u8, root, "/")) p[1..] else p[root.len + 1 ..];
}

/// Random temporary names a case-only rename tries before giving up: only
/// chance, or a name planted beside it, takes one.
const case_rename_tries = 8;

/// Walks a rename makes when another client's renames keep moving its
/// target's directory between the walk and the lock; then it fails.
const max_rename_walks = 8;

/// Renames entry `old` to `new`, names that differ only in case, through
/// a random temporary name in `new`'s directory, never replacing anything
/// there, with `renameNew` (`vfs.renameNewEntry`; tests make a step
/// fail). Where both spellings reach the same file (a case-insensitive
/// file system on Linux), rename(2) of one to the other succeeds without
/// doing anything.
fn renameCase(io: std.Io, old: vfs.Entry, new: vfs.Entry, comptime renameNew: fn (vfs.Entry, vfs.Entry) vfs.Error!void) !void {
    var tries: usize = 0;
    while (true) : (tries += 1) {
        var r: [8]u8 = undefined;
        io.random(&r);
        var buf: [32]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&buf, ".zsmbd-rename-{x}", .{std.mem.readInt(u64, &r, .little)}, 0) catch unreachable;
        const tmp: vfs.Entry = .{ .dir = new.dir, .name = name };
        renameNew(old, tmp) catch |e| switch (e) {
            error.Exists => if (tries + 1 < case_rename_tries) continue else return e,
            else => return e,
        };
        renameNew(tmp, new) catch |e| {
            renameNew(tmp, old) catch {};
            return e;
        };
        return;
    }
}

// ---------------------------------------------------------------- IOCTL

const max_chunks = 256;
const max_chunk_size = 1024 * 1024;
pub const max_copy_total = 16 * 1024 * 1024;

fn ioctl(ctx: *Ctx, msg: []const u8, b: []const u8, out: *Buf) !Reply {
    try need(b, 56);
    const code = wire.get32(b, 4);
    const input = try wire.slice(msg, wire.get32(b, 24), wire.get32(b, 28));
    const max_out = wire.get32(b, 44);
    if (wire.get32(b, 48) & 1 == 0) return st(Status.not_supported); // not an FSCTL
    try out.u16_(49);
    try out.u16_(0);
    try out.u32_(code);
    try out.bytes(b[8..24]); // FileId
    try out.u32_(hdr + 48); // InputOffset
    try out.u32_(0);
    try out.u32_(hdr + 48); // OutputOffset
    try out.u32_(0); // OutputCount (patched)
    try out.u32_(0);
    try out.u32_(0);
    const base = out.len();
    var r: Reply = st(Status.success);
    switch (code) {
        // MS-SMB2 3.3.5.15.12: on 3.1.1 the server drops the connection.
        Fsctl.validate_negotiate_info => return .{ .status = Status.access_denied, .disconnect = true },
        Fsctl.pipe_transceive => {
            const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
            const pipe = o.pipe orelse return st(Status.invalid_device_request);
            try pipeWrite(ctx, pipe, input);
            const n = @min(max_out, pipe.pending());
            const dest = try out.list.addManyAsSlice(ctx.gpa(), n);
            _ = pipe.read(dest);
            if (pipe.pending() > 0) r = st(Status.buffer_overflow);
        },
        Fsctl.srv_request_resume_key => {
            const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
            if (max_out < 28) return st(Status.invalid_parameter);
            try out.u64_(o.persistent_id);
            try out.u64_(o.volatile_id);
            try out.zeros(8);
            try out.u32_(0); // ContextLength
        },
        Fsctl.srv_copychunk, Fsctl.srv_copychunk_write => {
            const o = lookup(ctx, b, 8) orelse return st(Status.file_closed);
            if (max_out < 12) return st(Status.invalid_parameter);
            // FSCTL_SRV_COPYCHUNK also needs read access to the target.
            const dst_rights = if (code == Fsctl.srv_copychunk) Access.write_data | Access.read_data else Access.write_data;
            r = try copyChunk(ctx, o, dst_rights, input, out);
        },
        Fsctl.set_sparse => _ = lookup(ctx, b, 8) orelse return st(Status.file_closed),
        Fsctl.dfs_get_referrals, Fsctl.dfs_get_referrals_ex => return st(Status.fs_driver_required),
        else => return st(Status.not_supported),
    }
    out.set32(hdr + 36, @intCast(out.len() - base));
    return r;
}

fn copyChunk(ctx: *Ctx, dst: *Open, dst_rights: u32, input: []const u8, out: *Buf) !Reply {
    const gpa = ctx.gpa();
    const srv = ctx.srv();
    if (input.len < 32) return st(Status.invalid_parameter);
    const count = wire.get32(input, 24);
    const chunks = wire.slice(input, 32, @as(usize, count) * 24) catch return st(Status.invalid_parameter);
    if (!withinCopyLimits(chunks, count)) {
        try out.u32_(max_chunks);
        try out.u32_(max_chunk_size);
        try out.u32_(max_copy_total);
        return .{ .status = Status.invalid_parameter, .keep_body = true };
    }
    const src = ctx.conn.opens.map.get(wire.get64(input, 8)) orelse return st(Status.object_name_not_found);
    if (src.persistent_id != wire.get64(input, 0) or src.session_id != ctx.session.id) return st(Status.object_name_not_found);
    if (src.kind != .file or dst.kind != .file) return st(Status.invalid_device_request);
    if (src.access & Access.read_data == 0) return st(Status.access_denied);
    if (dst.access & dst_rights != dst_rights) return st(Status.access_denied);

    try beginChange(srv, dst);
    defer endChange(dst);
    const buf = try gpa.alloc(u8, max_chunk_size);
    defer gpa.free(buf);
    var written: u32 = 0;
    var done: u32 = 0;
    for (0..count) |i| {
        const c = chunks[i * 24 ..][0..24];
        const s_off = wire.get64(c, 0);
        const d_off = wire.get64(c, 8);
        const len = wire.get32(c, 16);
        if (lockConflict(srv, src, s_off, len, .read) or lockConflict(srv, dst, d_off, len, .write)) return st(Status.file_lock_conflict);
        const got = try preadFull(src.fd, buf[0..len], s_off);
        try vfs.pwriteAll(dst.fd, buf[0..got], d_off);
        written += @intCast(got);
        done += 1;
        if (got < len) break;
    }
    if (written > 0) dst.modified = true;
    _ = srv.stats.data_written.fetchAdd(written, .monotonic);
    try out.u32_(done);
    try out.u32_(0);
    try out.u32_(written);
    return st(Status.success);
}

/// Whether a copy-chunk request stays within the limits the server
/// advertises (each chunk non-empty).
fn withinCopyLimits(chunks: []const u8, count: u32) bool {
    if (count > max_chunks) return false;
    var total: u64 = 0;
    for (0..count) |i| {
        const len = wire.get32(chunks, i * 24 + 16);
        if (len == 0 or len > max_chunk_size) return false;
        total += len;
    }
    return total <= max_copy_total;
}

/// Read into all of `buf` unless the file ends first; returns the count.
fn preadFull(fd: vfs.Fd, buf: []u8, off: u64) !usize {
    var got: usize = 0;
    while (got < buf.len) {
        const n = try vfs.pread(fd, buf[got..], off + got);
        if (n == 0) break;
        got += n;
    }
    return got;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

const Fixture = struct {
    tmp: testing.TmpDir,
    host: host_mod.TestHost,
    srv: Server,
    conn: *Conn,
    session: Session,
    tree: Tree,
    ctx: Ctx,
    out: Buf,

    fn init(f: *Fixture) !void {
        const gpa = testing.allocator;
        f.tmp = testing.tmpDir(.{});
        errdefer f.tmp.cleanup();
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const n = try f.tmp.dir.realPath(testing.io, &buf);
        const root = try gpa.dupeSentinel(u8, buf[0..n], 0);
        errdefer gpa.free(root);
        f.host = .{ .gpa = gpa };
        f.srv = try .init(gpa, testing.io, f.host.host(), .{ .server_name = "" });
        f.conn = try gpa.create(Conn);
        f.conn.* = .{ .gpa = gpa, .srv = &f.srv, .id = 1, .stream = undefined };
        f.session = .{ .id = 7, .state = .valid };
        f.tree = .{
            .id = 3,
            .share = @constCast("data"),
            .root = root,
            .dev = (try vfs.statPath(root)).dev,
            // Held as TREE_CONNECT holds it; the server closes it.
            .root_fd = try f.srv.holdRoot(root),
            .ipc = false,
            .read_only = false,
        };
        f.ctx = .{ .conn = f.conn, .session = &f.session, .tree = &f.tree };
        f.out = .init(gpa);
    }

    fn deinit(f: *Fixture) void {
        const gpa = testing.allocator;
        closeEveryOpen(f.conn);
        f.conn.opens.map.deinit(gpa);
        f.conn.notifies.deinit(gpa);
        f.conn.breaks.deinit(gpa);
        gpa.destroy(f.conn);
        f.srv.deinit();
        f.host.deinit();
        gpa.free(f.tree.root);
        f.out.deinit();
        f.tmp.cleanup();
    }

    /// Send one request (body only; the header is zero) and return the status.
    fn call(f: *Fixture, cmd: proto.Command, req: []const u8) !u32 {
        const gpa = testing.allocator;
        const msg = try gpa.alloc(u8, hdr + req.len);
        defer gpa.free(msg);
        @memset(msg[0..hdr], 0);
        @memcpy(msg[hdr..], req);
        f.out.clear();
        try f.out.zeros(hdr);
        const r = dispatch(&f.ctx, cmd, msg, &f.out);
        if (r.notify) |n| gpa.free(n.dir_path);
        if (r.fid) |fid| f.ctx.related = fid;
        return r.status;
    }

    fn body(f: *Fixture) []u8 {
        return f.out.items()[hdr..];
    }

    fn create(f: *Fixture, name: []const u8, access: u32, share: u32, disp: u32, opts: u32) !struct { status: u32, fid: FileId } {
        const gpa = testing.allocator;
        var b = Buf.init(gpa);
        defer b.deinit();
        try b.u16_(57);
        try b.zeros(22);
        try b.u32_(access);
        try b.u32_(0);
        try b.u32_(share);
        try b.u32_(disp);
        try b.u32_(opts);
        try b.u16_(hdr + 56);
        try b.u16_(@intCast(wire.utf16Len(name)));
        try b.u32_(0);
        try b.u32_(0);
        _ = try b.utf16(name);
        if (name.len == 0) try b.u8_(0);
        const s = try f.call(.create, b.items());
        if (s != Status.success) return .{ .status = s, .fid = .none };
        return .{ .status = s, .fid = FileId.get(f.body(), 64) };
    }

    const Leased = struct { fid: FileId, oplock: u8, state: ?u32, epoch: u16 };

    /// A CREATE of `name` with OplockLevel `LEASE` and an `RqLs` context
    /// for each of `datas`, its data; returns the status.
    fn createRqLs(f: *Fixture, name: []const u8, datas: []const []const u8) !u32 {
        const gpa = testing.allocator;
        var b = Buf.init(gpa);
        defer b.deinit();
        try b.u16_(57);
        try b.u8_(0);
        try b.u8_(proto.OplockLevel.lease);
        try b.zeros(20);
        try b.u32_(Access.read_data);
        try b.u32_(0);
        try b.u32_(share_all);
        try b.u32_(Disposition.open_if);
        try b.u32_(0);
        try b.u16_(hdr + 56);
        try b.u16_(@intCast(wire.utf16Len(name)));
        const ctx_at = b.len();
        try b.zeros(8);
        _ = try b.utf16(name);
        try b.alignTo(8);
        const start = b.len();
        for (datas, 0..) |d, i| {
            const at = b.len();
            try b.u32_(0); // Next (patched)
            try b.u16_(16);
            try b.u16_(4);
            try b.u16_(0);
            try b.u16_(24);
            try b.u32_(@intCast(d.len));
            try b.bytes("RqLs");
            try b.zeros(4);
            try b.bytes(d);
            if (i + 1 < datas.len) {
                try b.alignTo(8);
                wire.put32(b.items(), at, @intCast(b.len() - at));
            }
        }
        wire.put32(b.items(), ctx_at, @intCast(hdr + start));
        wire.put32(b.items(), ctx_at + 4, @intCast(b.len() - start));
        return f.call(.create, b.items());
    }

    /// A CREATE with OplockLevel `oplock` and an `RqLs` context (V2 when
    /// `v2`, epoch 3) asking for read, handle, and write caching under
    /// `key`, as Linux asks; `state` is the lease answered, if any.
    fn createLeased(f: *Fixture, name: []const u8, disp: u32, opts: u32, oplock: u8, key: [16]u8, v2: bool) !Leased {
        const gpa = testing.allocator;
        var b = Buf.init(gpa);
        defer b.deinit();
        try b.u16_(57);
        try b.u8_(0);
        try b.u8_(oplock);
        try b.zeros(20);
        try b.u32_(Access.read_data | Access.write_data);
        try b.u32_(0);
        try b.u32_(ShareAccess.read | ShareAccess.write);
        try b.u32_(disp);
        try b.u32_(opts);
        try b.u16_(hdr + 56);
        try b.u16_(@intCast(wire.utf16Len(name)));
        const ctx_at = b.len();
        try b.zeros(8);
        _ = try b.utf16(name);
        try b.alignTo(8);
        const data_len: u32 = if (v2) 52 else 32;
        wire.put32(b.items(), ctx_at, @intCast(hdr + b.len()));
        wire.put32(b.items(), ctx_at + 4, 24 + data_len);
        try b.u32_(0); // Next
        try b.u16_(16);
        try b.u16_(4);
        try b.u16_(0);
        try b.u16_(24);
        try b.u32_(data_len);
        try b.bytes("RqLs");
        try b.zeros(4);
        try b.bytes(&key);
        try b.u32_(proto.LeaseState.read_caching | proto.LeaseState.handle_caching | proto.LeaseState.write_caching);
        try b.zeros(12); // Flags, LeaseDuration
        if (v2) {
            try b.zeros(16);
            try b.u16_(3);
            try b.u16_(0);
        }
        const st_ = try f.call(.create, b.items());
        try testing.expectEqual(Status.success, st_);
        const r = f.body();
        var got: Leased = .{ .fid = FileId.get(r, 64), .oplock = r[2], .state = null, .epoch = 0 };
        if (wire.get32(r, 84) == 0) return got;
        const c = f.out.items()[wire.get32(r, 80)..];
        try testing.expectEqualStrings("RqLs", c[16..20]);
        try testing.expectEqual(data_len, wire.get32(c, 12));
        const d = c[24..];
        try testing.expectEqualSlices(u8, &key, d[0..16]);
        got.state = wire.get32(d, 16);
        if (v2) got.epoch = wire.get16(d, 48);
        return got;
    }

    fn withFid(f: *Fixture, comptime n: usize, prefix: []const u8, fid: FileId, at: usize) ![n]u8 {
        _ = f;
        var b: [n]u8 = @splat(0);
        @memcpy(b[0..prefix.len], prefix);
        wire.put64(&b, at, fid.persistent);
        wire.put64(&b, at + 8, fid.volatile_);
        return b;
    }

    fn close(f: *Fixture, fid: FileId) !u32 {
        const b = try f.withFid(24, &.{ 24, 0 }, fid, 8);
        return f.call(.close, &b);
    }

    fn write(f: *Fixture, fid: FileId, off: u64, data: []const u8) !u32 {
        const gpa = testing.allocator;
        const b = try gpa.alloc(u8, 48 + data.len);
        defer gpa.free(b);
        @memset(b[0..48], 0);
        wire.put16(b, 0, 49);
        wire.put16(b, 2, hdr + 48);
        wire.put32(b, 4, @intCast(data.len));
        wire.put64(b, 8, off);
        wire.put64(b, 16, fid.persistent);
        wire.put64(b, 24, fid.volatile_);
        @memcpy(b[48..], data);
        return f.call(.write, b);
    }

    fn read(f: *Fixture, fid: FileId, off: u64, len: u32) !u32 {
        var b = try f.withFid(49, &.{ 49, 0 }, fid, 16);
        wire.put32(&b, 4, len);
        wire.put64(&b, 8, off);
        return f.call(.read, &b);
    }

    fn list(f: *Fixture, fid: FileId, flags: u8, pattern: []const u8, names: *std.ArrayList([]u8)) !u32 {
        const gpa = testing.allocator;
        var b = Buf.init(gpa);
        defer b.deinit();
        try b.u16_(33);
        try b.u8_(FileInfo.names);
        try b.u8_(flags);
        try b.u32_(0);
        try fid.put(&b);
        try b.u16_(hdr + 32);
        try b.u16_(@intCast(wire.utf16Len(pattern)));
        try b.u32_(65536);
        _ = try b.utf16(pattern);
        if (pattern.len == 0) try b.u8_(0);
        const s = try f.call(.query_directory, b.items());
        if (s != Status.success) return s;
        const data = f.body()[8..];
        var p: usize = 0;
        while (true) {
            const len = wire.get32(data, p + 8);
            try names.append(gpa, try wire.utf16ToUtf8(gpa, data[p + 12 ..][0..len]));
            const next = wire.get32(data, p);
            if (next == 0) break;
            p += next;
        }
        return s;
    }

    fn setInfo(f: *Fixture, fid: FileId, class: u8, data: []const u8) !u32 {
        const gpa = testing.allocator;
        const b = try gpa.alloc(u8, 32 + data.len);
        defer gpa.free(b);
        @memset(b[0..32], 0);
        wire.put16(b, 0, 33);
        b[2] = proto.InfoType.file;
        b[3] = class;
        wire.put32(b, 4, @intCast(data.len));
        wire.put16(b, 8, hdr + 32);
        wire.put64(b, 16, fid.persistent);
        wire.put64(b, 24, fid.volatile_);
        @memcpy(b[32..], data);
        return f.call(.set_info, b);
    }

    fn queryInfo(f: *Fixture, fid: FileId, info_type: u8, class: u8, out_len: u32) !u32 {
        var b = try f.withFid(40, &.{ 41, 0, info_type, class }, fid, 24);
        wire.put32(&b, 4, out_len);
        return f.call(.query_info, &b);
    }

    /// FSCTL_SRV_COPYCHUNK of `len` bytes from the start of `src` to
    /// `dst` at `dst_off`, the resume key asked for first.
    fn copyChunk(f: *Fixture, src: FileId, dst: FileId, dst_off: u64, len: u32) !u32 {
        var b = try f.withFid(56, &.{ 57, 0 }, src, 8);
        wire.put32(&b, 4, Fsctl.srv_request_resume_key);
        wire.put32(&b, 44, 32);
        wire.put32(&b, 48, 1);
        const got = try f.call(.ioctl, &b);
        if (got != Status.success) return got;
        const key = f.body()[48..][0..24].*;
        var req: [56 + 32 + 24]u8 = @splat(0);
        wire.put16(&req, 0, 57);
        wire.put32(&req, 4, Fsctl.srv_copychunk);
        wire.put64(&req, 8, dst.persistent);
        wire.put64(&req, 16, dst.volatile_);
        wire.put32(&req, 24, hdr + 56);
        wire.put32(&req, 28, 32 + 24);
        wire.put32(&req, 44, 12);
        wire.put32(&req, 48, 1);
        @memcpy(req[56..80], &key);
        wire.put32(&req, 80, 1);
        wire.put64(&req, 88 + 8, dst_off); // TargetOffset
        wire.put32(&req, 88 + 16, len);
        return f.call(.ioctl, &req);
    }

    fn lockRange(f: *Fixture, fid: FileId, off: u64, len: u64, flags: u32) !u32 {
        var b = try f.withFid(48, &.{ 48, 0, 1, 0 }, fid, 8);
        wire.put64(&b, 24, off);
        wire.put64(&b, 32, len);
        wire.put32(&b, 40, flags);
        return f.call(.lock, &b);
    }

    /// LOCK with `count` one-byte elements at `first`, `first + 1`, ...
    fn lockMany(f: *Fixture, fid: FileId, first: u64, count: usize, flags: u32) !u32 {
        const gpa = testing.allocator;
        const b = try gpa.alloc(u8, 24 + count * 24);
        defer gpa.free(b);
        @memset(b, 0);
        wire.put16(b, 0, 48);
        wire.put16(b, 2, @intCast(count));
        wire.put64(b, 8, fid.persistent);
        wire.put64(b, 16, fid.volatile_);
        for (0..count) |i| {
            wire.put64(b, 24 + i * 24, first + i);
            wire.put64(b, 24 + i * 24 + 8, 1);
            wire.put32(b, 24 + i * 24 + 16, flags);
        }
        return f.call(.lock, b);
    }

    fn exists(f: *Fixture, name: []const u8) bool {
        f.tmp.dir.access(testing.io, name, .{}) catch return false;
        return true;
    }

    /// Whether the directory entry `name` (under the temporary root) is
    /// there, a symlink being one whatever it points at.
    fn hasEntry(f: *Fixture, name: []const u8) !bool {
        const p = try std.fmt.allocPrintSentinel(testing.allocator, "{s}/{s}", .{ f.tree.root, name }, 0);
        defer testing.allocator.free(p);
        return !vfs.absent(p);
    }

    fn chmod(f: *Fixture, name: []const u8, mode: u32) !void {
        const p = try std.fmt.allocPrintSentinel(testing.allocator, "{s}/{s}", .{ f.tree.root, name }, 0);
        defer testing.allocator.free(p);
        try vfs.chmodPath(p, mode);
    }

    /// Queue a CHANGE_NOTIFY on the share root, held as if its interim
    /// response were unsent, so a change marks it done and nothing is
    /// written; the caller frees `conn.notifies`' paths and removes the
    /// connection from `srv.conns`.
    fn watchRoot(f: *Fixture) !void {
        const d = try f.create("", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
        try testing.expectEqual(Status.success, d.status);
        var msg: [hdr + 32]u8 = @splat(0);
        wire.put16(&msg, hdr, 32);
        wire.put32(&msg, hdr + 4, 4096);
        wire.put32(&msg, hdr + 24, 0x17);
        wire.put64(&msg, hdr + 8, d.fid.persistent);
        wire.put64(&msg, hdr + 16, d.fid.volatile_);
        f.out.clear();
        try f.out.zeros(hdr);
        const r = dispatch(&f.ctx, .change_notify, &msg, &f.out);
        try testing.expectEqual(Status.pending, r.status);
        _ = try f.conn.queueNotify(r.notify.?);
        try f.srv.conns.append(testing.allocator, f.conn);
    }

    fn rename(f: *Fixture, fid: FileId, name: []const u8, replace: bool) !u32 {
        var b = Buf.init(testing.allocator);
        defer b.deinit();
        try b.u8_(@intFromBool(replace));
        try b.zeros(15);
        try b.u32_(@intCast(wire.utf16Len(name)));
        _ = try b.utf16(name);
        return f.setInfo(fid, FileInfo.rename, b.items());
    }

    /// The open's share-relative name, as FileNormalizedNameInformation
    /// reports it; the caller's to free.
    fn nameOf(f: *Fixture, fid: FileId) ![]u8 {
        try testing.expectEqual(Status.success, try f.queryInfo(fid, proto.InfoType.file, FileInfo.normalized_name, 1024));
        return wire.utf16ToUtf8(testing.allocator, f.body()[8 + 4 ..]);
    }

    fn expectName(f: *Fixture, fid: FileId, want: []const u8) !void {
        const got = try f.nameOf(fid);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(want, got);
    }

    /// A tree on the subdirectory `sub` of the temporary root; free its
    /// root with `testing.allocator`.
    fn subtree(f: *Fixture, id: u32, sub: []const u8, read_only: bool) !Tree {
        var t = f.tree;
        t.id = id;
        t.root = try std.fmt.allocPrintSentinel(testing.allocator, "{s}/{s}", .{ f.tree.root, sub }, 0);
        errdefer testing.allocator.free(t.root);
        t.root_fd = try f.srv.holdRoot(t.root);
        t.read_only = read_only;
        return t;
    }
};

fn freeNames(names: *std.ArrayList([]u8)) void {
    for (names.items) |n| testing.allocator.free(n);
    names.deinit(testing.allocator);
}

const rw = Access.read_data | Access.write_data;
const share_all = ShareAccess.read | ShareAccess.write | ShareAccess.delete;

test "create, write, read, and list" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();

    const c = try f.create("notes.txt", rw, share_all, Disposition.create, CreateOptions.non_directory_file);
    try testing.expectEqual(Status.success, c.status);
    try testing.expectEqual(proto.CreateAction.created, wire.get32(f.body(), 4));
    try testing.expectEqual(Status.success, try f.write(c.fid, 0, "hello, hal"));
    try testing.expectEqual(Status.success, try f.read(c.fid, 7, 100));
    try testing.expectEqualStrings("hal", f.body()[16..]);
    try testing.expectEqual(Status.end_of_file, try f.read(c.fid, 50, 10));
    try testing.expectEqual(Status.object_name_collision, (try f.create("NOTES.TXT", rw, share_all, Disposition.create, 0)).status);
    try testing.expectEqual(Status.success, try f.close(c.fid));
    try testing.expectEqual(Status.file_closed, try f.close(c.fid));

    // A case-insensitive open finds it and overwrite truncates it.
    const o = try f.create("Notes.TXT", rw, share_all, Disposition.overwrite_if, 0);
    try testing.expectEqual(Status.success, o.status);
    try testing.expectEqual(proto.CreateAction.overwritten, wire.get32(f.body(), 4));
    try testing.expectEqual(@as(u64, 0), wire.get64(f.body(), 48));
    try testing.expectEqual(Status.success, try f.close(o.fid));

    const d = try f.create("", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, d.status);
    var names: std.ArrayList([]u8) = .empty;
    defer freeNames(&names);
    try testing.expectEqual(Status.success, try f.list(d.fid, 0, "*", &names));
    try testing.expectEqual(@as(usize, 3), names.items.len);
    try testing.expectEqualStrings(".", names.items[0]);
    try testing.expectEqualStrings("..", names.items[1]);
    try testing.expectEqualStrings("notes.txt", names.items[2]);
    try testing.expectEqual(Status.no_more_files, try f.list(d.fid, 0, "*", &names));
    try testing.expectEqual(Status.no_such_file, try f.list(d.fid, proto.QueryDirFlags.restart_scans, "*.doc", &names));
}

test "a read lease is granted only on a file, and only when asked for" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const key: [16]u8 = @splat(0xA1);
    // docs/reference.md, Protocol, Leases: READ_CACHING alone, of RWH.
    const v2 = try f.createLeased("a", Disposition.create, 0, proto.OplockLevel.lease, key, true);
    try testing.expectEqual(proto.OplockLevel.lease, v2.oplock);
    try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), v2.state);
    // MS-SMB2 3.3.5.9.11: the epoch the client sent, plus one for the grant.
    try testing.expectEqual(@as(u16, 4), v2.epoch);
    // A second open under the same key shares the lease, unchanged.
    const again = try f.createLeased("a", Disposition.open, 0, proto.OplockLevel.lease, key, true);
    try testing.expectEqual(@as(u16, 4), again.epoch);
    const n = f.conn.opens.map.get(v2.fid.volatile_).?.node.?;
    try testing.expectEqual(@as(usize, 1), n.leases.items.len);
    try testing.expectEqual(Status.success, try f.close(again.fid));
    try testing.expectEqual(@as(usize, 1), n.leases.items.len);

    const v1 = try f.createLeased("b", Disposition.create, 0, proto.OplockLevel.lease, @splat(0xB1), false);
    try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), v1.state);
    // MS-SMB2 3.3.5.9.8: without OplockLevel LEASE, the context is ignored.
    const plain = try f.createLeased("c", Disposition.create, 0, proto.OplockLevel.none, @splat(0xC1), true);
    try testing.expectEqual(proto.OplockLevel.none, plain.oplock);
    try testing.expectEqual(@as(?u32, null), plain.state);
    // No directory leasing.
    const dir = try f.createLeased("d", Disposition.create, CreateOptions.directory_file, proto.OplockLevel.lease, @splat(0xD1), true);
    try testing.expectEqual(proto.OplockLevel.none, dir.oplock);
    try testing.expectEqual(@as(?u32, null), dir.state);
    // Not while the file has byte-range locks, which cached reads would skip.
    const locked = try f.create("e", Access.read_data | Access.write_data, ShareAccess.read | ShareAccess.write, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.lockRange(locked.fid, 0, 1, proto.LockFlags.shared | proto.LockFlags.fail_immediately));
    const none = try f.createLeased("e", Disposition.open, 0, proto.OplockLevel.lease, @splat(0xE1), true);
    try testing.expectEqual(proto.OplockLevel.lease, none.oplock);
    try testing.expectEqual(@as(?u32, 0), none.state);
    // Nor while a change is under way past its breaks, whose holder would
    // cache what's about to change and hear no break.
    const writer = try f.create("f", Access.read_data | Access.write_data, ShareAccess.read | ShareAccess.write, Disposition.create, 0);
    const w = f.conn.opens.map.get(writer.fid.volatile_).?;
    try beginChange(&f.srv, w);
    const during = try f.createLeased("f", Disposition.open, 0, proto.OplockLevel.lease, @splat(0xF1), true);
    try testing.expectEqual(@as(?u32, 0), during.state);
    endChange(w);
    const after = try f.createLeased("f", Disposition.open, 0, proto.OplockLevel.lease, @splat(0xF1), true);
    try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), after.state);
    try testing.expectEqual(@as(u32, 0), w.node.?.changing.load(.monotonic));
    // A lock that fails, and an unlock, change nothing, so break nothing.
    const holder = try f.createLeased("g", Disposition.create, 0, proto.OplockLevel.lease, @splat(0x61), true);
    try testing.expectEqual(Status.success, try f.lockRange(holder.fid, 0, 1, proto.LockFlags.exclusive | proto.LockFlags.fail_immediately));
    const g = f.conn.opens.map.get(holder.fid.volatile_).?.node.?;
    const other = try f.create("g", Access.read_data | Access.write_data, ShareAccess.read | ShareAccess.write, Disposition.open, 0);
    try testing.expectEqual(Status.lock_not_granted, try f.lockRange(other.fid, 0, 1, proto.LockFlags.shared | proto.LockFlags.fail_immediately));
    try testing.expectEqual(Status.range_not_locked, try f.lockRange(other.fid, 0, 1, proto.LockFlags.unlock));
    try testing.expect(g.leases.items[0].read);

    // The last open under the key ends the lease.
    try testing.expectEqual(Status.success, try f.close(v2.fid));
    try testing.expect(!f.srv.nodes.contains(n.key));
}

test "a lease context is exactly 32 or 52 bytes, and one per CREATE" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var d: [53]u8 = @splat(0);
    wire.put32(&d, 16, proto.LeaseState.read_caching);
    // MS-SMB2 3.3.5.9, Create Context Validation; 2.2.13.2.8, 2.2.13.2.10.
    for ([_]usize{ 0, 31, 33, 51, 53 }) |len| {
        try testing.expectEqual(Status.invalid_parameter, try f.createRqLs("a", &.{d[0..len]}));
    }
    // docs/reference.md, Protocol, Lease contexts: a second is refused.
    try testing.expectEqual(Status.invalid_parameter, try f.createRqLs("a", &.{ d[0..32], d[0..32] }));
    try testing.expectEqual(Status.invalid_parameter, try f.createRqLs("a", &.{ d[0..52], d[0..32] }));
    try testing.expectEqual(@as(u32, 0), f.srv.nodes.count());
    try testing.expectEqual(Status.success, try f.createRqLs("a", &.{d[0..32]}));
    try testing.expectEqual(Status.success, try f.close(FileId.get(f.body(), 64)));
    try testing.expectEqual(Status.success, try f.createRqLs("a", &.{d[0..52]}));
    try testing.expectEqual(Status.success, try f.close(FileId.get(f.body(), 64)));
}

test "a V2 reply carries the lease's own ParentLeaseKey" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const parent: [16]u8 = @splat(0x9a);
    var d: [52]u8 = @splat(0);
    @memcpy(d[0..16], &@as([16]u8, @splat(0xA1)));
    wire.put32(&d, 16, proto.LeaseState.read_caching);
    wire.put32(&d, 20, proto.LeaseFlags.parent_lease_key_set);
    @memcpy(d[32..48], &parent);
    // MS-SMB2 3.3.5.9.11: set from the context that makes the lease, then
    // echoed whatever later ones say.
    var fids: [2]FileId = undefined;
    for (&fids, 0..) |*fid, i| {
        if (i == 1) @memset(d[20..48], 0);
        try testing.expectEqual(Status.success, try f.createRqLs("a", &.{&d}));
        const r = f.body();
        fid.* = FileId.get(r, 64);
        const c = f.out.items()[wire.get32(r, 80)..];
        try testing.expectEqualStrings("RqLs", c[16..20]);
        const got = c[24..];
        try testing.expectEqual(proto.LeaseFlags.parent_lease_key_set, wire.get32(got, 20));
        try testing.expectEqualSlices(u8, &parent, got[32..48]);
    }
    for (fids) |fid| try testing.expectEqual(Status.success, try f.close(fid));
}

test "a lease ends with its opens at TREE_DISCONNECT, LOGOFF, and disconnect" {
    // MS-SMB2 3.3.5.8, 3.3.5.6, 3.3.7.1 close the opens; docs/reference.md,
    // Protocol, Leases: the lease goes with the last of them.
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    var other: Conn = .{ .gpa = gpa, .srv = &f.srv, .id = 2, .stream = undefined };
    defer {
        closeEveryOpen(&other);
        other.opens.map.deinit(gpa);
    }
    // Another connection's open keeps the file's node.
    f.ctx.conn = &other;
    try testing.expectEqual(Status.success, (try f.create("a", rw, share_all, Disposition.create, 0)).status);
    f.ctx.conn = f.conn;
    const Exit = enum { tree_disconnect, logoff, disconnect };
    for (std.enums.values(Exit)) |exit| {
        const l = try f.createLeased("a", Disposition.open, 0, proto.OplockLevel.lease, @splat(0xA1), true);
        try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), l.state);
        const n = f.conn.opens.map.get(l.fid.volatile_).?.node.?;
        try testing.expectEqual(@as(usize, 1), n.leases.items.len);
        switch (exit) {
            .tree_disconnect => closeTreeOpens(f.conn, &f.tree),
            .logoff => closeSessionOpens(f.conn, f.session.id),
            .disconnect => closeEveryOpen(f.conn),
        }
        try testing.expectEqual(@as(usize, 0), f.conn.opens.map.count());
        try testing.expectEqual(@as(usize, 0), n.leases.items.len);
    }
}

test "another open's change breaks a read lease, and its own don't" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    const addr: std.Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    f.conn.stream = try listener.accept(io);
    defer f.conn.stream.close(io);
    var r = client.reader(io, &.{});
    var other: Conn = .{ .gpa = gpa, .srv = &f.srv, .id = 2, .stream = undefined };
    defer {
        closeEveryOpen(&other);
        other.opens.map.deinit(gpa);
    }
    const key: [16]u8 = @splat(0xA1);
    const share = ShareAccess.read | ShareAccess.write;

    const held = try f.createLeased("a", Disposition.create, 0, proto.OplockLevel.lease, key, true);
    // As `answerFrame` does once the CREATE's reply is written.
    f.conn.releaseHeld();
    const n = f.conn.opens.map.get(held.fid.volatile_).?.node.?;
    // Its own writes, locks, and truncations keep it.
    try testing.expectEqual(Status.success, try f.write(held.fid, 0, "one"));
    try testing.expectEqual(Status.success, try f.lockRange(held.fid, 0, 1, proto.LockFlags.shared | proto.LockFlags.fail_immediately));
    try testing.expectEqual(Status.success, try f.setInfo(held.fid, FileInfo.end_of_file, &@as([8]u8, @splat(0))));
    try testing.expect(n.leases.items[0].read);
    try testing.expectEqual(Status.success, try f.lockRange(held.fid, 0, 1, proto.LockFlags.unlock));

    // MS-FSA 2.1.4.12: each of these, through another connection's open,
    // breaks it; the holder asks again before the next.
    const Change = enum { write, allocation, copy_chunk, lock, end_of_file, overwrite };
    var epoch: u16 = held.epoch;
    for (std.enums.values(Change)) |change| {
        f.ctx.conn = &other;
        const o = try f.create("a", rw, share, if (change == .overwrite) Disposition.overwrite_if else Disposition.open, 0);
        try testing.expectEqual(Status.success, o.status);
        try testing.expectEqual(Status.success, switch (change) {
            .write => try f.write(o.fid, 0, "two"),
            .allocation => try f.setInfo(o.fid, FileInfo.allocation, &@as([8]u8, @splat(0))),
            .copy_chunk => copy: {
                const src = try f.create("src", rw, share, Disposition.open_if, 0);
                try testing.expectEqual(Status.success, try f.write(src.fid, 0, "art"));
                defer _ = f.close(src.fid) catch {};
                break :copy try f.copyChunk(src.fid, o.fid, 0, 3);
            },
            .lock => try f.lockRange(o.fid, 8, 1, proto.LockFlags.shared | proto.LockFlags.fail_immediately),
            .end_of_file => try f.setInfo(o.fid, FileInfo.end_of_file, &@as([8]u8, @splat(0))),
            .overwrite => Status.success,
        });
        try testing.expectEqual(Status.success, try f.close(o.fid));
        f.ctx.conn = f.conn;

        // MS-SMB2 2.2.23.2, as 3.3.4.7 fills it.
        var buf: [4 + hdr + 44]u8 = undefined;
        try r.interface.readSliceAll(&buf);
        const m = buf[4..];
        try testing.expectEqual(@backingInt(proto.Command.oplock_break), wire.get16(m, 12));
        try testing.expectEqual(std.math.maxInt(u64), wire.get64(m, 24));
        try testing.expectEqual(@as(u64, 0), wire.get64(m, 40)); // SessionId
        try testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), m[48..64]); // unsigned
        const b = m[hdr..];
        try testing.expectEqual(@as(u16, 44), wire.get16(b, 0));
        epoch += 1;
        try testing.expectEqual(epoch, wire.get16(b, 2));
        try testing.expectEqual(@as(u32, 0), wire.get32(b, 4)); // no ack required
        try testing.expectEqualSlices(u8, &key, b[8..24]);
        try testing.expectEqual(proto.LeaseState.read_caching, wire.get32(b, 24));
        try testing.expectEqual(@as(u32, 0), wire.get32(b, 28));
        try testing.expect(!n.leases.items[0].read);

        const back = try f.createLeased("a", Disposition.open, 0, proto.OplockLevel.lease, key, true);
        f.conn.releaseHeld();
        epoch += 1;
        try testing.expectEqual(epoch, back.epoch);
        try testing.expectEqual(Status.success, try f.close(back.fid));
    }
    try f.srv.group.await(io);
    try testing.expectEqual(@as(usize, 0), f.conn.breaks.items.len);
    try testing.expectEqual(@as(u32, 1), f.conn.refs.load(.acquire));
}

test "a lease break waits for the reply that granted the lease" {
    // MS-SMB2 3.2.5.19.2: a client ignores a break for a lease it doesn't
    // hold yet; docs/reference.md, Protocol, Break timing: none goes out
    // before the reply that granted the lease.
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    const addr: std.Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    f.conn.stream = try listener.accept(io);
    defer f.conn.stream.close(io);
    var r = client.reader(io, &.{});
    var other: Conn = .{ .gpa = gpa, .srv = &f.srv, .id = 2, .stream = undefined };
    defer {
        closeEveryOpen(&other);
        other.opens.map.deinit(gpa);
    }
    const key: [16]u8 = @splat(0xA1);
    f.ctx.conn = &other;
    const w = try f.create("a", rw, ShareAccess.read | ShareAccess.write, Disposition.create, 0);
    f.ctx.conn = f.conn;

    // Granted, its reply not yet written; another connection writes.
    const held = try f.createLeased("a", Disposition.open, 0, proto.OplockLevel.lease, key, true);
    try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), held.state);
    const reply = try gpa.dupe(u8, f.out.items());
    defer gpa.free(reply);
    f.ctx.conn = &other;
    try testing.expectEqual(Status.success, try f.write(w.fid, 0, "two"));
    f.ctx.conn = f.conn;
    // Whatever the sender task does, it has done.
    try f.srv.group.await(io);
    try testing.expectEqual(@as(usize, 1), f.conn.breaks.items.len);

    // As `answerFrame` writes the reply, then releases what it held.
    try f.conn.writeFrame(reply, null);
    f.conn.releaseHeld();
    var len: [4]u8 = undefined;
    try r.interface.readSliceAll(&len);
    try testing.expectEqual(@as(u32, @intCast(reply.len)), std.mem.readInt(u32, &len, .big));
    const got = try gpa.alloc(u8, reply.len);
    defer gpa.free(got);
    try r.interface.readSliceAll(got);
    try testing.expectEqualSlices(u8, reply, got);
    var buf: [4 + hdr + 44]u8 = undefined;
    try r.interface.readSliceAll(&buf);
    const m = buf[4..];
    try testing.expectEqual(@backingInt(proto.Command.oplock_break), wire.get16(m, 12));
    try testing.expectEqualSlices(u8, &key, m[hdr + 8 ..][0..16]);
    try f.srv.group.await(io);
    try testing.expectEqual(@as(u32, 1), f.conn.refs.load(.acquire));
}

test "a connection holds at most max_node_leases leases on a file" {
    // docs/reference.md, Protocol, Lease keys: past it, a CREATE gets lease
    // state 0, not an error.
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var fids: [max_node_leases + 1]FileId = undefined;
    for (&fids, 0..) |*fid, i| {
        const l = try f.createLeased("a", Disposition.open_if, 0, proto.OplockLevel.lease, @splat(@intCast(i)), true);
        fid.* = l.fid;
        try testing.expectEqual(proto.OplockLevel.lease, l.oplock);
        const want: u32 = if (i < max_node_leases) proto.LeaseState.read_caching else 0;
        try testing.expectEqual(@as(?u32, want), l.state);
    }
    const n = f.conn.opens.map.get(fids[0].volatile_).?.node.?;
    try testing.expectEqual(@as(usize, max_node_leases), n.leases.items.len);
    try testing.expectEqual(@as(u32, max_node_leases), n.reads.load(.monotonic));
    // A key it holds is still answered; another connection's are its own.
    const again = try f.createLeased("a", Disposition.open, 0, proto.OplockLevel.lease, @splat(0), true);
    try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), again.state);
    var other: Conn = .{ .gpa = testing.allocator, .srv = &f.srv, .id = 2, .stream = undefined };
    defer {
        closeEveryOpen(&other);
        other.opens.map.deinit(testing.allocator);
    }
    f.ctx.conn = &other;
    const theirs = try f.createLeased("a", Disposition.open, 0, proto.OplockLevel.lease, @splat(0x77), true);
    try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), theirs.state);
    try testing.expectEqual(Status.success, try f.close(theirs.fid));
    f.ctx.conn = f.conn;
    // A lease that ends gives back its count, and its room.
    try testing.expectEqual(Status.success, try f.close(fids[1]));
    try testing.expectEqual(@as(u32, max_node_leases - 1), n.reads.load(.monotonic));
    const room = try f.createLeased("a", Disposition.open, 0, proto.OplockLevel.lease, @splat(0x99), true);
    try testing.expectEqual(@as(?u32, proto.LeaseState.read_caching), room.state);
}

test "names that leave the share are refused" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try testing.expectEqual(Status.object_name_invalid, (try f.create("..\\etc\\passwd", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.object_name_invalid, (try f.create("a:stream", Access.read_data, share_all, Disposition.open, 0)).status);
    try f.tmp.dir.symLink(testing.io, "/etc", "out", .{});
    try testing.expectEqual(Status.access_denied, (try f.create("out\\hosts", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.object_path_not_found, (try f.create("missing\\x", Access.read_data, share_all, Disposition.open, 0)).status);
}

test "share modes and delete on close" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("skynet.bin", rw | Access.delete, ShareAccess.read, Disposition.create, 0);
    try testing.expectEqual(Status.success, a.status);
    try testing.expectEqual(Status.sharing_violation, (try f.create("skynet.bin", Access.write_data, share_all, Disposition.open, 0)).status);
    const b = try f.create("skynet.bin", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, b.status);
    // Attribute-only opens never conflict.
    const c = try f.create("skynet.bin", Access.read_attributes, 0, Disposition.open, 0);
    try testing.expectEqual(Status.success, c.status);

    try testing.expectEqual(Status.success, try f.setInfo(a.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.delete_pending, (try f.create("skynet.bin", Access.read_attributes, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.success, try f.close(a.fid));
    try testing.expect(f.exists("skynet.bin"));
    try testing.expectEqual(Status.success, try f.close(b.fid));
    try testing.expectEqual(Status.success, try f.close(c.fid));
    try testing.expect(!f.exists("skynet.bin"));

    const d = try f.create("gone.txt", Access.delete, share_all, Disposition.create, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, d.status);
    try testing.expectEqual(Status.success, try f.close(d.fid));
    try testing.expect(!f.exists("gone.txt"));
    try testing.expectEqual(@as(u32, 0), f.srv.nodes.count());
}

test "directories, rename, and non-empty delete" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const d = try f.create("perihelion", Access.read_data | Access.delete, share_all, Disposition.create, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, d.status);
    const x = try f.create("perihelion\\art.txt", rw | Access.delete, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, x.status);
    try testing.expectEqual(Status.directory_not_empty, try f.setInfo(d.fid, FileInfo.disposition, &.{1}));

    const gpa = testing.allocator;
    var b = Buf.init(gpa);
    defer b.deinit();
    try b.u8_(0);
    try b.zeros(15);
    try b.u32_(@intCast(wire.utf16Len("perihelion\\renamed.txt")));
    _ = try b.utf16("perihelion\\renamed.txt");
    try testing.expectEqual(Status.success, try f.setInfo(x.fid, FileInfo.rename, b.items()));
    try testing.expect(f.exists("perihelion/renamed.txt"));
    try testing.expectEqual(Status.success, try f.queryInfo(x.fid, proto.InfoType.file, FileInfo.normalized_name, 1024));
    const nm = try wire.utf16ToUtf8(gpa, f.body()[8 + 4 ..]);
    defer gpa.free(nm);
    try testing.expectEqualStrings("perihelion\\renamed.txt", nm);

    // The directory can't be renamed while a file inside is open.
    b.clear();
    try b.u8_(0);
    try b.zeros(15);
    try b.u32_(@intCast(wire.utf16Len("other")));
    _ = try b.utf16("other");
    try testing.expectEqual(Status.access_denied, try f.setInfo(d.fid, FileInfo.rename, b.items()));

    // Collisions need ReplaceIfExists.
    const y = try f.create("perihelion\\y.txt", rw | Access.delete, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.close(y.fid));
    b.clear();
    try b.u8_(0);
    try b.zeros(15);
    try b.u32_(@intCast(wire.utf16Len("perihelion\\y.txt")));
    _ = try b.utf16("perihelion\\y.txt");
    try testing.expectEqual(Status.object_name_collision, try f.setInfo(x.fid, FileInfo.rename, b.items()));
    b.items()[0] = 1;
    try testing.expectEqual(Status.success, try f.setInfo(x.fid, FileInfo.rename, b.items()));
    try testing.expect(!f.exists("perihelion/renamed.txt"));
    try testing.expectEqual(Status.success, try f.close(x.fid));
}

test "deleting or renaming a symlink acts on the link, not its target" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const t = try f.create("target.txt", rw, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.write(t.fid, 0, "hal"));
    try testing.expectEqual(Status.success, try f.close(t.fid));

    // Delete on close removes the link.
    try f.tmp.dir.symLink(testing.io, "target.txt", "link.txt", .{});
    const a = try f.create("link.txt", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, a.status);
    try testing.expectEqual(Status.success, try f.close(a.fid));
    try testing.expect(!try f.hasEntry("link.txt"));
    try testing.expect(f.exists("target.txt"));

    // So does a delete disposition, and the target's other opens don't
    // keep the link.
    try f.tmp.dir.symLink(testing.io, "target.txt", "link.txt", .{});
    const b = try f.create("link.txt", Access.read_data | Access.delete, share_all, Disposition.open, 0);
    const keep = try f.create("target.txt", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, try f.setInfo(b.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(b.fid));
    try testing.expectEqual(Status.success, try f.close(keep.fid));
    try testing.expect(!try f.hasEntry("link.txt"));
    try testing.expect(f.exists("target.txt"));

    // A rename moves the link.
    try f.tmp.dir.symLink(testing.io, "target.txt", "link.txt", .{});
    const c = try f.create("link.txt", Access.read_data | Access.delete, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, try f.rename(c.fid, "moved.txt", false));
    try f.expectName(c.fid, "moved.txt");
    try testing.expectEqual(Status.success, try f.close(c.fid));
    try testing.expect(!try f.hasEntry("link.txt"));
    var buf: [64]u8 = undefined;
    const n = try f.tmp.dir.readLink(testing.io, "moved.txt", &buf);
    try testing.expectEqualStrings("target.txt", buf[0..n]);
    const left = try f.create("target.txt", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, try f.read(left.fid, 0, 10));
    try testing.expectEqualStrings("hal", f.body()[16..]);
    try testing.expectEqual(Status.success, try f.close(left.fid));

    // Renaming the link onto its own target is no case-only rename.
    const d = try f.create("moved.txt", Access.read_data | Access.delete, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.object_name_collision, try f.rename(d.fid, "target.txt", false));
    try testing.expectEqual(Status.success, try f.close(d.fid));
    try testing.expect(f.exists("target.txt"));

    // A link to a non-empty directory goes, and the directory stays.
    try f.tmp.dir.createDir(testing.io, "dir", .default_dir);
    const inner = try f.create("dir\\inner.txt", rw, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.close(inner.fid));
    try f.tmp.dir.symLink(testing.io, "dir", "dirlink", .{ .is_directory = true });
    const e = try f.create("dirlink", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, e.status);
    try testing.expectEqual(Status.success, try f.setInfo(e.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(e.fid));
    try testing.expect(!try f.hasEntry("dirlink"));
    try testing.expect(f.exists("dir/inner.txt"));
}

test "a rename gives every handle of the name its new name" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("a.txt", rw | Access.delete, share_all, Disposition.create, 0);
    const b = try f.create("a.txt", Access.read_data | Access.delete, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, try f.rename(a.fid, "b.txt", false));
    try f.expectName(a.fid, "b.txt");
    try f.expectName(b.fid, "b.txt");
    // The other handle's delete finds the file by its new name.
    try testing.expectEqual(Status.success, try f.setInfo(b.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(b.fid));
    try testing.expectEqual(Status.success, try f.close(a.fid));
    try testing.expect(!f.exists("b.txt"));
}

test "on a case-insensitive file system, a rename moves every spelling's handles" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    try f.tmp.dir.createDir(testing.io, "probe", .default_dir);
    // APFS by default; a case-sensitive file system has nothing to fold.
    if (!try f.hasEntry("PROBE")) return error.SkipZigTest;
    try f.srv.conns.append(gpa, f.conn);
    defer _ = f.srv.conns.pop();

    try f.tmp.dir.createDir(testing.io, "foo", .default_dir);
    // One handle spells it FOO and watches it, then another opens foo.
    const b = try f.create("FOO", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, b.status);
    var req: [32]u8 = @splat(0);
    wire.put16(&req, 0, 32);
    wire.put32(&req, 4, 4096);
    wire.put32(&req, 24, 0x17);
    wire.put64(&req, 8, b.fid.persistent);
    wire.put64(&req, 16, b.fid.volatile_);
    var msg: [hdr + 32]u8 = @splat(0);
    @memcpy(msg[hdr..], &req);
    f.out.clear();
    try f.out.zeros(hdr);
    const r = dispatch(&f.ctx, .change_notify, &msg, &f.out);
    try testing.expectEqual(Status.pending, r.status);
    _ = try f.conn.queueNotify(r.notify.?);
    f.conn.releaseHeld();
    defer {
        for (f.conn.notifies.items) |x| gpa.free(x.dir_path);
        f.conn.notifies.clearRetainingCapacity();
    }
    const a = try f.create("foo", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, try f.rename(a.fid, "bar", false));
    try testing.expect(f.exists("bar"));
    try f.expectName(b.fid, "bar");
    const want = try std.fmt.allocPrint(gpa, "{s}/bar", .{f.tree.root});
    defer gpa.free(want);
    try testing.expectEqualStrings(want, f.conn.notifies.items[0].dir_path);
    try testing.expectEqualStrings(want, f.conn.opens.map.get(b.fid.volatile_).?.path);

    // A case-only rename reaches the other spelling's handle too.
    try testing.expectEqual(Status.success, try f.rename(a.fid, "BAR", false));
    try f.expectName(b.fid, "BAR");
    for (f.conn.notifies.items) |x| gpa.free(x.dir_path);
    f.conn.notifies.clearRetainingCapacity();
    try testing.expectEqual(Status.success, try f.close(a.fid));

    // The other spelling's delete removes the renamed directory.
    try testing.expectEqual(Status.success, try f.setInfo(b.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(b.fid));
    try testing.expect(!f.exists("BAR"));
}

test "a name's other Unicode spelling reaches the same opens, pending deletes included" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const io = testing.io;
    const nfc = "caf\u{e9}";
    const nfd = "cafe\u{301}";
    try f.tmp.dir.createDir(io, nfc, .default_dir);
    try f.tmp.dir.writeFile(io, .{ .sub_path = nfc ++ "/f", .data = "original" });
    // Only a volume that finds either spelling (macOS) has the problem.
    const child = try f.create(nfd ++ "\\f", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.delete_on_close);
    if (child.status == Status.object_path_not_found) return error.SkipZigTest;
    try testing.expectEqual(Status.success, child.status);
    // The directory, named the other way, still has an open beneath it.
    const dir = try f.create(nfc, Access.delete | Access.read_attributes, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, dir.status);
    try testing.expectEqual(Status.access_denied, try f.rename(dir.fid, "moved", false));
    try testing.expectEqual(Status.success, try f.close(dir.fid));
    // The pending delete removes the file it was asked for.
    try testing.expectEqual(Status.success, try f.close(child.fid));
    try testing.expect(!f.exists(nfc ++ "/f"));
}

test "run as root, a file with another hard link is refused before anything acts on it" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const io = testing.io;
    f.srv.linked_files = .refuse;
    try f.tmp.dir.writeFile(io, .{ .sub_path = "elsewhere", .data = "secret" });
    try f.tmp.dir.hardLink("elsewhere", f.tmp.dir, "linked", io, .{});
    for ([_]u32{ Disposition.open, Disposition.open_if, Disposition.overwrite, Disposition.overwrite_if, Disposition.supersede }) |d| {
        const r = try f.create("linked", rw, share_all, d, 0);
        try testing.expectEqual(Status.access_denied, r.status);
    }
    const r = try f.create("linked", Access.read_attributes, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.access_denied, r.status);
    const kept = try f.tmp.dir.readFileAlloc(io, "elsewhere", testing.allocator, .limited(64));
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("secret", kept);
    // A file with one link, and a directory, open as ever.
    try f.tmp.dir.writeFile(io, .{ .sub_path = "single", .data = "x" });
    try f.tmp.dir.createDir(io, "d", .default_dir);
    const one = try f.create("single", rw, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, one.status);
    try testing.expectEqual(Status.success, try f.close(one.fid));
    const dir = try f.create("d", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, dir.status);
    try testing.expectEqual(Status.success, try f.close(dir.fid));
    // Once the other name is gone, the file is the share's own.
    try f.tmp.dir.deleteFile(io, "elsewhere");
    const own = try f.create("linked", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, own.status);
    try testing.expectEqual(Status.success, try f.close(own.fid));
}

test "not as root, a file with another hard link is refused only where others can write its directory" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const io = testing.io;
    f.srv.linked_files = .refuse_where_others_write;
    try f.tmp.dir.writeFile(io, .{ .sub_path = "key", .data = "secret" });
    // A directory anyone can write: a local user could have put the link.
    try f.tmp.dir.createDir(io, "drop", .default_dir);
    try f.chmod("drop", 0o777);
    try f.tmp.dir.hardLink("key", f.tmp.dir, "drop/key", io, .{});
    for ([_]u32{ Access.read_data, rw, Access.read_attributes }) |a| {
        const r = try f.create("drop\\key", a, share_all, Disposition.open, 0);
        try testing.expectEqual(Status.access_denied, r.status);
    }
    // A group-writable one, likewise.
    try f.chmod("drop", 0o775);
    try testing.expectEqual(Status.access_denied, (try f.create("drop\\key", Access.read_data, share_all, Disposition.open, 0)).status);
    // The server's user's own directory: only it, or root, linked it.
    try f.chmod("drop", 0o755);
    const own = try f.create("drop\\key", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, own.status);
    try testing.expectEqual(Status.success, try f.close(own.fid));
    const kept = try f.tmp.dir.readFileAlloc(io, "key", testing.allocator, .limited(64));
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings("secret", kept);
}

test "a hard link across shares: each handle acts on its own share's name" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    // Links in directories only the server's user writes, which are served
    // (as root, none is: the test above).
    f.srv.linked_files = .refuse_where_others_write;
    const gpa = testing.allocator;
    try f.tmp.dir.createDir(testing.io, "w", .default_dir);
    try f.tmp.dir.createDir(testing.io, "r", .default_dir);
    var wt = try f.subtree(4, "w", false);
    defer gpa.free(wt.root);
    var rt = try f.subtree(5, "r", true);
    defer gpa.free(rt.root);
    const link = struct {
        fn make(fx: *Fixture, from: []const u8, to: []const u8) !void {
            try fx.tmp.dir.hardLink(from, fx.tmp.dir, to, testing.io, .{});
        }
    }.make;

    // A delete through the writable share, with the read-only share's
    // handle opened last, removes only the writable share's name.
    f.ctx.tree = &wt;
    const w0 = try f.create("f.txt", rw | Access.delete, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, w0.status);
    try link(&f, "w/f.txt", "r/f.txt");
    f.ctx.tree = &rt;
    const r0 = try f.create("f.txt", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, r0.status);
    f.ctx.tree = &wt;
    try testing.expectEqual(Status.success, try f.setInfo(w0.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(w0.fid));
    f.ctx.tree = &rt;
    try testing.expectEqual(Status.success, try f.close(r0.fid));
    try testing.expect(!f.exists("w/f.txt"));
    try testing.expect(f.exists("r/f.txt"));

    // A rename through the writable share moves only its own name, and
    // the read-only share's handle keeps its name.
    try link(&f, "r/f.txt", "w/f.txt");
    f.ctx.tree = &wt;
    const w1 = try f.create("f.txt", Access.read_data | Access.delete, share_all, Disposition.open, 0);
    f.ctx.tree = &rt;
    const r1 = try f.create("f.txt", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, r1.status);
    f.ctx.tree = &wt;
    try testing.expectEqual(Status.success, try f.rename(w1.fid, "g.txt", false));
    try testing.expect(f.exists("w/g.txt"));
    try testing.expect(!f.exists("w/f.txt"));
    try testing.expect(f.exists("r/f.txt"));
    f.ctx.tree = &rt;
    try f.expectName(r1.fid, "f.txt");
    try testing.expectEqual(Status.success, try f.close(r1.fid));
    f.ctx.tree = &wt;
    try testing.expectEqual(Status.success, try f.close(w1.fid));

    // The other way round: with the writable share's handle opened last,
    // the read-only share's handle still names its own file.
    f.ctx.tree = &rt;
    const r2 = try f.create("f.txt", Access.read_data | Access.read_attributes, share_all, Disposition.open, 0);
    f.ctx.tree = &wt;
    const w2 = try f.create("g.txt", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, try f.close(w2.fid));
    f.ctx.tree = &rt;
    const ro = f.conn.opens.map.get(r2.fid.volatile_).?;
    try testing.expect(std.mem.startsWith(u8, ro.path, rt.root));
    try testing.expectEqual(Status.success, try f.queryInfo(r2.fid, proto.InfoType.file, FileInfo.basic, 40));
    try testing.expectEqual(Status.success, try f.close(r2.fid));
    try testing.expect(!f.exists("w/g.txt"));
    try testing.expect(f.exists("r/f.txt"));

    // A refused open (a sharing violation) through the read-only share
    // moves nothing: the writable share's delete still hits its own name.
    try link(&f, "r/f.txt", "w/f.txt");
    f.ctx.tree = &wt;
    const w3 = try f.create("f.txt", rw | Access.delete, 0, Disposition.open, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, w3.status);
    f.ctx.tree = &rt;
    try testing.expectEqual(Status.sharing_violation, (try f.create("f.txt", Access.read_data, share_all, Disposition.open, 0)).status);
    f.ctx.tree = &wt;
    try testing.expectEqual(Status.success, try f.close(w3.fid));
    try testing.expect(!f.exists("w/f.txt"));
    try testing.expect(f.exists("r/f.txt"));
    f.ctx.tree = &f.tree;
}

test "byte-range locks" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("locked", rw, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.write(a.fid, 0, "0123456789"));
    const b = try f.create("locked", rw, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, b.status);
    const ex = proto.LockFlags.exclusive | proto.LockFlags.fail_immediately;
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, 2, 4, ex));
    try testing.expectEqual(Status.file_lock_conflict, try f.read(b.fid, 0, 4));
    try testing.expectEqual(Status.success, try f.read(b.fid, 6, 4));
    try testing.expectEqual(Status.lock_not_granted, try f.lockRange(b.fid, 5, 1, proto.LockFlags.shared));
    try testing.expectEqual(Status.range_not_locked, try f.lockRange(b.fid, 2, 4, proto.LockFlags.unlock));
    // FAIL_IMMEDIATELY on an unlock is ignored; SHARED is not.
    try testing.expectEqual(Status.invalid_parameter, try f.lockRange(a.fid, 2, 4, proto.LockFlags.unlock | proto.LockFlags.shared));
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, 2, 4, proto.LockFlags.unlock | proto.LockFlags.fail_immediately));
    try testing.expectEqual(Status.success, try f.read(b.fid, 0, 4));
    // Closing a handle releases its locks.
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, 0, 10, proto.LockFlags.shared));
    try testing.expectEqual(Status.file_lock_conflict, try f.write(b.fid, 0, "x"));
    try testing.expectEqual(Status.success, try f.close(a.fid));
    try testing.expectEqual(Status.success, try f.write(b.fid, 0, "x"));
}

test "LOCK needs read or write data access; unlocking doesn't" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("hal9000", Access.write_data, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, a.status);
    const attrs = try f.create("hal9000", Access.read_attributes, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, attrs.status);
    const ex = proto.LockFlags.exclusive | proto.LockFlags.fail_immediately;
    try testing.expectEqual(Status.access_denied, try f.lockRange(attrs.fid, 0, 10, ex));
    try testing.expectEqual(Status.access_denied, try f.lockRange(attrs.fid, 0, 10, proto.LockFlags.shared));
    try testing.expectEqual(Status.range_not_locked, try f.lockRange(attrs.fid, 0, 10, proto.LockFlags.unlock));
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, 0, 10, ex));
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, 0, 10, proto.LockFlags.unlock));
    const r = try f.create("hal9000", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, try f.lockRange(r.fid, 0, 10, ex));
}

test "LOCK elements per request, locks per open, and locks per file are capped" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const fi = proto.LockFlags.fail_immediately;
    const sh = proto.LockFlags.shared | fi;
    var fids: [max_node_locks / max_open_locks + 1]FileId = undefined;
    for (&fids) |*fid| {
        const c = try f.create("perihelion", rw, share_all, Disposition.open_if, 0);
        try testing.expectEqual(Status.success, c.status);
        fid.* = c.fid;
    }
    const a = fids[0];
    try testing.expectEqual(Status.insufficient_resources, try f.lockMany(a, 0, max_lock_elements + 1, sh));
    try testing.expectEqual(Status.success, try f.lockMany(a, 0, max_lock_elements, sh));
    try testing.expectEqual(Status.success, try f.lockMany(a, 0, max_lock_elements, proto.LockFlags.unlock));

    // One open fills its share, all or nothing per request.
    var off: u64 = 0;
    while (off < max_open_locks) : (off += max_lock_elements) {
        try testing.expectEqual(Status.success, try f.lockMany(a, off, max_lock_elements, sh));
    }
    try testing.expectEqual(Status.insufficient_resources, try f.lockMany(a, off, 1, sh));
    try testing.expectEqual(Status.success, try f.lockMany(a, 0, 1, proto.LockFlags.unlock));
    try testing.expectEqual(Status.insufficient_resources, try f.lockMany(a, off, 2, sh));
    try testing.expectEqual(Status.success, try f.lockMany(a, off, 1, sh));

    // The other opens fill the file; then even a fresh open is refused.
    for (fids[1 .. fids.len - 1]) |fid| {
        var o: u64 = 0;
        while (o < max_open_locks) : (o += max_lock_elements) {
            try testing.expectEqual(Status.success, try f.lockMany(fid, o, max_lock_elements, sh));
        }
    }
    const last = fids[fids.len - 1];
    try testing.expectEqual(Status.insufficient_resources, try f.lockMany(last, 0, 1, sh));
    try testing.expectEqual(Status.success, try f.lockMany(a, off, 1, proto.LockFlags.unlock));
    try testing.expectEqual(Status.success, try f.lockMany(last, 0, 1, sh));
}

test "file opens across connections are capped server-wide" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const other = try gpa.create(Conn);
    other.* = .{ .gpa = gpa, .srv = &f.srv, .id = 2, .stream = undefined };
    defer {
        closeEveryOpen(other);
        other.opens.map.deinit(gpa);
        other.notifies.deinit(gpa);
        gpa.destroy(other);
    }
    // The share's root, held open, counts too.
    const held = f.srv.files;
    f.srv.file_limit = held + 3;
    const first = try f.create("hal", Access.read_data, share_all, Disposition.open_if, 0);
    try testing.expectEqual(Status.success, first.status);
    try testing.expectEqual(Status.success, (try f.create("hal", Access.read_data, share_all, Disposition.open, 0)).status);

    // The other connection gets the last one, then neither gets more,
    // each under its own limit.
    f.ctx.conn = other;
    try testing.expectEqual(Status.success, (try f.create("hal", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.insufficient_resources, (try f.create("hal", Access.read_data, share_all, Disposition.open, 0)).status);
    f.ctx.conn = f.conn;
    try testing.expectEqual(Status.insufficient_resources, (try f.create("", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file)).status);
    try testing.expectEqual(held + 3, f.srv.files);

    // A refused open (here, a missing file) gives its count back; a close
    // makes room for the other connection.
    try testing.expectEqual(Status.success, try f.close(first.fid));
    try testing.expectEqual(Status.object_name_not_found, (try f.create("art", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(held + 2, f.srv.files);
    f.ctx.conn = other;
    try testing.expectEqual(Status.success, (try f.create("hal", Access.read_data, share_all, Disposition.open, 0)).status);
    f.ctx.conn = f.conn;
    try testing.expectEqual(held + 3, f.srv.files);
    try testing.expectEqual(@as(u32, 1), f.conn.opens.files);
    try testing.expectEqual(@as(u32, 2), other.opens.files);

    try testing.expectEqual(@as(usize, 64), fileLimitForServer(256, 1024));
    try testing.expectEqual(@as(usize, 2048 - 1024 - state.descriptor_reserve), fileLimitForServer(2048, 1024));
    try testing.expectEqual(@as(usize, 0), fileLimitForServer(0, 1024));
}

const fileLimitForServer = state.fileLimitFor;

test "file opens per connection are capped" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.conn.opens.file_limit = 8;
    var fids: [8]FileId = undefined;
    for (&fids, 0..) |*fid, i| {
        const c = try f.create(if (i % 2 == 0) "art" else "", Access.read_data, share_all, Disposition.open_if, if (i % 2 == 0) 0 else CreateOptions.directory_file);
        try testing.expectEqual(Status.success, c.status);
        fid.* = c.fid;
    }
    try testing.expectEqual(Status.insufficient_resources, (try f.create("art", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.success, try f.close(fids[3]));
    try testing.expectEqual(Status.success, (try f.create("art", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(@as(u32, 8), f.conn.opens.files);

    try testing.expectEqual(@as(u32, min_files), fileLimitFor(0));
    try testing.expectEqual(@as(u32, 64), fileLimitFor(256));
    try testing.expectEqual(@as(u32, 256), fileLimitFor(1024));
    try testing.expectEqual(@as(u32, max_files), fileLimitFor(std.math.maxInt(u64)));
}

test "pipe opens per connection are capped" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    f.tree.ipc = true;
    var fids: [max_pipes]FileId = undefined;
    for (&fids) |*fid| {
        const c = try f.create("srvsvc", rw, share_all, Disposition.open, 0);
        try testing.expectEqual(Status.success, c.status);
        fid.* = c.fid;
    }
    try testing.expectEqual(Status.insufficient_resources, (try f.create("srvsvc", rw, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.success, try f.close(fids[0]));
    try testing.expectEqual(Status.success, (try f.create("srvsvc", rw, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(@as(u32, max_pipes), f.conn.opens.pipes);
    try testing.expectEqual(@as(u32, 0), f.conn.opens.files);
}

test "tree, session, and connection teardown close their opens and only theirs" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var other = f.tree;
    other.id = 4;
    const per = 40;
    // Interleaved: session 7 on both trees, and session 8 on this one.
    for (0..per) |_| {
        f.session.id = 7;
        f.ctx.tree = &f.tree;
        try testing.expectEqual(Status.success, (try f.create("skynet", Access.read_data, share_all, Disposition.open_if, 0)).status);
        f.ctx.tree = &other;
        try testing.expectEqual(Status.success, (try f.create("skynet", Access.read_data, share_all, Disposition.open_if, 0)).status);
        f.session.id = 8;
        f.ctx.tree = &f.tree;
        try testing.expectEqual(Status.success, (try f.create("skynet", Access.read_data, share_all, Disposition.open_if, 0)).status);
    }
    f.session.id = 7;
    try testing.expectEqual(@as(u32, 3 * per), f.conn.opens.files);

    closeTreeOpens(f.conn, &other);
    try testing.expectEqual(@as(u32, 2 * per), f.conn.opens.files);
    for (f.conn.opens.map.values()) |o| try testing.expect(o.tree == &f.tree);

    closeSessionOpens(f.conn, 8);
    try testing.expectEqual(@as(u32, per), f.conn.opens.files);
    for (f.conn.opens.map.values()) |o| try testing.expectEqual(@as(u64, 7), o.session_id);
    var nodes = f.srv.nodes.valueIterator();
    try testing.expectEqual(@as(usize, per), nodes.next().?.*.opens.items.len);

    closeEveryOpen(f.conn);
    try testing.expectEqual(@as(usize, 0), f.conn.opens.map.count());
    try testing.expectEqual(@as(u32, 0), f.conn.opens.files);
    try testing.expectEqual(@as(u32, 0), f.srv.nodes.count());
}

test "QFid carries the file ID of listings, on a nested mount too" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    // Pretend the share root is on another device, so the file sits on a
    // file system mounted inside the share.
    f.tree.dev +%= 1;
    const gpa = testing.allocator;
    var b = Buf.init(gpa);
    defer b.deinit();
    const name = "hal9000.txt";
    try b.u16_(57);
    try b.zeros(22);
    try b.u32_(rw);
    try b.u32_(0);
    try b.u32_(share_all);
    try b.u32_(Disposition.open_if);
    try b.u32_(0);
    try b.u16_(hdr + 56);
    try b.u16_(@intCast(wire.utf16Len(name)));
    try b.u32_(hdr + 80); // CreateContextsOffset
    try b.u32_(24);
    _ = try b.utf16(name);
    while (b.len() < 80) try b.u8_(0);
    try b.u32_(0); // Next
    try b.u16_(16); // NameOffset
    try b.u16_(4);
    try b.u16_(0);
    try b.u16_(0); // DataOffset
    try b.u32_(0);
    try b.bytes("QFid");
    try b.zeros(4);
    try testing.expectEqual(Status.success, try f.call(.create, b.items()));
    const fid = FileId.get(f.body(), 64);
    const ctx_at = wire.get32(f.body(), 80) - hdr;
    const c = f.body()[ctx_at..];
    try testing.expectEqualStrings("QFid", c[16..20]);
    const data = c[wire.get16(c, 10)..];
    const disk_id = wire.get64(data, 0);
    try testing.expectEqual(f.tree.dev, wire.get64(data, 8));
    try testing.expectEqual(Status.success, try f.queryInfo(fid, proto.InfoType.file, FileInfo.internal, 8));
    try testing.expectEqual(wire.get64(f.body(), 8), disk_id);
    try testing.expect(disk_id >> 63 == 1);
    try testing.expectEqual(Status.success, try f.close(fid));
}

test "query info sizes and read-only shares" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("hal9000.txt", rw | Access.read_attributes, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.write(a.fid, 0, "I'm sorry, Dave."));
    try testing.expectEqual(Status.success, try f.queryInfo(a.fid, proto.InfoType.file, FileInfo.standard, 24));
    try testing.expectEqual(@as(u64, 16), wire.get64(f.body(), 8 + 8));
    try testing.expectEqual(Status.info_length_mismatch, try f.queryInfo(a.fid, proto.InfoType.file, FileInfo.basic, 8));
    try testing.expectEqual(Status.buffer_overflow, try f.queryInfo(a.fid, proto.InfoType.file, FileInfo.all, 100));
    // Below the fixed part, a variable-size class fails like a fixed one.
    try testing.expectEqual(Status.info_length_mismatch, try f.queryInfo(a.fid, proto.InfoType.file, FileInfo.all, 99));
    // Attribute classes need FILE_READ_ATTRIBUTES; standard information doesn't.
    const d = try f.create("hal9000.txt", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.access_denied, try f.queryInfo(d.fid, proto.InfoType.file, FileInfo.basic, 40));
    try testing.expectEqual(Status.success, try f.queryInfo(d.fid, proto.InfoType.file, FileInfo.standard, 24));
    try testing.expectEqual(Status.success, try f.close(d.fid));
    try testing.expectEqual(Status.success, try f.queryInfo(a.fid, proto.InfoType.filesystem, FsInfo.full_size, 32));
    try testing.expect(wire.get64(f.body(), 8) > 0);
    try testing.expectEqual(Status.success, try f.queryInfo(a.fid, proto.InfoType.security, 0, 4096));
    try testing.expectEqual(Status.invalid_info_class, try f.queryInfo(a.fid, proto.InfoType.file, 99, 4096));
    try testing.expectEqual(Status.no_eas_on_file, try f.queryInfo(a.fid, proto.InfoType.file, FileInfo.full_ea, 4096));
    try testing.expectEqual(Status.success, try f.setInfo(a.fid, FileInfo.end_of_file, &.{ 3, 0, 0, 0, 0, 0, 0, 0 }));
    try testing.expectEqual(Status.success, try f.read(a.fid, 0, 100));
    try testing.expectEqualStrings("I'm", f.body()[16..]);
    try testing.expectEqual(Status.success, try f.close(a.fid));

    f.tree.read_only = true;
    try testing.expectEqual(Status.access_denied, (try f.create("hal9000.txt", Access.write_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.access_denied, (try f.create("new.txt", Access.read_data, share_all, Disposition.create, 0)).status);
    const r = try f.create("hal9000.txt", Access.maximum_allowed, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, r.status);
    try testing.expectEqual(Status.access_denied, try f.write(r.fid, 0, "x"));
}

test "server-side copy" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const src = try f.create("src", rw, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.write(src.fid, 0, "copy me, art"));
    const dst = try f.create("dst", rw, share_all, Disposition.create, 0);

    try testing.expectEqual(Status.success, try f.copyChunk(src.fid, dst.fid, 4, 12));
    try testing.expectEqual(@as(u32, 12), wire.get32(f.body(), 48 + 8));
    try testing.expectEqual(Status.success, try f.read(dst.fid, 0, 100));
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00copy me, art", f.body()[16..]);

    try testing.expectEqual(Status.invalid_parameter, try f.copyChunk(src.fid, dst.fid, 4, 2 * 1024 * 1024));
    try testing.expectEqual(@as(u32, max_chunks), wire.get32(f.body(), 48));
}

const fuzz_commands = [_]proto.Command{ .create, .close, .flush, .read, .write, .lock, .ioctl, .query_directory, .change_notify, .query_info, .set_info };

fn expectedSize(cmd: proto.Command) u16 {
    return switch (cmd) {
        .create => 89,
        .close => 60,
        .flush, .lock => 4,
        .read, .write => 17,
        .ioctl => 49,
        .query_directory, .query_info => 9,
        .set_info => 2,
        else => 9,
    };
}

/// One fuzz seed: the command's index, then its body with every FileId all
/// ones (so it refers to the related open, a file with data).
fn seed(gpa: Allocator, cmd: proto.Command, body: []const u8) ![]u8 {
    const s = try gpa.alloc(u8, 1 + body.len);
    s[0] = @intCast(std.mem.indexOfScalar(proto.Command, &fuzz_commands, cmd).?);
    @memcpy(s[1..], body);
    return s;
}

fn fuzzSeeds(gpa: Allocator) ![][]u8 {
    var list: std.ArrayList([]u8) = .empty;
    errdefer {
        for (list.items) |x| gpa.free(x);
        list.deinit(gpa);
    }
    const ones: [16]u8 = @splat(0xff);
    var b = Buf.init(gpa);
    defer b.deinit();
    // CREATE "perihelion\art.txt" with MxAc, QFid, and V2 lease contexts.
    try b.u16_(57);
    try b.u8_(0);
    try b.u8_(proto.OplockLevel.lease);
    try b.zeros(20);
    try b.u32_(Access.maximum_allowed);
    try b.u32_(0);
    try b.u32_(7);
    try b.u32_(Disposition.open_if);
    try b.u32_(0);
    const name = "perihelion\\art.txt";
    try b.u16_(hdr + 56);
    try b.u16_(@intCast(wire.utf16Len(name)));
    try b.u32_(@intCast(hdr + 56 + 40));
    try b.u32_(48 + 24 + 52);
    _ = try b.utf16(name);
    try b.alignFrom(0, 8);
    while (b.len() < 56 + 40) try b.u8_(0);
    for ([_][]const u8{ "MxAc", "QFid" }) |tag| {
        try b.u32_(24);
        try b.u16_(16);
        try b.u16_(4);
        try b.u16_(0);
        try b.u16_(0);
        try b.u32_(0);
        try b.bytes(tag);
        try b.zeros(4);
    }
    try b.u32_(0);
    try b.u16_(16);
    try b.u16_(4);
    try b.u16_(0);
    try b.u16_(24);
    try b.u32_(52);
    try b.bytes("RqLs");
    try b.zeros(4);
    try b.bytes(&ones);
    try b.u32_(proto.LeaseState.read_caching);
    try b.zeros(32);
    try list.append(gpa, try seed(gpa, .create, b.items()));
    // CLOSE, FLUSH, CHANGE_NOTIFY: fixed bodies around a FileId.
    b.clear();
    try b.u16_(24);
    try b.u16_(1);
    try b.u32_(0);
    try b.bytes(&ones);
    try list.append(gpa, try seed(gpa, .close, b.items()));
    try list.append(gpa, try seed(gpa, .flush, b.items()));
    b.clear();
    try b.u16_(32);
    try b.u16_(1);
    try b.u32_(4096);
    try b.bytes(&ones);
    try b.u32_(0x17);
    try b.u32_(0);
    try list.append(gpa, try seed(gpa, .change_notify, b.items()));
    // READ 16 bytes at 2.
    b.clear();
    try b.u16_(49);
    try b.u16_(0);
    try b.u32_(16);
    try b.u64_(2);
    try b.bytes(&ones);
    try b.zeros(17);
    try list.append(gpa, try seed(gpa, .read, b.items()));
    // WRITE "dave" at 4.
    b.clear();
    try b.u16_(49);
    try b.u16_(hdr + 48);
    try b.u32_(4);
    try b.u64_(4);
    try b.bytes(&ones);
    try b.zeros(16);
    try b.bytes("dave");
    try list.append(gpa, try seed(gpa, .write, b.items()));
    // LOCK one exclusive range.
    b.clear();
    try b.u16_(48);
    try b.u16_(1);
    try b.u32_(0);
    try b.bytes(&ones);
    try b.u64_(0);
    try b.u64_(8);
    try b.u32_(proto.LockFlags.exclusive | proto.LockFlags.fail_immediately);
    try b.u32_(0);
    try list.append(gpa, try seed(gpa, .lock, b.items()));
    // IOCTL: request a resume key, then a copy chunk from the same file.
    for ([_]u32{ Fsctl.srv_request_resume_key, Fsctl.srv_copychunk_write, Fsctl.set_sparse }) |code| {
        b.clear();
        try b.u16_(57);
        try b.u16_(0);
        try b.u32_(code);
        try b.bytes(&ones);
        const in_len: u32 = if (code == Fsctl.srv_copychunk_write) 32 + 24 else 0;
        try b.u32_(hdr + 56);
        try b.u32_(in_len);
        try b.u32_(0);
        try b.u32_(0);
        try b.u32_(0);
        try b.u32_(64);
        try b.u32_(1);
        try b.u32_(0);
        if (in_len > 0) {
            try b.zeros(24); // resume key (fuzzing fills it in)
            try b.u32_(1);
            try b.u32_(0);
            try b.u64_(0);
            try b.u64_(8);
            try b.u32_(4);
            try b.u32_(0);
        }
        try list.append(gpa, try seed(gpa, .ioctl, b.items()));
    }
    // QUERY_DIRECTORY with a DOS-wildcard pattern.
    b.clear();
    try b.u16_(33);
    try b.u8_(FileInfo.id_both_directory);
    try b.u8_(proto.QueryDirFlags.restart_scans);
    try b.u32_(0);
    try b.bytes(&ones);
    try b.u16_(hdr + 32);
    try b.u16_(@intCast(wire.utf16Len("<.t*")));
    try b.u32_(4096);
    _ = try b.utf16("<.t*");
    try list.append(gpa, try seed(gpa, .query_directory, b.items()));
    // QUERY_INFO: all, file system full size, security.
    for ([_][2]u8{ .{ proto.InfoType.file, FileInfo.all }, .{ proto.InfoType.filesystem, FsInfo.full_size }, .{ proto.InfoType.security, 0 } }) |q| {
        b.clear();
        try b.u16_(41);
        try b.u8_(q[0]);
        try b.u8_(q[1]);
        try b.u32_(4096);
        try b.zeros(8);
        try b.u32_(7);
        try b.u32_(0);
        try b.bytes(&ones);
        try list.append(gpa, try seed(gpa, .query_info, b.items()));
    }
    // SET_INFO: rename, end of file, basic.
    const target = "perihelion\\moved.txt";
    for ([_]u8{ FileInfo.rename, FileInfo.end_of_file, FileInfo.basic }) |class| {
        var data = Buf.init(gpa);
        defer data.deinit();
        switch (class) {
            FileInfo.rename => {
                try data.u8_(1);
                try data.zeros(15);
                try data.u32_(@intCast(wire.utf16Len(target)));
                _ = try data.utf16(target);
            },
            FileInfo.end_of_file => try data.u64_(3),
            else => {
                try data.zeros(8);
                try data.u64_(proto.unixToNt(1_000_000_000, 0));
                try data.u64_(proto.unixToNt(1_000_000_000, 0));
                try data.zeros(8);
                try data.u32_(proto.Attr.readonly);
                try data.u32_(0);
            },
        }
        b.clear();
        try b.u16_(33);
        try b.u8_(proto.InfoType.file);
        try b.u8_(class);
        try b.u32_(@intCast(data.len()));
        try b.u16_(hdr + 32);
        try b.u16_(0);
        try b.u32_(0);
        try b.bytes(&ones);
        try b.bytes(data.items());
        try list.append(gpa, try seed(gpa, .set_info, b.items()));
    }
    return list.toOwnedSlice(gpa);
}

test "fuzz: file commands against a temporary share" {
    const gpa = testing.allocator;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const seeds = try fuzzSeeds(gpa);
    defer {
        for (seeds) |x| gpa.free(x);
        gpa.free(seeds);
    }
    try @import("../shared/fuzz.zig").run(&f, struct {
        fn one(fx: *Fixture, in: []const u8) !void {
            if (in.len == 0) return;
            // Each input starts from the same state: one open file with data.
            closeEveryOpen(fx.conn);
            fx.ctx.related = null;
            // `--fuzz` checks each input for leaks: drop retained
            // capacity on every path out, early returns included.
            defer {
                closeEveryOpen(fx.conn);
                fx.srv.nodes.clearAndFree(testing.allocator);
                fx.conn.opens.map.clearAndFree(testing.allocator);
                fx.out.list.clearAndFree(testing.allocator);
                fx.ctx.related = null;
            }
            const dir = try fx.create("perihelion", Access.read_data, share_all, Disposition.open_if, CreateOptions.directory_file);
            const base = try fx.create("perihelion\\art.txt", rw | Access.delete | Access.write_attributes, share_all, Disposition.overwrite_if, 0);
            if (base.status != Status.success) return;
            _ = try fx.write(base.fid, 0, "I'm sorry, Dave.");
            fx.ctx.related = base.fid;
            // Keep the tree writable for each input.
            vfs.chmodPath(fx.tree.root, 0o755) catch {};

            const cmd = fuzz_commands[in[0] % fuzz_commands.len];
            if (cmd == .query_directory or cmd == .change_notify) fx.ctx.related = dir.fid;
            const status = try fx.call(cmd, in[1..]);
            const out = fx.out.items();
            try testing.expect(out.len >= hdr + 2);
            const size = wire.get16(out, hdr);
            if (status == Status.success) {
                try testing.expectEqual(expectedSize(cmd), size);
            } else if (out.len == hdr + 9) {
                try testing.expectEqual(@as(u16, 9), size);
            }
            if (cmd == .read and status == Status.success) {
                try testing.expectEqual(out.len, hdr + 16 + wire.get32(out, hdr + 4));
            }
            // The node table only holds files with open handles.
            closeEveryOpen(fx.conn);
            try testing.expectEqual(@as(u32, 0), fx.srv.nodes.count());
        }
    }.one, seeds);
}

test "CREATE survives running out of memory at every allocation" {
    // A failure after the open is registered must close it, not free it
    // under the tables (which `deinit`'s closeEveryOpen would then free again).
    for ([_]bool{ false, true }) |pipe| {
        var i: usize = 0;
        while (true) : (i += 1) {
            var f: Fixture = undefined;
            try f.init();
            defer f.deinit();
            f.tree.ipc = pipe;
            // Room for the header, which the helper writes before dispatch.
            try f.out.list.ensureTotalCapacityPrecise(testing.allocator, hdr);
            var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
            const a = fa.allocator();
            f.conn.gpa = a;
            f.srv.gpa = a;
            f.out.gpa = a;
            const s = if (pipe)
                (try f.create("srvsvc", Access.read_data | Access.write_data, share_all, Disposition.open, 0)).status
            else
                (try f.create("perihelion.txt", rw, share_all, Disposition.open_if, 0)).status;
            f.conn.gpa = testing.allocator;
            f.srv.gpa = testing.allocator;
            f.out.gpa = testing.allocator;
            if (!fa.has_induced_failure) {
                try testing.expectEqual(Status.success, s);
                break;
            }
            try testing.expectEqual(Status.insufficient_resources, s);
        }
    }
}

test "CHANGE_NOTIFY needs list access and seals what came sealed" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const attrs = try f.create("", Access.read_attributes, share_all, Disposition.open, CreateOptions.directory_file);
    const list = try f.create("", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
    var b: [32]u8 = @splat(0);
    wire.put16(&b, 0, 32);
    wire.put32(&b, 4, 4096);
    wire.put32(&b, 24, 0x17);
    wire.put64(&b, 8, attrs.fid.persistent);
    wire.put64(&b, 16, attrs.fid.volatile_);
    try testing.expectEqual(Status.access_denied, try f.call(.change_notify, &b));
    wire.put64(&b, 8, list.fid.persistent);
    wire.put64(&b, 16, list.fid.volatile_);
    f.ctx.encrypted = true;
    var msg: [hdr + 32]u8 = @splat(0);
    @memcpy(msg[hdr..], &b);
    f.out.clear();
    try f.out.zeros(hdr);
    const r = dispatch(&f.ctx, .change_notify, &msg, &f.out);
    try testing.expectEqual(Status.pending, r.status);
    defer gpa.free(r.notify.?.dir_path);
    try testing.expect(r.notify.?.protection == .seal);
}

test "the share root's parent never shows, even through a symlink to it" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.tmp.dir.symLink(testing.io, ".", "loop", .{ .is_directory = true });
    const d = try f.create("loop", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, d.status);
    const o = f.conn.opens.map.get(d.fid.volatile_).?;
    const up = (try entryInfo(&f.ctx, o, "..")).?;
    const root = try vfs.statPath(f.tree.root);
    try testing.expectEqual(root.ino, up.ino);
}

test "QUERY_DIRECTORY survives running out of memory at every allocation" {
    var i: usize = 0;
    while (true) : (i += 1) {
        var f: Fixture = undefined;
        try f.init();
        defer f.deinit();
        _ = try f.create("art.txt", rw, share_all, Disposition.create, 0);
        const d = try f.create("", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
        try f.out.list.ensureTotalCapacityPrecise(testing.allocator, hdr);
        var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
        f.conn.gpa = fa.allocator();
        f.srv.gpa = fa.allocator();
        f.out.gpa = fa.allocator();
        var names: std.ArrayList([]u8) = .empty;
        defer freeNames(&names);
        // The names are read with the test's own allocator, after dispatch.
        const s = f.list(d.fid, 0, "*", &names);
        f.conn.gpa = testing.allocator;
        f.srv.gpa = testing.allocator;
        f.out.gpa = testing.allocator;
        if (!fa.has_induced_failure) {
            try testing.expectEqual(Status.success, try s);
            break;
        }
        try testing.expectEqual(Status.insufficient_resources, try s);
    }
}

/// Whether tests run as root, which the host's permission checks don't
/// stop.
fn runningAsRoot() bool {
    return std.c.geteuid() == 0;
}

test "a CREATE with delete-on-close that fails deletes nothing" {
    var i: usize = 0;
    while (true) : (i += 1) {
        var f: Fixture = undefined;
        try f.init();
        defer f.deinit();
        try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "keep.txt", .data = "hal" });
        try f.out.list.ensureTotalCapacityPrecise(testing.allocator, hdr);
        var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
        f.conn.gpa = fa.allocator();
        f.srv.gpa = fa.allocator();
        f.out.gpa = fa.allocator();
        const c = try f.create("keep.txt", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.delete_on_close);
        f.conn.gpa = testing.allocator;
        f.srv.gpa = testing.allocator;
        f.out.gpa = testing.allocator;
        if (!fa.has_induced_failure) {
            try testing.expectEqual(Status.success, c.status);
            try testing.expectEqual(Status.success, try f.close(c.fid));
            try testing.expect(!f.exists("keep.txt"));
            break;
        }
        try testing.expectEqual(Status.insufficient_resources, c.status);
        try testing.expect(f.exists("keep.txt"));
    }
}

test "a CREATE that makes a file or directory and then fails leaves nothing" {
    for ([_]u32{ 0, CreateOptions.directory_file }) |opts| {
        var i: usize = 0;
        while (true) : (i += 1) {
            var f: Fixture = undefined;
            try f.init();
            defer f.deinit();
            try f.out.list.ensureTotalCapacityPrecise(testing.allocator, hdr);
            var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
            f.conn.gpa = fa.allocator();
            f.srv.gpa = fa.allocator();
            f.out.gpa = fa.allocator();
            const c = try f.create("perihelion", Access.read_data, share_all, Disposition.create, opts);
            f.conn.gpa = testing.allocator;
            f.srv.gpa = testing.allocator;
            f.out.gpa = testing.allocator;
            if (!fa.has_induced_failure) {
                try testing.expectEqual(Status.success, c.status);
                try testing.expect(f.exists("perihelion"));
                break;
            }
            try testing.expectEqual(Status.insufficient_resources, c.status);
            try testing.expect(!try f.hasEntry("perihelion"));
        }
    }
}

test "running out of memory as a delete-on-close handle closes keeps the delete" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("skynet", Access.read_data | Access.delete, share_all, Disposition.create, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, a.status);
    const b = try f.create("skynet", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, b.status);
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    f.conn.gpa = fa.allocator();
    f.srv.gpa = fa.allocator();
    const s = f.close(a.fid);
    f.conn.gpa = testing.allocator;
    f.srv.gpa = testing.allocator;
    try testing.expectEqual(Status.success, try s);
    try testing.expectEqual(Status.delete_pending, (try f.create("skynet", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.success, try f.close(b.fid));
    try testing.expect(!f.exists("skynet"));
}

test "a replacing rename checks the target under the lock it renames in" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const a = try f.create("a.txt", rw | Access.delete, share_all, Disposition.create, 0);
    const o = f.conn.opens.map.get(a.fid.volatile_).?;
    // The target is resolved while nothing is there...
    const res = try vfs.resolve(gpa, f.tree.root, "b.txt");
    defer res.deinit(gpa);
    const old_path = try gpa.dupeSentinel(u8, o.namePath(), 0);
    defer gpa.free(old_path);
    const target = (try renameTarget(gpa, o, res, "b.txt", old_path, true)).ok.?;
    defer gpa.free(target.path);
    // ...then another client opens a file there before the rename.
    const b = try f.create("b.txt", rw, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.write(b.fid, 0, "art"));
    var moved: std.ArrayList(u64) = .empty;
    defer moved.deinit(gpa);
    try testing.expectEqual(@as(?u32, Status.access_denied), try moveFile(&f.ctx, o, old_path, f.srv.renames, target, "b.txt", &moved));
    try testing.expect(f.exists("a.txt"));
    try testing.expectEqual(Status.success, try f.read(b.fid, 0, 10));
    try testing.expectEqualStrings("art", f.body()[16..]);
}

test "an open finds what was planned for, not a FIFO swapped in since" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "x", .data = "art" });
    const res = try vfs.resolve(gpa, f.tree.root, "x");
    defer res.deinit(gpa);
    const req: CreateRequest = .{ .desired = Access.read_attributes, .attrs = 0, .share = share_all, .disp = Disposition.open, .opts = 0 };
    const p = (plan(req, res.info)).ok;
    // Swapped for a FIFO after the walk; an open for attributes alone,
    // which takes no descriptor when the host refuses one, still sees it.
    try f.tmp.dir.deleteFile(testing.io, "x");
    const posix = struct {
        extern "c" fn mkfifo(path: [*:0]const u8, mode: std.c.mode_t) c_int;
    };
    try testing.expectEqual(@as(c_int, 0), posix.mkfifo(res.path, 0o600));
    const o = try newOpen(&f.ctx, .file, "x", res.path, Access.read_attributes, req);
    defer discardOpen(gpa, o);
    const got = try attachFile(&f.ctx, o, &res, p);
    try testing.expectEqual(Status.access_denied, got.fail);
}

test "a rename whose target's directory moved after its walk walks again" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const d = try f.create("d", Access.read_data | Access.delete, share_all, Disposition.create, CreateOptions.directory_file);
    const x = try f.create("x", rw | Access.delete, share_all, Disposition.create, 0);
    const o = f.conn.opens.map.get(x.fid.volatile_).?;
    // The target is walked to in `d`...
    const gen = f.srv.renames;
    const res = try vfs.resolve(gpa, f.tree.root, "d/x");
    defer res.deinit(gpa);
    const old_path = try gpa.dupeSentinel(u8, o.namePath(), 0);
    defer gpa.free(old_path);
    const target = (try renameTarget(gpa, o, res, "d/x", old_path, false)).ok.?;
    defer gpa.free(target.path);
    // ...then another client renames `d`, and makes another `d`.
    try testing.expectEqual(Status.success, try f.rename(d.fid, "e", false));
    const d2 = try f.create("d", Access.read_data, share_all, Disposition.create, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, try f.close(d2.fid));
    var moved: std.ArrayList(u64) = .empty;
    defer moved.deinit(gpa);
    try testing.expectError(error.Stale, moveFile(&f.ctx, o, old_path, gen, target, "d/x", &moved));
    try testing.expect(f.exists("x"));
    // Renamed in full, it walks again: the file is where its name says.
    try testing.expectEqual(Status.success, try f.rename(x.fid, "d\\x", false));
    try testing.expect(f.exists("d/x"));
    try testing.expect(!f.exists("e/x"));
    try f.expectName(x.fid, "d\\x");
    // A file's rename moves no directory, so it sends no one to walk again.
    const before = f.srv.renames;
    try testing.expectEqual(Status.success, try f.rename(x.fid, "d\\y", false));
    try testing.expectEqual(before, f.srv.renames);
}

test "a root replaced after TREE_CONNECT doesn't change what `..` of the root shows" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.tmp.dir.createDir(testing.io, "share", .default_dir);
    var t = try f.subtree(4, "share", false);
    defer testing.allocator.free(t.root);
    f.ctx.tree = &t;
    defer f.ctx.tree = &f.tree;
    // The root, reached through a link in it.
    try f.tmp.dir.symLink(testing.io, ".", "share/lnk", .{ .is_directory = true });
    const d = try f.create("lnk", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, d.status);
    const o = f.conn.opens.map.get(d.fid.volatile_).?;
    // Then the share's path names another directory.
    try f.tmp.dir.rename("share", f.tmp.dir, "old", testing.io);
    try f.tmp.dir.createDir(testing.io, "share", .default_dir);
    const self = try vfs.statFd(o.fd);
    const up = (try entryInfo(&f.ctx, o, "..")).?;
    try testing.expectEqual(self.ino, up.ino);
    try testing.expectEqual(Status.success, try f.close(d.fid));
}

test "a replaced target that changed between its judging and the lock is refused" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const path = try std.fmt.allocPrintSentinel(gpa, "{s}/b.txt", .{f.tree.root}, 0);
    defer gpa.free(path);
    const to = try vfs.entryOf(path);
    defer to.close();
    // Judged while nothing is there, then a local user puts a file there.
    const r = (try Replaced.judge(gpa, &f.tree, to, path)).ok;
    try testing.expectEqual(@as(?u32, null), r.refusal(&f.srv, to));
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "b.txt", .data = "art" });
    try testing.expectEqual(@as(?u32, Status.access_denied), r.refusal(&f.srv, to));
    // Judged again, it may go.
    const again = (try Replaced.judge(gpa, &f.tree, to, path)).ok;
    try testing.expectEqual(@as(?u32, null), again.refusal(&f.srv, to));
}

test "a case-only rename replaces nothing beside it" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    const a = try f.create("a.txt", rw | Access.delete, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.write(a.fid, 0, "hal"));
    // A name like the temporary one, which once followed the file ID.
    const planted = try std.fmt.allocPrint(gpa, ".zsmbd-rename-{x}", .{a.fid.volatile_});
    defer gpa.free(planted);
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = planted, .data = "skynet" });
    try testing.expectEqual(Status.success, try f.rename(a.fid, "A.TXT", false));
    try f.expectName(a.fid, "A.TXT");
    const p = try f.create(planted, Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, p.status);
    try testing.expectEqual(Status.success, try f.read(p.fid, 0, 10));
    try testing.expectEqualStrings("skynet", f.body()[16..]);
    try testing.expectEqual(Status.success, try f.read(a.fid, 0, 10));
    try testing.expectEqualStrings("hal", f.body()[16..]);
}

test "MAXIMUM_ALLOWED and MxAc on a read-only file keep DELETE" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "ro.txt", .data = "hal" });
    try f.chmod("ro.txt", 0o444);
    const gpa = testing.allocator;
    var b = Buf.init(gpa);
    defer b.deinit();
    const name = "ro.txt";
    try b.u16_(57);
    try b.zeros(22);
    try b.u32_(Access.maximum_allowed);
    try b.u32_(0);
    try b.u32_(share_all);
    try b.u32_(Disposition.open);
    try b.u32_(0);
    try b.u16_(hdr + 56);
    try b.u16_(@intCast(wire.utf16Len(name)));
    try b.u32_(hdr + 72); // CreateContextsOffset
    try b.u32_(24);
    _ = try b.utf16(name);
    while (b.len() < 72) try b.u8_(0);
    try b.u32_(0); // Next
    try b.u16_(16); // NameOffset
    try b.u16_(4);
    try b.u16_(0);
    try b.u16_(0); // DataOffset
    try b.u32_(0);
    try b.bytes("MxAc");
    try b.zeros(4);
    try testing.expectEqual(Status.success, try f.call(.create, b.items()));
    const fid = FileId.get(f.body(), 64);
    const c = f.body()[wire.get32(f.body(), 80) - hdr ..];
    try testing.expectEqualStrings("MxAc", c[16..20]);
    const mxac = wire.get32(c[wire.get16(c, 10)..], 4);
    try testing.expect(mxac & Access.delete != 0);
    try testing.expect(mxac & write_rights == 0);
    try testing.expectEqual(Status.success, try f.queryInfo(fid, proto.InfoType.file, FileInfo.access, 4));
    const granted = wire.get32(f.body(), 8);
    try testing.expectEqual(mxac, granted);
    // MAXIMUM_ALLOWED with an explicit write is still refused.
    try testing.expectEqual(Status.access_denied, (try f.create("ro.txt", Access.maximum_allowed | Access.write_data, share_all, Disposition.open, 0)).status);
}

test "an attribute-only OVERWRITE the host refuses is ACCESS_DENIED" {
    if (runningAsRoot()) return error.SkipZigTest;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "art.txt", .data = "hal" });
    // Not read-only to SMB (a write bit), but the owner may neither read nor write.
    try f.chmod("art.txt", 0o020);
    defer f.chmod("art.txt", 0o644) catch {};
    try testing.expectEqual(Status.access_denied, (try f.create("art.txt", Access.read_attributes, share_all, Disposition.overwrite, 0)).status);
}

test "an OVERWRITE in CREATE notifies the directory on close" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "art.txt", .data = "hal" });
    try f.watchRoot();
    defer {
        _ = f.srv.conns.pop();
        for (f.conn.notifies.items) |x| gpa.free(x.dir_path);
        f.conn.notifies.clearRetainingCapacity();
    }
    const c = try f.create("art.txt", rw, share_all, Disposition.overwrite, 0);
    try testing.expectEqual(Status.success, c.status);
    try testing.expect(f.conn.notifies.items[0].done == null);
    try testing.expectEqual(Status.success, try f.close(c.fid));
    try testing.expect(f.conn.notifies.items[0].done != null);
}

test "DELETE needs no host descriptor" {
    if (runningAsRoot()) return error.SkipZigTest;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "art.txt", .data = "hal" });
    // Writable to SMB, but the host won't open it.
    try f.chmod("art.txt", 0o200);
    const d = try f.create("art.txt", Access.delete, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, d.status);
    try testing.expectEqual(Status.success, try f.setInfo(d.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(d.fid));
    try testing.expect(!f.exists("art.txt"));

    // A directory the host won't list can't be checked for emptiness.
    try f.tmp.dir.createDir(testing.io, "dir", .default_dir);
    try f.chmod("dir", 0o300);
    defer f.chmod("dir", 0o755) catch {};
    const e = try f.create("dir", Access.delete, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, e.status);
    try testing.expectEqual(Status.access_denied, try f.setInfo(e.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(e.fid));
}

test "lock ranges past 2^64 - 1 are invalid" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("locked", rw, share_all, Disposition.create, 0);
    const ex = proto.LockFlags.exclusive | proto.LockFlags.fail_immediately;
    const max = std.math.maxInt(u64);
    try testing.expectEqual(Status.invalid_lock_range, try f.lockRange(a.fid, max, 2, ex));
    try testing.expectEqual(Status.invalid_lock_range, try f.lockRange(a.fid, 2, max, proto.LockFlags.shared));
    try testing.expectEqual(Status.invalid_lock_range, try f.lockRange(a.fid, max, 2, proto.LockFlags.unlock));
    // The last byte, and an empty range anywhere, are fine.
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, max, 1, ex));
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, max, 0, ex));
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, max, 1, proto.LockFlags.unlock));
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, 1, max, proto.LockFlags.shared | proto.LockFlags.fail_immediately));
}

test "a lock on the last byte conflicts" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const a = try f.create("locked", rw, share_all, Disposition.create, 0);
    const b = try f.create("locked", rw, share_all, Disposition.open, 0);
    const ex = proto.LockFlags.exclusive | proto.LockFlags.fail_immediately;
    const max = std.math.maxInt(u64);
    try testing.expectEqual(Status.success, try f.lockRange(a.fid, max, 1, ex));
    try testing.expectEqual(Status.lock_not_granted, try f.lockRange(b.fid, max, 1, ex));
    try testing.expectEqual(Status.lock_not_granted, try f.lockRange(b.fid, max - 1, 2, ex));
    try testing.expectEqual(Status.lock_not_granted, try f.lockRange(b.fid, 1, max, ex));
    // The bytes before it are free.
    try testing.expectEqual(Status.success, try f.lockRange(b.fid, 0, max, proto.LockFlags.shared | proto.LockFlags.fail_immediately));
}

test "a delete through a link to a read-only file removes the link, asked either way" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const io = testing.io;
    try f.tmp.dir.writeFile(io, .{ .sub_path = "ro", .data = "ro" });
    try f.chmod("ro", 0o444);
    try f.tmp.dir.symLink(io, "ro", "L", .{});
    try f.tmp.dir.symLink(io, "ro", "M", .{});
    const a = try f.create("L", Access.delete, share_all, Disposition.open, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, a.status);
    try testing.expectEqual(Status.success, try f.close(a.fid));
    const b = try f.create("M", Access.delete, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, b.status);
    try testing.expectEqual(Status.success, try f.setInfo(b.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(b.fid));
    try testing.expect(!try f.hasEntry("L"));
    try testing.expect(!try f.hasEntry("M"));
    try testing.expect(f.exists("ro"));
    // Without a link, the attribute still refuses it.
    try testing.expectEqual(Status.cannot_delete, (try f.create("ro", Access.delete, share_all, Disposition.open, CreateOptions.delete_on_close)).status);
}

test "attribute changes without a descriptor refuse a name that now holds another file" {
    // Root opens any file, so every open has a descriptor.
    if (std.c.geteuid() == 0) return error.SkipZigTest;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const io = testing.io;
    // A file the server can't read: its open has no descriptor.
    try f.tmp.dir.writeFile(io, .{ .sub_path = "a", .data = "a" });
    try f.chmod("a", 0o200);
    const o = try f.create("a", Access.write_attributes, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, o.status);
    var basic: [40]u8 = @splat(0);
    wire.put64(&basic, 16, proto.nt_epoch_delta + 10_000_000);
    try testing.expectEqual(Status.success, try f.setInfo(o.fid, FileInfo.basic, &basic));
    // Then another file is renamed over the name.
    try f.tmp.dir.writeFile(io, .{ .sub_path = "b", .data = "b" });
    try f.tmp.dir.rename("b", f.tmp.dir, "a", io);
    try testing.expectEqual(Status.access_denied, try f.setInfo(o.fid, FileInfo.basic, &basic));
    var ro: [40]u8 = @splat(0);
    wire.put32(&ro, 32, proto.Attr.readonly);
    try testing.expectEqual(Status.access_denied, try f.setInfo(o.fid, FileInfo.basic, &ro));
    const after = try f.tmp.dir.statFile(io, "a", .{});
    try testing.expect(after.permissions.toMode() & 0o222 != 0);
    try testing.expect(after.mtime.toSeconds() != 1);
    _ = try f.close(o.fid);
}

test "FileDispositionInformationEx may ignore the read-only attribute" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "ro", .data = "ro" });
    try f.chmod("ro", 0o444);
    const d = try f.create("ro", Access.delete, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, d.status);
    var flags: [4]u8 = undefined;
    std.mem.writeInt(u32, &flags, proto.DispositionFlags.delete, .little);
    try testing.expectEqual(Status.cannot_delete, try f.setInfo(d.fid, FileInfo.disposition_ex, &flags));
    try testing.expectEqual(Status.cannot_delete, try f.setInfo(d.fid, FileInfo.disposition, &.{1}));
    std.mem.writeInt(u32, &flags, proto.DispositionFlags.delete | proto.DispositionFlags.ignore_readonly_attribute, .little);
    try testing.expectEqual(Status.success, try f.setInfo(d.fid, FileInfo.disposition_ex, &flags));
    try testing.expectEqual(Status.success, try f.close(d.fid));
    try testing.expect(!f.exists("ro"));
}

test "a directory holding a handed-over pending delete can't be renamed" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const io = testing.io;
    try f.tmp.dir.createDir(io, "d", .default_dir);
    try f.tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "f" });
    try f.tmp.dir.symLink(io, "../f", "d/L", .{});
    // The delete through d\L outlives its handle, on the file f's handle
    // keeps open.
    const o1 = try f.create("d\\L", Access.read_data | Access.delete, share_all, Disposition.open, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, o1.status);
    const o2 = try f.create("f", Access.read_data, share_all, Disposition.open, 0);
    try testing.expectEqual(Status.success, o2.status);
    try testing.expectEqual(Status.success, try f.close(o1.fid));
    const dh = try f.create("d", Access.delete | Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, dh.status);
    try testing.expectEqual(Status.access_denied, try f.rename(dh.fid, "e", false));
    try testing.expectEqual(Status.success, try f.close(dh.fid));
    try testing.expectEqual(Status.success, try f.close(o2.fid));
    try testing.expect(!try f.hasEntry("d/L"));
    try testing.expect(f.exists("f"));
}

test "a pending delete unlinks under the server lock, walked to before it" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    removed_unlocked = 0;
    removals_walked_locked = 0;
    try f.tmp.dir.createDir(testing.io, "d", .default_dir);
    const c = try f.create("d\\doomed.txt", rw | Access.delete, share_all, Disposition.create, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, try f.close(c.fid));
    try testing.expect(!f.exists("d/doomed.txt"));
    const a = try f.create("doomed.txt", rw | Access.delete, share_all, Disposition.create, CreateOptions.delete_on_close);
    try testing.expectEqual(Status.success, try f.close(a.fid));
    const b = try f.create("doomed.txt", rw | Access.delete, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, try f.setInfo(b.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(b.fid));
    try testing.expect(!f.exists("doomed.txt"));
    try testing.expectEqual(@as(usize, 0), removed_unlocked);
    try testing.expectEqual(@as(usize, 0), removals_walked_locked);
}

test "a case-only rename whose second step fails puts the name back" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const gpa = testing.allocator;
    try f.tmp.dir.writeFile(testing.io, .{ .sub_path = "Hal.txt", .data = "hal" });
    const old = try std.fmt.allocPrintSentinel(gpa, "{s}/Hal.txt", .{f.tree.root}, 0);
    defer gpa.free(old);
    const new = try std.fmt.allocPrintSentinel(gpa, "{s}/HAL.txt", .{f.tree.root}, 0);
    defer gpa.free(new);
    const Failing = struct {
        var calls: usize = 0;
        /// `vfs.renameNewEntry`, failing its second call: the step from
        /// the temporary name to the new one.
        fn renameNew(a: vfs.Entry, b: vfs.Entry) vfs.Error!void {
            calls += 1;
            if (calls == 2) return error.Io;
            return vfs.renameNewEntry(a, b);
        }
    };
    const from = try vfs.entryOf(old);
    defer from.close();
    const to = try vfs.entryOf(new);
    defer to.close();
    try testing.expectError(error.Io, renameCase(testing.io, from, to, Failing.renameNew));
    try testing.expectEqual(@as(usize, 3), Failing.calls);
    // Only the old name is there, spelled as it was, and holds the file.
    const fd = try vfs.openDir(f.tree.root);
    defer vfs.closeFd(fd);
    const names = try vfs.listDir(gpa, fd);
    defer vfs.freeList(gpa, names);
    try testing.expectEqual(@as(usize, 1), names.len);
    try testing.expectEqualStrings("Hal.txt", names[0]);
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("hal", try f.tmp.dir.readFile(testing.io, "Hal.txt", &buf));
}

test "a directory swapped for a symlink out of the share redirects no handle" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const io = testing.io;
    var out = testing.tmpDir(.{});
    defer out.cleanup();
    try out.dir.writeFile(io, .{ .sub_path = "f.txt", .data = "secret" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const out_path = buf[0..try out.dir.realPath(io, &buf)];

    try f.tmp.dir.createDir(io, "a", .default_dir);
    try f.tmp.dir.createDir(io, "a/sub", .default_dir);
    const h = try f.create("a\\f.txt", rw | Access.delete, share_all, Disposition.create, 0);
    try testing.expectEqual(Status.success, h.status);
    const d = try f.create("a\\sub", Access.read_data, share_all, Disposition.open, CreateOptions.directory_file);
    try testing.expectEqual(Status.success, d.status);
    // A local user swaps a for a symlink to a directory outside the share
    // holding a file of the same name.
    try f.tmp.dir.rename("a", f.tmp.dir, "a.old", io);
    try f.tmp.dir.symLink(io, out_path, "a", .{ .is_directory = true });

    // Renaming the handle moves nothing outside, from or to.
    try testing.expect(try f.rename(h.fid, "g.txt", false) != Status.success);
    try testing.expect(try f.rename(h.fid, "a\\g.txt", false) != Status.success);
    try testing.expect(!f.exists("g.txt"));
    // A new open through it is refused.
    try testing.expectEqual(Status.access_denied, (try f.create("a\\f.txt", Access.read_data, share_all, Disposition.open, 0)).status);
    try testing.expectEqual(Status.access_denied, (try f.create("a\\new.txt", rw, share_all, Disposition.create, 0)).status);
    // Listing the directory opened before shows no parent from outside.
    var names: std.ArrayList([]u8) = .empty;
    defer freeNames(&names);
    try testing.expectEqual(Status.success, try f.list(d.fid, 0, "*", &names));
    for (names.items) |n| try testing.expect(!std.mem.eql(u8, n, ".."));
    try testing.expectEqual(Status.success, try f.close(d.fid));
    // Its delete, on the last close, deletes nothing outside.
    try testing.expectEqual(Status.success, try f.setInfo(h.fid, FileInfo.disposition, &.{1}));
    try testing.expectEqual(Status.success, try f.close(h.fid));

    var got: [16]u8 = undefined;
    try testing.expectEqualStrings("secret", try out.dir.readFile(io, "f.txt", &got));
    out.dir.access(io, "g.txt", .{}) catch |e| {
        try testing.expectEqual(error.FileNotFound, e);
        return;
    };
    return error.TestUnexpectedResult;
}
