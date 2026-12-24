//! Leases (MS-SMB2 3.3.5.9.8, 3.3.5.9.11) and their breaks (3.3.4.7): a
//! file's read lease, broken when another connection changes the file.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const LS = proto.LeaseState;
const LF = proto.LockFlags;

pub const tests = [_]h.Test{
    .{ .name = "lease.read", .spec = "MS-SMB2 3.3.5.9.11", .run = read },
    .{ .name = "lease.read-only", .spec = "MS-SMB2 3.3.5.9.11; docs/reference.md, Protocol, Leases", .run = readOnly },
    .{ .name = "lease.v1", .spec = "MS-SMB2 3.3.5.9.8", .run = v1 },
    .{ .name = "lease.needs-oplock-level", .spec = "MS-SMB2 3.3.5.9.8", .run = needsOplockLevel },
    .{ .name = "lease.no-directory", .spec = "MS-SMB2 3.3.5.9.11; docs/reference.md, Protocol, Leases", .run = noDirectory },
    .{ .name = "lease.break-on-write", .spec = "MS-SMB2 3.3.4.7; MS-FSA 2.1.4.12", .run = breakOnWrite },
    .{ .name = "lease.break-on-lock", .spec = "MS-SMB2 3.3.4.7; MS-FSA 2.1.4.12", .run = breakOnLock },
    .{ .name = "lease.break-on-end-of-file", .spec = "MS-SMB2 3.3.4.7; MS-FSA 2.1.4.12", .run = breakOnEndOfFile },
    .{ .name = "lease.break-on-overwrite", .spec = "MS-SMB2 3.3.4.7; MS-FSA 2.1.4.12", .run = breakOnOverwrite },
};

const key: [16]u8 = @splat(0xA1);

/// A scratch directory on a connection that offers leasing.
fn leasing(t: *T) !h.Share {
    return t.scratchWith(.{ .capabilities = proto.Cap.leasing });
}

/// CREATE of `name` asking for `req`; the handle and the lease granted.
fn openLeased(sh: h.Share, name: []const u8, o: cl.OpenOptions) !struct { fid: cl.FileId, lease: cl.Lease } {
    const r = try sh.createRaw(name, o);
    defer r.deinit();
    try sh.t.expectStatus(St.success, r.status());
    const c = cl.Created.parse(r) orelse return sh.t.fail("CREATE response is {d} bytes", .{r.body().len});
    const l = cl.Lease.parse(r) orelse return sh.t.fail("malformed create contexts", .{});
    return .{ .fid = c.fid, .lease = l };
}

/// A read lease (RWH asked) is granted on a file, under its key.
fn read(t: *T) !void {
    const sh = try leasing(t);
    const o = try openLeased(sh, "f", .{ .disposition = D.create, .lease = .{ .key = key, .state = LS.read_caching | LS.handle_caching | LS.write_caching } });
    try t.expectEq(proto.OplockLevel.lease, o.lease.oplock, "OplockLevel");
    const state = o.lease.state orelse return t.fail("no lease context", .{});
    try t.expect(state & LS.read_caching != 0, "lease state 0x{x} lacks READ_CACHING", .{state});
    try t.expect(std.mem.eql(u8, &key, &o.lease.key), "lease key differs", .{});
    try t.expect(o.lease.epoch != null, "a V2 request answered without V2", .{});
    try sh.close(o.fid);
}

/// zsmbd grants READ_CACHING alone, of RWH, epoch the request's plus one.
fn readOnly(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try leasing(t);
    const o = try openLeased(sh, "f", .{ .disposition = D.create, .lease = .{ .key = key, .state = LS.read_caching | LS.handle_caching | LS.write_caching, .epoch = 3 } });
    try t.expectEq(@as(?u32, LS.read_caching), o.lease.state, "lease state");
    try t.expectEq(@as(?u16, 4), o.lease.epoch, "epoch");
    try sh.close(o.fid);
}

/// A V1 context is answered with a V1 context.
fn v1(t: *T) !void {
    const sh = try leasing(t);
    const o = try openLeased(sh, "f", .{ .disposition = D.create, .lease = .{ .key = key, .v2 = false } });
    try t.expectEq(@as(?u32, LS.read_caching), o.lease.state, "lease state");
    try t.expectEq(@as(?u16, null), o.lease.epoch, "V2's epoch");
    try sh.close(o.fid);
}

/// Without OplockLevel LEASE, the context is ignored.
fn needsOplockLevel(t: *T) !void {
    const sh = try leasing(t);
    try sh.put("f", "x");
    const o = try openLeased(sh, "f", .{ .disposition = D.open, .lease = .{ .key = key, .oplock_level = proto.OplockLevel.none } });
    try t.expectEq(proto.OplockLevel.none, o.lease.oplock, "OplockLevel");
    try t.expectEq(@as(?u32, null), o.lease.state, "lease state");
    try sh.close(o.fid);
}

/// No directory leasing.
fn noDirectory(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try leasing(t);
    const o = try openLeased(sh, "d", .{ .disposition = D.create, .options = proto.CreateOptions.directory_file, .lease = .{ .key = key } });
    try t.expectEq(proto.OplockLevel.none, o.lease.oplock, "OplockLevel");
    try t.expectEq(@as(?u32, null), o.lease.state, "lease state");
    try sh.close(o.fid);
}

const Change = enum { write, lock, end_of_file, overwrite };

/// Another connection's `change` to a leased file breaks the read lease
/// to none, with no acknowledgment due, and goes on at once.
fn breaksOn(t: *T, change: Change) !void {
    const sh = try leasing(t);
    try sh.put("f", "one");
    const held = try openLeased(sh, "f", .{ .disposition = D.open, .lease = .{ .key = key } });
    try t.expectEq(@as(?u32, LS.read_caching), held.lease.state, "lease state");

    const other = try t.session();
    const tc = try other.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const r = try other.create(tc.treeId(), try sh.path("f"), .{ .disposition = if (change == .overwrite) D.overwrite_if else D.open });
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    const fid = cl.Created.parse(r).?.fid;
    const done = switch (change) {
        .write => try other.write(tc.treeId(), fid, 0, "two", .{}),
        .lock => try other.lock(tc.treeId(), fid, &.{.{ .off = 0, .len = 1, .flags = LF.shared | LF.fail_immediately }}),
        .end_of_file => try other.setInfo(tc.treeId(), fid, proto.FileInfo.end_of_file, &@as([8]u8, @splat(0))),
        .overwrite => null,
    };
    if (done) |d| {
        defer d.deinit();
        try t.expectStatus(St.success, d.status());
    }

    const b = try sh.c.leaseBreak();
    defer b.deinit();
    try t.expectEq(@as(u64, 0), b.sessionId(), "SessionId");
    const body = b.at(64, 44) orelse return t.fail("Lease Break Notification is {d} bytes", .{b.raw.len});
    try t.expectEq(@as(u16, 44), cl.get16(body, 0), "StructureSize");
    try t.expectEq(@as(u32, 0), cl.get32(body, 4), "Flags (no acknowledgment from READ_CACHING)");
    try t.expect(std.mem.eql(u8, &key, body[8..24]), "lease key differs", .{});
    try t.expectEq(LS.read_caching, cl.get32(body, 24), "CurrentLeaseState");
    try t.expectEq(@as(u32, 0), cl.get32(body, 28), "NewLeaseState");
    const c = try other.close(tc.treeId(), fid, false);
    c.deinit();
    try sh.close(held.fid);
}

fn breakOnWrite(t: *T) !void {
    return breaksOn(t, .write);
}
fn breakOnLock(t: *T) !void {
    return breaksOn(t, .lock);
}
fn breakOnEndOfFile(t: *T) !void {
    return breaksOn(t, .end_of_file);
}
fn breakOnOverwrite(t: *T) !void {
    return breaksOn(t, .overwrite);
}
