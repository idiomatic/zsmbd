//! LOCK (MS-SMB2 3.3.5.14) and how byte-range locks bind READ and WRITE.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Access = proto.Access;
const LF = proto.LockFlags;

pub const tests = [_]h.Test{
    .{ .name = "lock.exclusive", .spec = "MS-SMB2 3.3.5.14.2", .run = exclusive },
    .{ .name = "lock.shared", .spec = "MS-SMB2 3.3.5.14.2", .run = shared },
    .{ .name = "lock.unlock", .spec = "MS-SMB2 3.3.5.14.1", .run = unlock },
    .{ .name = "lock.unlock-mismatch", .spec = "MS-SMB2 3.3.5.14.1", .run = unlockMismatch },
    .{ .name = "lock.same-open-overlap", .spec = "MS-SMB2 3.3.5.14.2", .run = sameOpenOverlap },
    .{ .name = "lock.adjacent", .spec = "MS-SMB2 3.3.5.14.2", .run = adjacent },
    .{ .name = "lock.several-all-or-nothing", .spec = "MS-SMB2 3.3.5.14.2", .run = severalAllOrNothing },
    .{ .name = "lock.several-need-fail-immediately", .spec = "MS-SMB2 3.3.5.14.2", .run = severalNeedFailImmediately },
    .{ .name = "lock.zero-count", .spec = "MS-SMB2 3.3.5.14", .run = zeroCount },
    .{ .name = "lock.bad-flags", .spec = "MS-SMB2 3.3.5.14.2", .run = badFlags },
    .{ .name = "lock.beyond-eof", .spec = "MS-SMB2 3.3.5.14.2", .run = beyondEof },
    .{ .name = "lock.close-releases", .spec = "MS-SMB2 3.3.5.10", .run = closeReleases },
    .{ .name = "lock.other-connection", .spec = "MS-SMB2 3.3.5.14.2", .run = otherConnection },
    .{ .name = "lock.logoff-releases", .spec = "MS-SMB2 3.3.5.6", .run = logoffReleases },
    .{ .name = "lock.blocking-refused", .spec = "MS-SMB2 3.3.5.14.2; docs/reference.md, Protocol, Locks", .run = blockingRefused },
    .{ .name = "lock.directory", .spec = "MS-SMB2 3.3.5.14", .run = directory },
    .{ .name = "lock.closed-handle", .spec = "MS-SMB2 3.3.5.14", .run = closedHandle },
};

const ex_now = LF.exclusive | LF.fail_immediately;
const sh_now = LF.shared | LF.fail_immediately;

fn lockStatus(sh: h.Share, fid: cl.FileId, locks: []const cl.LockElement) !u32 {
    const r = try sh.c.lock(sh.tree, fid, locks);
    defer r.deinit();
    return r.status();
}

fn expectLock(sh: h.Share, want: u32, fid: cl.FileId, locks: []const cl.LockElement) !void {
    try sh.t.expectStatus(want, try lockStatus(sh, fid, locks));
}

fn readStatus(sh: h.Share, fid: cl.FileId, off: u64, len: u32) !u32 {
    const r = try sh.c.read(sh.tree, fid, off, len, .{});
    defer r.deinit();
    return r.status();
}

fn writeStatus(sh: h.Share, fid: cl.FileId, off: u64, data: []const u8) !u32 {
    const r = try sh.c.write(sh.tree, fid, off, data, .{});
    defer r.deinit();
    return r.status();
}

/// A 100-byte file and two handles to it.
fn twoOpens(sh: h.Share) !struct { a: cl.FileId, b: cl.FileId } {
    try sh.put("f", &(@as([100]u8, @splat('x'))));
    return .{
        .a = try sh.open("f", .{ .disposition = D.open }),
        .b = try sh.open("f", .{ .disposition = D.open }),
    };
}

/// An exclusive lock keeps other opens from reading, writing, and locking
/// the range; its owner may do all three.
fn exclusive(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 10, .len = 10, .flags = ex_now }});
    try t.expectStatus(St.file_lock_conflict, try readStatus(sh, o.b, 15, 1));
    try t.expectStatus(St.file_lock_conflict, try writeStatus(sh, o.b, 5, "0123456789"));
    try expectLock(sh, St.lock_not_granted, o.b, &.{.{ .off = 19, .len = 5, .flags = sh_now }});
    // Outside the range, nothing is in the way.
    try t.expectStatus(St.success, try readStatus(sh, o.b, 20, 10));
    try t.expectStatus(St.success, try writeStatus(sh, o.b, 0, "0123456789"));
    // The owner is not bound by its own lock.
    try t.expectStatus(St.success, try readStatus(sh, o.a, 10, 10));
    try t.expectStatus(St.success, try writeStatus(sh, o.a, 10, "abc"));
}

/// Shared locks admit readers and other shared locks, and keep out
/// writers, the owner included.
fn shared(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 50, .flags = sh_now }});
    try expectLock(sh, St.success, o.b, &.{.{ .off = 25, .len = 50, .flags = sh_now }});
    try expectLock(sh, St.lock_not_granted, o.b, &.{.{ .off = 40, .len = 1, .flags = ex_now }});
    try t.expectStatus(St.success, try readStatus(sh, o.b, 0, 50));
    try t.expectStatus(St.file_lock_conflict, try writeStatus(sh, o.b, 10, "x"));
    try t.expectStatus(St.file_lock_conflict, try writeStatus(sh, o.a, 10, "x"));
    try t.expectStatus(St.success, try writeStatus(sh, o.a, 80, "x"));
}

fn unlock(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    const range: cl.LockElement = .{ .off = 0, .len = 10, .flags = ex_now };
    try expectLock(sh, St.success, o.a, &.{range});
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 10, .flags = LF.unlock }});
    try expectLock(sh, St.success, o.b, &.{range});
    try t.expectStatus(St.file_lock_conflict, try readStatus(sh, o.a, 0, 1));
    // FAIL_IMMEDIATELY on an unlock may be ignored (3.3.5.14.1).
    try expectLock(sh, St.success, o.b, &.{.{ .off = 0, .len = 10, .flags = LF.unlock | LF.fail_immediately }});
    try t.expectStatus(St.success, try readStatus(sh, o.a, 0, 1));
}

/// An unlock must name a lock of the same handle exactly.
fn unlockMismatch(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.range_not_locked, o.a, &.{.{ .off = 0, .len = 10, .flags = LF.unlock }});
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    try expectLock(sh, St.range_not_locked, o.a, &.{.{ .off = 0, .len = 5, .flags = LF.unlock }});
    try expectLock(sh, St.range_not_locked, o.b, &.{.{ .off = 0, .len = 10, .flags = LF.unlock }});
    try t.expectStatus(St.file_lock_conflict, try readStatus(sh, o.b, 0, 1));
}

/// An open's own exclusive lock conflicts with its next one.
fn sameOpenOverlap(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    try expectLock(sh, St.lock_not_granted, o.a, &.{.{ .off = 5, .len = 10, .flags = ex_now }});
    try expectLock(sh, St.lock_not_granted, o.a, &.{.{ .off = 5, .len = 1, .flags = sh_now }});
}

/// Ranges that touch without overlapping don't conflict.
fn adjacent(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    try expectLock(sh, St.success, o.b, &.{.{ .off = 10, .len = 10, .flags = ex_now }});
    try t.expectStatus(St.success, try readStatus(sh, o.b, 10, 10));
}

/// When one lock of a request fails, those before it are released.
fn severalAllOrNothing(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.b, &.{.{ .off = 50, .len = 10, .flags = ex_now }});
    try expectLock(sh, St.lock_not_granted, o.a, &.{
        .{ .off = 0, .len = 10, .flags = ex_now },
        .{ .off = 55, .len = 1, .flags = ex_now },
    });
    // The first range is free.
    try expectLock(sh, St.success, o.b, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    // And several that all fit are granted together.
    try expectLock(sh, St.success, o.a, &.{
        .{ .off = 20, .len = 5, .flags = ex_now },
        .{ .off = 30, .len = 5, .flags = sh_now },
    });
    try t.expectStatus(St.file_lock_conflict, try readStatus(sh, o.b, 20, 1));
    try t.expectStatus(St.file_lock_conflict, try writeStatus(sh, o.b, 30, "x"));
}

fn severalNeedFailImmediately(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.invalid_parameter, o.a, &.{
        .{ .off = 0, .len = 10, .flags = LF.exclusive },
        .{ .off = 20, .len = 10, .flags = LF.exclusive },
    });
}

fn zeroCount(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.invalid_parameter, o.a, &.{});
}

fn badFlags(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    for ([_]u32{ 0, LF.fail_immediately, LF.shared | LF.exclusive, LF.unlock | LF.shared, LF.unlock | LF.exclusive }) |flags| {
        const s = try lockStatus(sh, o.a, &.{.{ .off = 0, .len = 10, .flags = flags }});
        if (s != St.invalid_parameter) return t.fail("flags 0x{x}: {s}, want INVALID_PARAMETER", .{ flags, St.name(s) });
    }
    // A lock and an unlock can't share a request.
    try expectLock(sh, St.invalid_parameter, o.a, &.{
        .{ .off = 0, .len = 10, .flags = ex_now },
        .{ .off = 0, .len = 10, .flags = LF.unlock },
    });
    try expectLock(sh, St.success, o.b, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
}

/// Locks may lie past the end of the file.
fn beyondEof(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 1 << 40, .len = 1 << 20, .flags = ex_now }});
    try expectLock(sh, St.lock_not_granted, o.b, &.{.{ .off = (1 << 40) + 5, .len = 1, .flags = sh_now }});
}

fn closeReleases(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    try sh.close(o.a);
    try expectLock(sh, St.success, o.b, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
}

fn otherConnection(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    const other = try t.session();
    const tc = try other.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const r = try other.create(tc.treeId(), try sh.path("f"), .{ .disposition = D.open });
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    const fid = cl.Created.parse(r).?.fid;
    const l = try other.lock(tc.treeId(), fid, &.{.{ .off = 5, .len = 1, .flags = sh_now }});
    defer l.deinit();
    try t.expectStatus(St.lock_not_granted, l.status());
    const rd = try other.read(tc.treeId(), fid, 0, 10, .{});
    defer rd.deinit();
    try t.expectStatus(St.file_lock_conflict, rd.status());
    const c = try other.close(tc.treeId(), fid, false);
    c.deinit();
}

/// A session that logs off takes its locks with it.
fn logoffReleases(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("f", "0123456789");
    const other = try t.session();
    const tc = try other.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const r = try other.create(tc.treeId(), try sh.path("f"), .{ .disposition = D.open });
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    const l = try other.lock(tc.treeId(), cl.Created.parse(r).?.fid, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    defer l.deinit();
    try t.expectStatus(St.success, l.status());
    const lo = try other.logoff();
    lo.deinit();
    const fid = try sh.open("f", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try expectLock(sh, St.success, fid, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
}

/// zsmbd never waits for a lock: a conflict without FAIL_IMMEDIATELY is
/// refused at once.
fn blockingRefused(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try expectLock(sh, St.success, o.a, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
    try expectLock(sh, St.lock_not_granted, o.b, &.{.{ .off = 0, .len = 10, .flags = LF.exclusive }});
}

fn directory(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    const fid = try sh.open("", .{ .access = Access.file_generic_read, .disposition = D.open });
    defer sh.close(fid) catch {};
    try expectLock(sh, St.invalid_parameter, fid, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
}

fn closedHandle(t: *T) !void {
    const sh = try t.scratch();
    const o = try twoOpens(sh);
    try sh.close(o.a);
    try expectLock(sh, St.file_closed, o.a, &.{.{ .off = 0, .len = 10, .flags = ex_now }});
}
