//! Server-side copies through IOCTL FSCTL_SRV_COPYCHUNK and
//! FSCTL_SRV_COPYCHUNK_WRITE (MS-SMB2 3.3.5.15.5, 3.3.5.15.6): resume keys,
//! chunks, access, limits, and the source's session and share.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Access = proto.Access;
const Fsctl = proto.Fsctl;

pub const tests = [_]h.Test{
    .{ .name = "copychunk.resume-key", .spec = "MS-SMB2 3.3.5.15.5", .run = resumeKeyTest },
    .{ .name = "copychunk.chunks", .spec = "MS-SMB2 3.3.5.15.6", .run = chunks },
    .{ .name = "copychunk.write-only-target", .spec = "MS-SMB2 3.3.5.15.6", .run = writeOnlyTarget },
    .{ .name = "copychunk.source-access", .spec = "MS-SMB2 3.3.5.15.6", .run = sourceAccess },
    .{ .name = "copychunk.closed-source", .spec = "MS-SMB2 3.3.5.15.6", .run = closedSource },
    .{ .name = "copychunk.other-session", .spec = "MS-SMB2 3.3.5.15.6", .run = otherSession },
    .{ .name = "copychunk.across-shares", .spec = "MS-SMB2 3.3.5.15.6", .run = acrossShares },
    .{ .name = "copychunk.limits", .spec = "MS-SMB2 3.3.5.15.6.2; docs/reference.md, Resource limits, Requests", .run = limits },
    .{ .name = "copychunk.short-output", .spec = "MS-SMB2 3.3.5.15.6", .run = shortOutput },
};

/// `n` bytes that differ from offset to offset.
fn pattern(t: *T, n: usize) ![]u8 {
    const b = try t.arena.allocator().alloc(u8, n);
    for (b, 0..) |*x, i| x.* = @truncate(i *% 7 +% i / 251);
    return b;
}

/// The resume key of an open, which must be given.
fn resumeKey(t: *T, c: *cl.Client, tree: u32, fid: cl.FileId) ![]const u8 {
    const r = try c.ioctl(tree, fid, Fsctl.srv_request_resume_key, "", 32);
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    const out = cl.ioctlOutput(r) orelse return t.fail("IOCTL output lies outside the response", .{});
    try t.expect(out.len >= 28, "SRV_REQUEST_RESUME_KEY is {d} bytes", .{out.len});
    return t.arena.allocator().dupe(u8, out[0..24]);
}

const Copied = struct {
    status: u32,
    /// SRV_COPYCHUNK_RESPONSE: ChunksWritten, ChunkBytesWritten,
    /// TotalBytesWritten (or the server's limits).
    fields: ?[3]u32,
};

/// A server-side copy of `list` from the open of `key` into `dst`.
fn copy(t: *T, c: *cl.Client, tree: u32, dst: cl.FileId, code: u32, key: []const u8, list: []const cl.Chunk, max_out: u32) !Copied {
    const input = try cl.copyChunkInput(t.gpa, key, list);
    defer t.gpa.free(input);
    const r = try c.ioctl(tree, dst, code, input, max_out);
    defer r.deinit();
    const out = cl.ioctlOutput(r) orelse &.{};
    return .{
        .status = r.status(),
        .fields = if (out.len >= 12) .{ cl.get32(out, 0), cl.get32(out, 4), cl.get32(out, 8) } else null,
    };
}

fn expectFields(t: *T, got: Copied, want: [3]u32) !void {
    const f = got.fields orelse return t.fail("no SRV_COPYCHUNK_RESPONSE", .{});
    try t.expectEq(want[0], f[0], "ChunksWritten");
    try t.expectEq(want[1], f[1], "ChunkBytesWritten");
    try t.expectEq(want[2], f[2], "TotalBytesWritten");
}

fn resumeKeyTest(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const a = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(a) catch {};
    const b = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(b) catch {};
    const ka = try resumeKey(t, sh.c, sh.tree, a);
    const kb = try resumeKey(t, sh.c, sh.tree, b);
    try t.expect(!std.mem.eql(u8, ka, kb), "two opens have the same resume key", .{});
    try t.expect(std.mem.eql(u8, ka, try resumeKey(t, sh.c, sh.tree, a)), "an open's resume key changed", .{});
}

fn chunks(t: *T) !void {
    const sh = try t.scratch();
    const data = try pattern(t, 300);
    try sh.put("a", data);
    const src = try sh.open("a", .{ .access = Access.file_generic_read, .disposition = D.open });
    defer sh.close(src) catch {};
    const key = try resumeKey(t, sh.c, sh.tree, src);
    const dst = try sh.open("b", .{ .disposition = D.create });
    const got = try copy(t, sh.c, sh.tree, dst, Fsctl.srv_copychunk, key, &.{
        .{ .src = 0, .dst = 0, .len = 100 },
        .{ .src = 100, .dst = 200, .len = 200 },
    }, 12);
    try sh.close(dst);
    try t.expectStatus(St.success, got.status);
    try expectFields(t, got, .{ 2, 0, 300 });
    const b = try sh.get("b");
    try t.expectEq(@as(usize, 400), b.len, "target size");
    try t.expect(std.mem.eql(u8, data[0..100], b[0..100]), "the first chunk differs", .{});
    try t.expect(std.mem.allEqual(u8, b[100..200], 0), "the gap between chunks is not zero", .{});
    try t.expect(std.mem.eql(u8, data[100..300], b[200..400]), "the second chunk differs", .{});
}

/// FSCTL_SRV_COPYCHUNK_WRITE needs only write access to the target;
/// FSCTL_SRV_COPYCHUNK also needs read access.
fn writeOnlyTarget(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const src = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(src) catch {};
    const key = try resumeKey(t, sh.c, sh.tree, src);
    const dst = try sh.open("b", .{ .access = Access.write_data, .disposition = D.create });
    defer sh.close(dst) catch {};
    const one: []const cl.Chunk = &.{.{ .src = 0, .dst = 0, .len = 4 }};
    try t.expectStatus(St.access_denied, (try copy(t, sh.c, sh.tree, dst, Fsctl.srv_copychunk, key, one, 12)).status);
    const got = try copy(t, sh.c, sh.tree, dst, Fsctl.srv_copychunk_write, key, one, 12);
    try t.expectStatus(St.success, got.status);
    try expectFields(t, got, .{ 1, 0, 4 });
}

fn sourceAccess(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const src = try sh.open("a", .{ .access = Access.read_attributes, .disposition = D.open });
    defer sh.close(src) catch {};
    const key = try resumeKey(t, sh.c, sh.tree, src);
    const dst = try sh.open("b", .{ .disposition = D.create });
    defer sh.close(dst) catch {};
    const got = try copy(t, sh.c, sh.tree, dst, Fsctl.srv_copychunk, key, &.{.{ .src = 0, .dst = 0, .len = 4 }}, 12);
    try t.expectStatus(St.access_denied, got.status);
}

fn closedSource(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const src = try sh.open("a", .{ .disposition = D.open });
    const key = try resumeKey(t, sh.c, sh.tree, src);
    try sh.close(src);
    const dst = try sh.open("b", .{ .disposition = D.create });
    defer sh.close(dst) catch {};
    const got = try copy(t, sh.c, sh.tree, dst, Fsctl.srv_copychunk, key, &.{.{ .src = 0, .dst = 0, .len = 4 }}, 12);
    try t.expectStatus(St.object_name_not_found, got.status);
}

/// A resume key is good only in the session of its open.
fn otherSession(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const src = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(src) catch {};
    const key = try resumeKey(t, sh.c, sh.tree, src);
    const other = try t.scratch();
    const dst = try other.open("b", .{ .disposition = D.create });
    defer other.close(dst) catch {};
    const got = try copy(t, other.c, other.tree, dst, Fsctl.srv_copychunk, key, &.{.{ .src = 0, .dst = 0, .len = 4 }}, 12);
    try t.expectStatus(St.object_name_not_found, got.status);
}

/// The source and target may be on different shares of one session.
fn acrossShares(t: *T) !void {
    const share2 = t.env.share2 orelse return error.SkipTest;
    const sh = try t.scratch();
    const data = try pattern(t, 5000);
    try sh.put("a", data);
    const src = try sh.open("a", .{ .access = Access.file_generic_read, .disposition = D.open });
    defer sh.close(src) catch {};
    const key = try resumeKey(t, sh.c, sh.tree, src);

    const tc = try sh.c.treeConnect(t.env.host, share2);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const tree2 = tc.treeId();
    var rnd: [4]u8 = undefined;
    t.env.io.random(&rnd);
    // Deleted on close, so it goes even if the test fails.
    const name = try t.str("zsmbt-{s}-{x}", .{ t.name, rnd });
    const cr = try sh.c.create(tree2, name, .{ .disposition = D.create, .options = proto.CreateOptions.delete_on_close });
    defer cr.deinit();
    try t.expectStatus(St.success, cr.status());
    const dst = (cl.Created.parse(cr) orelse return t.fail("CREATE response is {d} bytes", .{cr.body().len})).fid;
    defer if (sh.c.close(tree2, dst, false)) |r| r.deinit() else |_| {};

    const got = try copy(t, sh.c, tree2, dst, Fsctl.srv_copychunk, key, &.{.{ .src = 0, .dst = 0, .len = 5000 }}, 12);
    try t.expectStatus(St.success, got.status);
    try expectFields(t, got, .{ 1, 0, 5000 });
    const r = try sh.c.read(tree2, dst, 0, 5000, .{});
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    try t.expect(std.mem.eql(u8, data, try h.readData(t, r)), "the copy differs from its source", .{});
}

/// Too many chunks, an empty chunk, or one too large get the server's
/// limits instead of a copy.
fn limits(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const src = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(src) catch {};
    const key = try resumeKey(t, sh.c, sh.tree, src);
    const dst = try sh.open("b", .{ .disposition = D.create });
    defer sh.close(dst) catch {};

    const many = try t.arena.allocator().alloc(cl.Chunk, 4097);
    for (many, 0..) |*k, i| k.* = .{ .src = 0, .dst = i, .len = 1 };
    const cases = [_][]const cl.Chunk{
        many,
        &.{.{ .src = 0, .dst = 0, .len = 0 }},
        &.{.{ .src = 0, .dst = 0, .len = 0xFFFFFFFF }},
    };
    for (cases) |list| {
        const got = try copy(t, sh.c, sh.tree, dst, Fsctl.srv_copychunk, key, list, 12);
        try t.expectStatus(St.invalid_parameter, got.status);
        const f = got.fields orelse return t.fail("no limits in the response", .{});
        if (t.env.profile == .zsmbd) {
            try expectFields(t, got, .{ 256, 1024 * 1024, 16 * 1024 * 1024 });
        } else try t.expect(f[0] > 0 and f[1] > 0 and f[2] > 0, "a limit is zero", .{});
    }
    const b = try sh.get("b");
    try t.expectEq(@as(usize, 0), b.len, "target size");
}

fn shortOutput(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const src = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(src) catch {};
    const key = try resumeKey(t, sh.c, sh.tree, src);
    const dst = try sh.open("b", .{ .disposition = D.create });
    defer sh.close(dst) catch {};
    const got = try copy(t, sh.c, sh.tree, dst, Fsctl.srv_copychunk, key, &.{.{ .src = 0, .dst = 0, .len = 4 }}, 11);
    try t.expectStatus(St.invalid_parameter, got.status);
}
