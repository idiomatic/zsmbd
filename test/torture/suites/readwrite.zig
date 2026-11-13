//! READ, WRITE, and FLUSH (MS-SMB2 3.3.5.11 to 3.3.5.13): offsets, end of
//! file, sizes, access, and credit charges.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Access = proto.Access;

pub const tests = [_]h.Test{
    .{ .name = "readwrite.roundtrip", .spec = "MS-SMB2 3.3.5.12", .run = roundtrip },
    .{ .name = "readwrite.overwrite-middle", .spec = "MS-SMB2 3.3.5.13", .run = overwriteMiddle },
    .{ .name = "readwrite.sparse-gap", .spec = "MS-SMB2 3.3.5.13", .run = sparseGap },
    .{ .name = "readwrite.append", .spec = "MS-SMB2 3.3.5.13", .run = append },
    .{ .name = "readwrite.read-at-eof", .spec = "MS-SMB2 3.3.5.12", .run = readAtEof },
    .{ .name = "readwrite.read-across-eof", .spec = "MS-SMB2 3.3.5.12", .run = readAcrossEof },
    .{ .name = "readwrite.minimum-count", .spec = "MS-SMB2 3.3.5.12", .run = minimumCount },
    .{ .name = "readwrite.zero-length", .spec = "MS-SMB2 3.3.5.12", .run = zeroLength },
    .{ .name = "readwrite.large", .spec = "MS-SMB2 3.1.5.2", .run = large },
    .{ .name = "readwrite.max-size", .spec = "MS-SMB2 3.3.5.12", .run = maxSize },
    .{ .name = "readwrite.over-max-size", .spec = "MS-SMB2 3.3.5.12", .run = overMaxSize },
    .{ .name = "readwrite.charge-too-small", .spec = "MS-SMB2 3.3.5.2.5", .run = chargeTooSmall },
    .{ .name = "readwrite.charge-larger", .spec = "MS-SMB2 3.3.5.2.5", .run = chargeLarger },
    .{ .name = "readwrite.access", .spec = "MS-SMB2 3.3.5.12", .run = access },
    .{ .name = "readwrite.directory", .spec = "MS-SMB2 3.3.5.12", .run = directory },
    .{ .name = "readwrite.closed-handle", .spec = "MS-SMB2 3.3.5.12", .run = closedHandle },
    .{ .name = "readwrite.write-through", .spec = "MS-SMB2 3.3.5.13", .run = writeThrough },
    .{ .name = "readwrite.flush", .spec = "MS-SMB2 3.3.5.11", .run = flush },
    .{ .name = "readwrite.other-connection", .spec = "MS-SMB2 3.3.5.12", .run = otherConnection },
};

/// `n` bytes of a pattern that differs at every offset modulo 251.
fn pattern(t: *T, n: usize, seed: u8) ![]u8 {
    const b = try t.arena.allocator().alloc(u8, n);
    for (b, 0..) |*x, i| x.* = @truncate(i % 251 +% seed);
    return b;
}

fn expectData(t: *T, want: []const u8, got: []const u8) !void {
    if (want.len != got.len) return t.fail("read {d} bytes, want {d}", .{ got.len, want.len });
    if (std.mem.indexOfDiff(u8, want, got)) |i| return t.fail("data differs at offset {d}: 0x{x:0>2}, want 0x{x:0>2}", .{ i, got[i], want[i] });
}

fn roundtrip(t: *T) !void {
    const sh = try t.scratch();
    const data = try pattern(t, 1000, 0);
    const fid = try sh.open("a", .{ .disposition = D.create });
    try sh.write(fid, 0, data);
    try expectData(t, data, try sh.read(fid, 0, 1000));
    try expectData(t, data[100..300], try sh.read(fid, 100, 200));
    try sh.close(fid);
    try expectData(t, data, try sh.get("a"));
}

fn overwriteMiddle(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "0123456789");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try sh.write(fid, 3, "abc");
    try sh.close(fid);
    try expectData(t, "012abc6789", try sh.get("a"));
}

/// A write past the end extends the file; the gap reads as zeros.
fn sparseGap(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    try sh.write(fid, 100_000, "end");
    const gap = try sh.read(fid, 0, 100_003);
    try t.expectEq(@as(usize, 100_003), gap.len, "bytes read");
    try t.expect(std.mem.allEqual(u8, gap[0..100_000], 0), "the gap is not zeros", .{});
    try expectData(t, "end", gap[100_000..]);
    try sh.close(fid);
}

/// Offset 0xFFFFFFFFFFFFFFFF writes at the end of the file.
fn append(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abc");
    const fid = try sh.open("a", .{ .access = Access.read_data | Access.append_data, .disposition = D.open });
    try sh.write(fid, std.math.maxInt(u64), "def");
    try sh.write(fid, std.math.maxInt(u64), "gh");
    try sh.close(fid);
    try expectData(t, "abcdefgh", try sh.get("a"));
}

fn readAtEof(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abc");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    for ([_]u64{ 3, 4, 1 << 40 }) |off| {
        const r = try sh.c.read(sh.tree, fid, off, 10, .{});
        defer r.deinit();
        if (r.status() != St.end_of_file) return t.fail("read at {d} of a 3-byte file: {s}, want END_OF_FILE", .{ off, St.name(r.status()) });
    }
    // An empty file is all end.
    const e = try sh.open("e", .{ .disposition = D.create });
    defer sh.close(e) catch {};
    const r = try sh.c.read(sh.tree, e, 0, 1, .{});
    defer r.deinit();
    try t.expectStatus(St.end_of_file, r.status());
}

/// A read that starts inside the file and ends past it is short, not an
/// error.
fn readAcrossEof(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "0123456789");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try expectData(t, "789", try sh.read(fid, 7, 100));
    const r = try sh.c.read(sh.tree, fid, 7, 100, .{});
    defer r.deinit();
    try t.expectEq(@as(u32, 0), cl.get32(r.body(), 8), "DataRemaining");
}

/// Fewer bytes than MinimumCount is END_OF_FILE.
fn minimumCount(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "0123456789");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const short = try sh.c.read(sh.tree, fid, 5, 10, .{ .min = 6 });
    defer short.deinit();
    try t.expectStatus(St.end_of_file, short.status());
    const enough = try sh.c.read(sh.tree, fid, 5, 10, .{ .min = 5 });
    defer enough.deinit();
    try t.expectStatus(St.success, enough.status());
    try expectData(t, "56789", try h.readData(t, enough));
}

fn zeroLength(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abc");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const w = try sh.c.write(sh.tree, fid, 1, "", .{});
    defer w.deinit();
    try t.expectStatus(St.success, w.status());
    try t.expectEq(@as(u32, 0), cl.get32(w.body(), 4), "WRITE count");
    const r = try sh.c.read(sh.tree, fid, 0, 0, .{});
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    try t.expectEq(@as(usize, 0), (try h.readData(t, r)).len, "bytes read");
    try expectData(t, "abc", try sh.get("a"));
}

/// Multi-credit reads and writes across 64 KiB boundaries.
fn large(t: *T) !void {
    const sh = try t.scratch();
    const n = 1024 * 1024 + 17;
    const data = try pattern(t, n, 7);
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    try sh.write(fid, 0, data);
    try expectData(t, data, try sh.read(fid, 0, n));
    try expectData(t, data[65535..][0..65538], try sh.read(fid, 65535, 65538));
}

/// The sizes NEGOTIATE promised work.
fn maxSize(t: *T) !void {
    const sh = try t.scratch();
    const neg = sh.c.neg;
    try t.expect(neg.max_write >= 65536 and neg.max_read >= 65536, "MaxWriteSize {d}, MaxReadSize {d}", .{ neg.max_write, neg.max_read });
    const n = @min(neg.max_write, neg.max_read, 8 * 1024 * 1024);
    const data = try pattern(t, n, 3);
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    try sh.write(fid, 0, data);
    try expectData(t, data, try sh.read(fid, 0, n));
}

/// Lengths over MaxReadSize and MaxWriteSize are refused (a SHOULD that
/// Windows and zsmbd keep).
fn overMaxSize(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    const neg = sh.c.neg;
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    const r = try sh.c.read(sh.tree, fid, 0, neg.max_read + 1, .{});
    defer r.deinit();
    try t.expectStatus(St.invalid_parameter, r.status());
    const data = try t.arena.allocator().alloc(u8, neg.max_write + 1);
    @memset(data, 'x');
    const w = try sh.c.write(sh.tree, fid, 0, data, .{});
    defer w.deinit();
    try t.expectStatus(St.invalid_parameter, w.status());
}

/// Each 64 KiB of payload costs a credit; less is INVALID_PARAMETER.
fn chargeTooSmall(t: *T) !void {
    const sh = try t.scratch();
    const data = try pattern(t, 65537, 1);
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    const w = try sh.c.write(sh.tree, fid, 0, data, .{ .charge = 1 });
    defer w.deinit();
    try t.expectStatus(St.invalid_parameter, w.status());
    try sh.write(fid, 0, data);
    const r = try sh.c.read(sh.tree, fid, 0, 65537, .{ .charge = 1 });
    defer r.deinit();
    try t.expectStatus(St.invalid_parameter, r.status());
    // Exactly 64 KiB is one credit.
    _ = try sh.read(fid, 0, 65536);
}

/// Charging more than needed is allowed.
fn chargeLarger(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abc");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const r = try sh.c.read(sh.tree, fid, 0, 3, .{ .charge = 4 });
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    try expectData(t, "abc", try h.readData(t, r));
}

fn access(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abc");
    const ro = try sh.open("a", .{ .access = Access.read_data, .disposition = D.open });
    defer sh.close(ro) catch {};
    const w = try sh.c.write(sh.tree, ro, 0, "x", .{});
    defer w.deinit();
    try t.expectStatus(St.access_denied, w.status());
    const wo = try sh.open("a", .{ .access = Access.write_data, .disposition = D.open });
    defer sh.close(wo) catch {};
    const r = try sh.c.read(sh.tree, wo, 0, 1, .{});
    defer r.deinit();
    try t.expectStatus(St.access_denied, r.status());
    const attrs = try sh.open("a", .{ .access = Access.read_attributes, .disposition = D.open });
    defer sh.close(attrs) catch {};
    const r2 = try sh.c.read(sh.tree, attrs, 0, 1, .{});
    defer r2.deinit();
    try t.expectStatus(St.access_denied, r2.status());
    try expectData(t, "abc", try sh.get("a"));
}

fn directory(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    try sh.mkdir("d");
    const fid = try sh.open("d", .{ .access = Access.file_generic_read, .disposition = D.open, .options = proto.CreateOptions.directory_file });
    defer sh.close(fid) catch {};
    const r = try sh.c.read(sh.tree, fid, 0, 10, .{});
    defer r.deinit();
    try t.expectStatus(St.invalid_device_request, r.status());
}

fn closedHandle(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    try sh.close(fid);
    const r = try sh.c.read(sh.tree, fid, 0, 1, .{});
    defer r.deinit();
    try t.expectStatus(St.file_closed, r.status());
    const w = try sh.c.write(sh.tree, fid, 0, "x", .{});
    defer w.deinit();
    try t.expectStatus(St.file_closed, w.status());
    const f = try sh.c.flush(sh.tree, fid);
    defer f.deinit();
    try t.expectStatus(St.file_closed, f.status());
}

fn writeThrough(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create, .options = proto.CreateOptions.write_through });
    try sh.write(fid, 0, "abc");
    const w = try sh.c.write(sh.tree, fid, 3, "def", .{ .write_through = true });
    defer w.deinit();
    try t.expectStatus(St.success, w.status());
    try sh.close(fid);
    try expectData(t, "abcdef", try sh.get("a"));
}

/// FLUSH needs write access.
fn flush(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    try sh.write(fid, 0, "abc");
    const f = try sh.c.flush(sh.tree, fid);
    defer f.deinit();
    try t.expectStatus(St.success, f.status());
    try t.expectEq(@as(u16, 4), cl.get16(f.body(), 0), "StructureSize");
    const ro = try sh.open("a", .{ .access = Access.read_data, .disposition = D.open });
    defer sh.close(ro) catch {};
    const f2 = try sh.c.flush(sh.tree, ro);
    defer f2.deinit();
    try t.expectStatus(St.access_denied, f2.status());
}

/// A write is visible at once to another connection's open.
fn otherConnection(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "old");
    const other = try t.session();
    const tc = try other.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const or_ = try other.create(tc.treeId(), try sh.path("a"), .{ .access = Access.read_data, .disposition = D.open });
    defer or_.deinit();
    try t.expectStatus(St.success, or_.status());
    const ofid = cl.Created.parse(or_).?.fid;
    const fid = try sh.open("a", .{ .disposition = D.open });
    try sh.write(fid, 0, "new");
    const r = try other.read(tc.treeId(), ofid, 0, 3, .{});
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    try expectData(t, "new", try h.readData(t, r));
    try sh.close(fid);
    const x = try other.close(tc.treeId(), ofid, false);
    defer x.deinit();
    try t.expectStatus(St.success, x.status());
}
