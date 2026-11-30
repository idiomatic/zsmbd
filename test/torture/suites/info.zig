//! QUERY_INFO and SET_INFO (MS-SMB2 3.3.5.20, 3.3.5.21): file and file
//! system classes, buffer sizes, times, attributes, sizes, and delete
//! dispositions. Renames are in `rename`.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Access = proto.Access;
const Info = proto.FileInfo;
const Fs = proto.FsInfo;
const Attr = proto.Attr;

pub const tests = [_]h.Test{
    .{ .name = "info.basic", .spec = "MS-FSCC 2.4.7", .run = basic },
    .{ .name = "info.standard", .spec = "MS-FSCC 2.4.47", .run = standard },
    .{ .name = "info.all", .spec = "MS-FSCC 2.4.2", .run = all },
    .{ .name = "info.network-open", .spec = "MS-FSCC 2.4.34", .run = networkOpen },
    .{ .name = "info.internal", .spec = "MS-FSCC 2.4.27", .run = internal },
    .{ .name = "info.fixed-sizes", .spec = "MS-FSCC 2.4", .run = fixedSizes },
    .{ .name = "info.fixed-too-small", .spec = "MS-SMB2 3.3.5.20.1", .run = fixedTooSmall },
    .{ .name = "info.variable-truncated", .spec = "MS-SMB2 3.3.5.20.1", .run = variableTruncated },
    .{ .name = "info.variable-too-small", .spec = "MS-SMB2 3.3.5.20.1", .run = variableTooSmall },
    .{ .name = "info.needs-read-attributes", .spec = "MS-SMB2 3.3.5.20.1", .run = needsReadAttributes },
    .{ .name = "info.bad-class", .spec = "MS-SMB2 3.3.5.20.1", .run = badClass },
    .{ .name = "info.filesystem", .spec = "MS-FSCC 2.5", .run = filesystem },
    .{ .name = "info.security", .spec = "MS-SMB2 3.3.5.20.3", .run = security },
    .{ .name = "info.set-times", .spec = "MS-FSCC 2.4.7", .run = setTimes },
    .{ .name = "info.set-read-only", .spec = "MS-FSCC 2.4.7", .run = setReadOnly },
    .{ .name = "info.set-needs-write-attributes", .spec = "MS-SMB2 3.3.5.21.1", .run = setNeedsWriteAttributes },
    .{ .name = "info.set-short-buffer", .spec = "MS-FSCC 2.4.7", .run = setShortBuffer },
    .{ .name = "info.end-of-file", .spec = "MS-FSCC 2.4.14", .run = endOfFile },
    .{ .name = "info.allocation", .spec = "MS-FSCC 2.4.4", .run = allocation },
    .{ .name = "info.disposition", .spec = "MS-FSCC 2.4.11", .run = disposition },
    .{ .name = "info.disposition-undo", .spec = "MS-FSCC 2.4.11", .run = dispositionUndo },
    .{ .name = "info.disposition-refusals", .spec = "MS-SMB2 3.3.5.21.1", .run = dispositionRefusals },
    .{ .name = "info.disposition-ex", .spec = "MS-FSCC 2.4.12", .run = dispositionEx },
    .{ .name = "info.closed-handle", .spec = "MS-SMB2 3.3.5.20", .run = closedHandle },
};

fn u64At(b: []const u8, off: usize) u64 {
    return cl.get64(b, off);
}

/// Fixed-size data of `n` bytes at least.
fn need(t: *T, data: []const u8, n: usize, what: []const u8) !void {
    if (data.len < n) return t.fail("{s}: {d} bytes, want {d}", .{ what, data.len, n });
}

fn basic(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    const b = try sh.query(fid, Info.basic, .{});
    try t.expectEq(@as(usize, 40), b.len, "FileBasicInformation size");
    for ([_]usize{ 0, 8, 16, 24 }) |off| try t.expect(u64At(b, off) != 0, "time at {d} is zero", .{off});
    try t.expect(cl.get32(b, 32) & Attr.directory == 0, "a file's attributes 0x{x} mark a directory", .{cl.get32(b, 32)});

    const dfid = try sh.open("", .{ .access = Access.file_generic_read, .disposition = D.open });
    defer sh.close(dfid) catch {};
    const db = try sh.query(dfid, Info.basic, .{});
    try need(t, db, 40, "FileBasicInformation");
    try t.expect(cl.get32(db, 32) & Attr.directory != 0, "a directory's attributes 0x{x} lack DIRECTORY", .{cl.get32(db, 32)});
}

fn standard(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "12345");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const b = try sh.query(fid, Info.standard, .{});
    try t.expectEq(@as(usize, 24), b.len, "FileStandardInformation size");
    try t.expectEq(@as(u64, 5), u64At(b, 8), "EndOfFile");
    try t.expect(u64At(b, 0) >= 5 or u64At(b, 0) == 0, "AllocationSize {d} below EndOfFile", .{u64At(b, 0)});
    try t.expect(cl.get32(b, 16) >= 1, "NumberOfLinks is zero", .{});
    try t.expectEq(@as(u8, 0), b[20], "DeletePending");
    try t.expectEq(@as(u8, 0), b[21], "Directory");

    const dfid = try sh.open("", .{ .access = Access.file_generic_read, .disposition = D.open });
    defer sh.close(dfid) catch {};
    const db = try sh.query(dfid, Info.standard, .{});
    try need(t, db, 24, "FileStandardInformation");
    try t.expectEq(@as(u8, 1), db[21], "Directory");
}

fn all(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "123");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const b = try sh.query(fid, Info.all, .{});
    try need(t, b, 100, "FileAllInformation");
    try t.expectEq(@as(u64, 3), u64At(b, 48), "EndOfFile");
    try t.expectEq(@as(u8, 0), b[61], "Directory");
    const name_len = cl.get32(b, 96);
    try t.expect(100 + name_len <= b.len, "FileNameLength {d} runs past {d} bytes", .{ name_len, b.len });
}

fn networkOpen(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "1234567");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const b = try sh.query(fid, Info.network_open, .{});
    try t.expectEq(@as(usize, 56), b.len, "FileNetworkOpenInformation size");
    try t.expectEq(@as(u64, 7), u64At(b, 40), "EndOfFile");
    try t.expect(cl.get32(b, 48) & Attr.directory == 0, "attributes 0x{x} mark a directory", .{cl.get32(b, 48)});
}

/// The file ID is the same through every handle and differs between files.
fn internal(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "");
    try sh.put("b", "");
    const a1 = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(a1) catch {};
    const a2 = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(a2) catch {};
    const b = try sh.open("b", .{ .disposition = D.open });
    defer sh.close(b) catch {};
    const ia1 = u64At(try sh.query(a1, Info.internal, .{}), 0);
    const ia2 = u64At(try sh.query(a2, Info.internal, .{}), 0);
    const ib = u64At(try sh.query(b, Info.internal, .{}), 0);
    try t.expectEq(ia1, ia2, "IndexNumber through a second handle");
    try t.expect(ia1 != ib, "two files share IndexNumber {d}", .{ia1});
}

/// Each fixed-size class returns exactly its structure.
fn fixedSizes(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    const cases = [_]struct { class: u8, size: usize }{
        .{ .class = Info.basic, .size = 40 },
        .{ .class = Info.standard, .size = 24 },
        .{ .class = Info.internal, .size = 8 },
        .{ .class = Info.ea, .size = 4 },
        .{ .class = Info.access, .size = 4 },
        .{ .class = Info.position, .size = 8 },
        .{ .class = Info.mode, .size = 4 },
        .{ .class = Info.alignment, .size = 4 },
        .{ .class = Info.network_open, .size = 56 },
        .{ .class = Info.attribute_tag, .size = 8 },
    };
    for (cases) |cs| {
        const b = try sh.query(fid, cs.class, .{});
        if (b.len != cs.size) return t.fail("class {d}: {d} bytes, want {d}", .{ cs.class, b.len, cs.size });
    }
}

/// A buffer smaller than a fixed-size structure is INFO_LENGTH_MISMATCH.
fn fixedTooSmall(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.info_length_mismatch, try sh.queryStatus(fid, Info.basic, .{ .out_len = 39 }));
    try t.expectStatus(St.info_length_mismatch, try sh.queryStatus(fid, Info.standard, .{ .out_len = 0 }));
    try t.expectStatus(St.info_length_mismatch, try sh.queryStatus(fid, Fs.size, .{ .info_type = proto.InfoType.filesystem, .out_len = 8 }));
}

/// A buffer that holds the fixed part but not the name is BUFFER_OVERFLOW
/// with as much as fits.
fn variableTruncated(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a-long-enough-name.txt", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    const r = try sh.c.queryInfo(sh.tree, fid, Info.all, .{ .out_len = 104 });
    defer r.deinit();
    try t.expectStatus(St.buffer_overflow, r.status());
    const b = cl.infoData(r) orelse return t.fail("data lies outside the response", .{});
    try t.expectEq(@as(usize, 104), b.len, "OutputBufferLength");
    try t.expect(cl.get32(b, 96) > 4, "FileNameLength {d} is the truncated length, not the full one", .{cl.get32(b, 96)});
}

/// Below the fixed part, a variable-size class is INFO_LENGTH_MISMATCH
/// too, not a truncated structure.
fn variableTooSmall(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.info_length_mismatch, try sh.queryStatus(fid, Info.all, .{ .out_len = 50 }));
    try t.expectStatus(St.info_length_mismatch, try sh.queryStatus(fid, Info.all, .{ .out_len = 0 }));
    try t.expectStatus(St.info_length_mismatch, try sh.queryStatus(fid, Fs.attribute, .{ .info_type = proto.InfoType.filesystem, .out_len = 8 }));
}

/// Attribute classes need FILE_READ_ATTRIBUTES on the handle.
fn needsReadAttributes(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .access = Access.read_data, .disposition = D.open });
    defer sh.close(fid) catch {};
    for ([_]u8{ Info.basic, Info.all, Info.network_open, Info.attribute_tag }) |class| {
        const s = try sh.queryStatus(fid, class, .{});
        if (s != St.access_denied) return t.fail("class {d} without FILE_READ_ATTRIBUTES: {s}, want ACCESS_DENIED", .{ class, St.name(s) });
    }
    // Standard information needs no particular right.
    _ = try sh.query(fid, Info.standard, .{});
}

fn badClass(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.invalid_info_class, try sh.queryStatus(fid, 200, .{}));
    try t.expectStatus(St.invalid_info_class, try sh.queryStatus(fid, 200, .{ .info_type = proto.InfoType.filesystem }));
    try t.expectStatus(St.invalid_info_class, try sh.setInfo(fid, 200, &(@as([8]u8, @splat(0)))));
}

fn filesystem(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("", .{ .access = Access.file_generic_read, .disposition = D.open });
    defer sh.close(fid) catch {};
    const fs: cl.QueryInfoOptions = .{ .info_type = proto.InfoType.filesystem };

    const size = try sh.query(fid, Fs.size, fs);
    try t.expectEq(@as(usize, 24), size.len, "FileFsSizeInformation size");
    try t.expect(u64At(size, 8) <= u64At(size, 0), "available units {d} exceed total {d}", .{ u64At(size, 8), u64At(size, 0) });
    try t.expect(cl.get32(size, 16) > 0 and cl.get32(size, 20) > 0, "zero sectors per unit or bytes per sector", .{});

    const full = try sh.query(fid, Fs.full_size, fs);
    try t.expectEq(@as(usize, 32), full.len, "FileFsFullSizeInformation size");
    try t.expect(u64At(full, 8) <= u64At(full, 0) and u64At(full, 16) <= u64At(full, 0), "free units exceed the total", .{});

    const dev = try sh.query(fid, Fs.device, fs);
    try t.expectEq(@as(usize, 8), dev.len, "FileFsDeviceInformation size");
    try t.expectEq(@as(u32, 7), cl.get32(dev, 0), "DeviceType (FILE_DEVICE_DISK)");

    const attr = try sh.query(fid, Fs.attribute, fs);
    try need(t, attr, 12, "FileFsAttributeInformation");
    try t.expect(cl.get32(attr, 4) >= 12, "MaximumComponentNameLength {d}", .{cl.get32(attr, 4)});
    try t.expect(cl.get32(attr, 8) > 0 and 12 + cl.get32(attr, 8) <= attr.len, "FileSystemNameLength {d} in {d} bytes", .{ cl.get32(attr, 8), attr.len });

    const vol = try sh.query(fid, Fs.volume, fs);
    try need(t, vol, 18, "FileFsVolumeInformation");
    try t.expect(18 + cl.get32(vol, 12) <= vol.len, "VolumeLabelLength {d} in {d} bytes", .{ cl.get32(vol, 12), vol.len });

    const sector = try sh.query(fid, Fs.sector_size, fs);
    try t.expectEq(@as(usize, 28), sector.len, "FileFsSectorSizeInformation size");
}

/// A self-relative descriptor, and BUFFER_TOO_SMALL with the size needed.
fn security(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create, .access = Access.file_generic_read | Access.read_control });
    defer sh.close(fid) catch {};
    const want: cl.QueryInfoOptions = .{ .info_type = proto.InfoType.security, .additional = 0x7 }; // owner, group, DACL
    const sd = try sh.query(fid, 0, want);
    try need(t, sd, 20, "security descriptor");
    try t.expectEq(@as(u8, 1), sd[0], "Revision");
    try t.expect(cl.get16(sd, 2) & 0x8000 != 0, "Control 0x{x} lacks SELF_RELATIVE", .{cl.get16(sd, 2)});

    var small = want;
    small.out_len = 8;
    const r = try sh.c.queryInfo(sh.tree, fid, 0, small);
    defer r.deinit();
    try t.expectStatus(St.buffer_too_small, r.status());
    const b = r.body();
    try t.expect(b.len >= 12 and cl.get32(b, 4) == 4, "error data is not the 4-byte size needed", .{});
    try t.expectEq(@as(u32, @intCast(sd.len)), cl.get32(b, 8), "size needed");
}

/// A FileBasicInformation buffer: times as given, then attributes.
fn basicInfo(times: [4]u64, attrs: u32) [40]u8 {
    var b: [40]u8 = @splat(0);
    for (times, 0..) |v, i| std.mem.writeInt(u64, b[i * 8 ..][0..8], v, .little);
    std.mem.writeInt(u32, b[32..36], attrs, .little);
    return b;
}

fn setTimes(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    // 2020-01-01T00:00:00Z.
    const when: u64 = 132223104000000000;
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.basic, &basicInfo(.{ 0, when, when, 0 }, 0)));
    const b = try sh.query(fid, Info.basic, .{});
    try t.expectEq(when, u64At(b, 16), "LastWriteTime");
    try t.expectEq(when, u64At(b, 8), "LastAccessTime");
    // Zero leaves a time alone.
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.basic, &basicInfo(.{ 0, 0, 0, 0 }, 0)));
    try t.expectEq(when, u64At(try sh.query(fid, Info.basic, .{}), 16), "LastWriteTime after setting zeros");
}

fn setReadOnly(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .access = Access.read_attributes | Access.write_attributes, .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.basic, &basicInfo(@splat(0), Attr.readonly)));
    try t.expect(cl.get32(try sh.query(fid, Info.basic, .{}), 32) & Attr.readonly != 0, "READONLY did not stick", .{});
    try t.expectStatus(St.access_denied, try sh.createStatus("a", .{ .access = Access.write_data, .disposition = D.open }));
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.basic, &basicInfo(@splat(0), Attr.normal)));
    try t.expect(cl.get32(try sh.query(fid, Info.basic, .{}), 32) & Attr.readonly == 0, "READONLY did not clear", .{});
    try t.expectStatus(St.success, try sh.createStatus("a", .{ .access = Access.write_data, .disposition = D.open }));
}

fn setNeedsWriteAttributes(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .access = Access.read_data | Access.write_data | Access.read_attributes, .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.access_denied, try sh.setInfo(fid, Info.basic, &basicInfo(.{ 0, 0, 132223104000000000, 0 }, 0)));
}

fn setShortBuffer(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    defer sh.close(fid) catch {};
    const full = basicInfo(@splat(0), 0);
    try t.expectStatus(St.info_length_mismatch, try sh.setInfo(fid, Info.basic, full[0..10]));
    try t.expectStatus(St.info_length_mismatch, try sh.setInfo(fid, Info.end_of_file, full[0..4]));
}

fn eofInfo(v: u64) [8]u8 {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .little);
    return b;
}

fn endOfFile(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abcdef");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.end_of_file, &eofInfo(100)));
    try t.expectEq(@as(u64, 100), u64At(try sh.query(fid, Info.standard, .{}), 8), "EndOfFile after growing");
    const grown = try sh.read(fid, 0, 100);
    try t.expect(std.mem.eql(u8, "abcdef", grown[0..6]) and std.mem.allEqual(u8, grown[6..], 0), "grown file is not the data then zeros", .{});
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.end_of_file, &eofInfo(3)));
    try t.expect(std.mem.eql(u8, "abc", try sh.read(fid, 0, 100)), "shrunk file is not \"abc\"", .{});

    const ro = try sh.open("a", .{ .access = Access.read_data | Access.read_attributes, .disposition = D.open });
    defer sh.close(ro) catch {};
    try t.expectStatus(St.access_denied, try sh.setInfo(ro, Info.end_of_file, &eofInfo(0)));
}

/// An allocation size below the end of file truncates; above, it changes
/// nothing visible.
fn allocation(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abcdef");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.allocation, &eofInfo(1 << 20)));
    try t.expectEq(@as(u64, 6), u64At(try sh.query(fid, Info.standard, .{}), 8), "EndOfFile after a larger allocation");
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.allocation, &eofInfo(2)));
    try t.expectEq(@as(u64, 2), u64At(try sh.query(fid, Info.standard, .{}), 8), "EndOfFile after a smaller allocation");
}

fn disposition(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.disposition, &.{1}));
    try t.expectEq(@as(u8, 1), (try sh.query(fid, Info.standard, .{}))[20], "DeletePending");
    try sh.close(fid);
    try t.expect(!try sh.exists("a"), "the file outlived its delete disposition", .{});

    try sh.mkdir("d");
    const dfid = try sh.open("d", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open });
    try t.expectStatus(St.success, try sh.setInfo(dfid, Info.disposition, &.{1}));
    try sh.close(dfid);
    try t.expect(!try sh.exists("d"), "the directory outlived its delete disposition", .{});
}

fn dispositionUndo(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.disposition, &.{1}));
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.disposition, &.{0}));
    try t.expectEq(@as(u8, 0), (try sh.query(fid, Info.standard, .{}))[20], "DeletePending");
    try sh.close(fid);
    try t.expect(try sh.exists("a"), "the file was deleted after the disposition was cleared", .{});
}

fn dispositionRefusals(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const nodel = try sh.open("a", .{ .access = Access.read_data | Access.write_data, .disposition = D.open });
    defer sh.close(nodel) catch {};
    try t.expectStatus(St.access_denied, try sh.setInfo(nodel, Info.disposition, &.{1}));

    try sh.mkdir("d");
    try sh.put("d\\f", "x");
    const dfid = try sh.open("d", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open });
    defer sh.close(dfid) catch {};
    try t.expectStatus(St.directory_not_empty, try sh.setInfo(dfid, Info.disposition, &.{1}));

    const ro = try sh.create("ro", .{ .disposition = D.create, .attributes = Attr.readonly });
    try sh.close(ro.fid);
    const rfid = try sh.open("ro", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open });
    defer sh.close(rfid) catch {};
    try t.expectStatus(St.cannot_delete, try sh.setInfo(rfid, Info.disposition, &.{1}));
    try t.expect(try sh.exists("a") and try sh.exists("d\\f") and try sh.exists("ro"), "a refused delete removed something", .{});
}

/// FileDispositionInformationEx with FILE_DISPOSITION_DELETE.
fn dispositionEx(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.setInfo(fid, Info.disposition_ex, &.{ 1, 0, 0, 0 }));
    try sh.close(fid);
    try t.expect(!try sh.exists("a"), "the file outlived FILE_DISPOSITION_DELETE", .{});
}

fn closedHandle(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a", .{ .disposition = D.create });
    try sh.close(fid);
    try t.expectStatus(St.file_closed, try sh.queryStatus(fid, Info.basic, .{}));
    try t.expectStatus(St.file_closed, try sh.setInfo(fid, Info.basic, &basicInfo(@splat(0), 0)));
}
