//! Renames through SET_INFO FileRenameInformation (MS-SMB2 3.3.5.21.1,
//! MS-FSCC 2.4.42.2): targets, replacement, case changes, open handles,
//! and refusals.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Access = proto.Access;
const Info = proto.FileInfo;

pub const tests = [_]h.Test{
    .{ .name = "rename.file", .spec = "MS-FSCC 2.4.42.2", .run = file },
    .{ .name = "rename.into-directory", .spec = "MS-FSCC 2.4.42.2", .run = intoDirectory },
    .{ .name = "rename.directory", .spec = "MS-FSCC 2.4.42.2", .run = directory },
    .{ .name = "rename.collision", .spec = "MS-FSCC 2.4.42.2", .run = collision },
    .{ .name = "rename.replace", .spec = "MS-FSCC 2.4.42.2", .run = replace },
    .{ .name = "rename.replace-directory", .spec = "MS-FSA 2.1.5.15.12", .run = replaceDirectory },
    .{ .name = "rename.replace-open-target", .spec = "MS-FSA 2.1.5.15.12", .run = replaceOpenTarget },
    .{ .name = "rename.case-only", .spec = "MS-FSCC 2.4.42.2", .run = caseOnly },
    .{ .name = "rename.same-name", .spec = "MS-FSCC 2.4.42.2", .run = sameName },
    .{ .name = "rename.needs-delete", .spec = "MS-SMB2 3.3.5.21.1", .run = needsDelete },
    .{ .name = "rename.missing-parent", .spec = "MS-FSA 2.1.5.15.12", .run = missingParent },
    .{ .name = "rename.invalid-name", .spec = "MS-FSCC 2.1.5.2", .run = invalidName },
    .{ .name = "rename.dot-dot", .spec = "MS-SMB2 3.3.5.21.1; docs/reference.md, Files, Confinement", .run = dotDot },
    .{ .name = "rename.root-directory", .spec = "MS-SMB2 3.3.5.21.1", .run = rootDirectory },
    .{ .name = "rename.short-buffer", .spec = "MS-SMB2 3.3.5.21.1", .run = shortBuffer },
    .{ .name = "rename.open-child", .spec = "MS-FSA 2.1.5.15.12", .run = openChild },
    .{ .name = "rename.share-root", .spec = "MS-SMB2 3.3.5.21.1", .run = shareRoot },
    .{ .name = "rename.handle-follows", .spec = "MS-FSCC 2.4.42.2", .run = handleFollows },
};

fn file(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "data");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.rename(fid, "b", false));
    try sh.close(fid);
    try t.expect(!try sh.exists("a"), "the old name remains", .{});
    try t.expect(std.mem.eql(u8, "data", try sh.get("b")), "the new name lacks the data", .{});
}

fn intoDirectory(t: *T) !void {
    const sh = try t.scratch();
    try sh.mkdir("sub");
    try sh.put("a", "data");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.rename(fid, "sub\\a", false));
    try sh.close(fid);
    try t.expect(!try sh.exists("a"), "the old name remains", .{});
    try t.expect(std.mem.eql(u8, "data", try sh.get("sub\\a")), "the new name lacks the data", .{});
}

fn directory(t: *T) !void {
    const sh = try t.scratch();
    try sh.mkdir("d");
    try sh.put("d\\f", "inside");
    const fid = try sh.open("d", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open });
    try t.expectStatus(St.success, try sh.rename(fid, "e", false));
    try sh.close(fid);
    try t.expect(!try sh.exists("d"), "the old name remains", .{});
    try t.expect(std.mem.eql(u8, "inside", try sh.get("e\\f")), "the contents did not move", .{});
}

fn collision(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "a");
    try sh.put("b", "b");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.object_name_collision, try sh.rename(fid, "b", false));
    try t.expectStatus(St.object_name_collision, try sh.rename(fid, "B", false));
    try t.expect(std.mem.eql(u8, "b", try sh.get("b")), "the target changed", .{});
}

fn replace(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "new");
    try sh.put("b", "old");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.rename(fid, "b", true));
    try sh.close(fid);
    try t.expect(!try sh.exists("a"), "the old name remains", .{});
    try t.expect(std.mem.eql(u8, "new", try sh.get("b")), "the target was not replaced", .{});
}

/// A directory is never replaced, even with ReplaceIfExists.
fn replaceDirectory(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    try sh.mkdir("d");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.access_denied, try sh.rename(fid, "d", true));
    try t.expect(try sh.exists("a") and try sh.exists("d"), "something moved", .{});
}

/// A target someone has open is not replaced.
fn replaceOpenTarget(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "new");
    try sh.put("b", "old");
    const held = try sh.open("b", .{ .access = Access.read_data, .disposition = D.open });
    defer sh.close(held) catch {};
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.access_denied, try sh.rename(fid, "b", true));
    try t.expect(std.mem.eql(u8, "old", try sh.get("b")), "the open target was replaced", .{});
}

fn caseOnly(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("name.txt", "x");
    const fid = try sh.open("name.txt", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.rename(fid, "NAME.TXT", false));
    try sh.close(fid);
    const entries = try sh.list("", .{ .pattern = "name.txt" });
    try t.expectEq(@as(usize, 1), entries.len, "matching entries");
    try t.expect(std.mem.eql(u8, "NAME.TXT", entries[0].name), "listed as {s}", .{entries[0].name});
}

fn sameName(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    try t.expectStatus(St.success, try sh.rename(fid, "a", false));
    try sh.close(fid);
    try t.expect(std.mem.eql(u8, "x", try sh.get("a")), "the file changed", .{});
}

fn needsDelete(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .access = Access.read_data | Access.write_data | Access.read_attributes, .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.access_denied, try sh.rename(fid, "b", false));
    try t.expect(!try sh.exists("b"), "renamed without DELETE", .{});
}

fn missingParent(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.object_path_not_found, try sh.rename(fid, "no\\b", false));
}

fn invalidName(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    for ([_][]const u8{ "b*", "b?", "b<", "b|" }) |name| {
        const s = try sh.rename(fid, name, false);
        if (s != St.object_name_invalid) return t.fail("rename to {s}: {s}, want OBJECT_NAME_INVALID", .{ name, St.name(s) });
    }
    try t.expect(try sh.exists("a"), "the file moved", .{});
}

/// zsmbd refuses `..` in a target rather than resolving it.
fn dotDot(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.object_name_invalid, try sh.rename(fid, "..\\escaped", false));
}

/// SMB2 names targets from the share root; a RootDirectory handle is
/// INVALID_PARAMETER.
fn rootDirectory(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const dir = try sh.open("", .{ .access = Access.file_generic_read, .disposition = D.open });
    defer sh.close(dir) catch {};
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const info = try cl.renameInfo(t.gpa, false, dir.volatile_, try sh.path("b"));
    defer t.gpa.free(info);
    try t.expectStatus(St.invalid_parameter, try sh.setInfo(fid, Info.rename, info));
    try t.expect(!try sh.exists("b"), "renamed despite RootDirectory", .{});
}

fn shortBuffer(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "x");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    const info = try cl.renameInfo(t.gpa, false, 0, "b");
    defer t.gpa.free(info);
    try t.expectStatus(St.info_length_mismatch, try sh.setInfo(fid, Info.rename, info[0..12]));
}

/// A directory with an open file inside can't be renamed.
fn openChild(t: *T) !void {
    const sh = try t.scratch();
    try sh.mkdir("d");
    try sh.put("d\\f", "x");
    const child = try sh.open("d\\f", .{ .access = Access.read_data, .disposition = D.open });
    defer sh.close(child) catch {};
    const fid = try sh.open("d", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.access_denied, try sh.rename(fid, "e", false));
    try t.expect(try sh.exists("d\\f"), "the directory moved", .{});
}

/// The share's root can't be renamed.
fn shareRoot(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    const r = try sh.c.create(sh.tree, "", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open });
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    const fid = cl.Created.parse(r).?.fid;
    defer sh.close(fid) catch {};
    try t.expectStatus(St.access_denied, try sh.rename(fid, "x", false));
}

/// The handle keeps working under the new name, and reports it.
fn handleFollows(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a", "abc");
    const fid = try sh.open("a", .{ .disposition = D.open });
    defer sh.close(fid) catch {};
    try t.expectStatus(St.success, try sh.rename(fid, "b", false));
    try sh.write(fid, 3, "def");
    try t.expect(std.mem.eql(u8, "abcdef", try sh.read(fid, 0, 10)), "the handle lost its file", .{});
    const name = try sh.query(fid, Info.name, .{});
    try t.expect(name.len >= 4, "FileNameInformation is {d} bytes", .{name.len});
    const n = cl.get32(name, 0);
    try t.expect(4 + n <= name.len and n >= 2, "FileNameLength {d}", .{n});
    try t.expectEq(@as(u16, 'b'), cl.get16(name, 4 + n - 2), "last character of the name");
}
