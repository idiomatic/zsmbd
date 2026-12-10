//! CREATE and CLOSE (MS-SMB2 3.3.5.9, 3.3.5.10): dispositions, options,
//! share modes, delete on close, and names.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Opt = proto.CreateOptions;
const Access = proto.Access;
const Share = proto.ShareAccess;
const Action = proto.CreateAction;

pub const tests = [_]h.Test{
    .{ .name = "create.new-file", .spec = "MS-SMB2 3.3.5.9", .run = newFile },
    .{ .name = "create.collision", .spec = "MS-SMB2 3.3.5.9", .run = collision },
    .{ .name = "create.missing", .spec = "MS-SMB2 3.3.5.9", .run = missing },
    .{ .name = "create.missing-parent", .spec = "MS-SMB2 3.3.5.9", .run = missingParent },
    .{ .name = "create.dispositions", .spec = "MS-SMB2 3.3.5.9", .run = dispositions },
    .{ .name = "create.bad-disposition", .spec = "MS-SMB2 3.3.5.9", .run = badDisposition },
    .{ .name = "create.directory", .spec = "MS-SMB2 3.3.5.9", .run = directory },
    .{ .name = "create.file-vs-directory", .spec = "MS-SMB2 3.3.5.9", .run = fileVsDirectory },
    .{ .name = "create.both-kind-options", .spec = "MS-SMB2 3.3.5.9", .run = bothKindOptions },
    .{ .name = "create.case-insensitive", .spec = "MS-SMB2 3.3.5.9", .run = caseInsensitive },
    .{ .name = "create.unicode-name", .spec = "MS-SMB2 3.3.5.9", .run = unicodeName },
    .{ .name = "create.invalid-names", .spec = "MS-FSCC 2.1.5.2", .run = invalidNames },
    .{ .name = "create.dot-dot", .spec = "MS-SMB2 3.3.5.9; docs/reference.md, Files, Confinement", .run = dotDot },
    .{ .name = "create.stream-name", .spec = "MS-SMB2 3.3.5.9; docs/reference.md, Files, Confinement", .run = streamName },
    .{ .name = "create.share-modes", .spec = "MS-SMB2 3.3.5.9", .run = shareModes },
    .{ .name = "create.share-delete", .spec = "MS-SMB2 3.3.5.9", .run = shareDelete },
    .{ .name = "create.delete-on-close", .spec = "MS-SMB2 3.3.5.9", .run = deleteOnClose },
    .{ .name = "create.delete-on-close-access", .spec = "MS-SMB2 3.3.5.9", .run = deleteOnCloseAccess },
    .{ .name = "create.delete-pending", .spec = "MS-FSA 2.1.5.1.2", .run = deletePending },
    .{ .name = "create.delete-nonempty-dir", .spec = "MS-FSA 2.1.5.4", .run = deleteNonemptyDir },
    .{ .name = "create.read-only-attribute", .spec = "MS-FSA 2.1.5.1.2.1", .run = readOnlyAttribute },
    .{ .name = "create.zero-access", .spec = "MS-SMB2 3.3.5.9", .run = zeroAccess },
    .{ .name = "create.close-postquery", .spec = "MS-SMB2 3.3.5.10", .run = closePostquery },
    .{ .name = "create.close-twice", .spec = "MS-SMB2 3.3.5.10", .run = closeTwice },
    .{ .name = "create.other-tree-handle", .spec = "MS-SMB2 3.3.5.10", .run = otherTreeHandle },
    .{ .name = "create.tree-disconnect-closes", .spec = "MS-SMB2 3.3.5.8", .run = treeDisconnectCloses },
};

fn newFile(t: *T) !void {
    const sh = try t.scratch();
    const cr = try sh.create("a.txt", .{ .disposition = D.create });
    try t.expectEq(Action.created, cr.action, "CreateAction");
    try t.expectEq(@as(u64, 0), cr.eof, "EndOfFile");
    try t.expect(cr.attributes & proto.Attr.directory == 0, "a new file has attributes 0x{x}", .{cr.attributes});
    try sh.close(cr.fid);
}

fn collision(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    try t.expectStatus(St.object_name_collision, try sh.createStatus("a.txt", .{ .disposition = D.create }));
    try sh.mkdir("d");
    try t.expectStatus(St.object_name_collision, try sh.createStatus("d", .{ .disposition = D.create, .options = Opt.directory_file }));
}

/// OPEN and OVERWRITE need the file to exist.
fn missing(t: *T) !void {
    const sh = try t.scratch();
    try t.expectStatus(St.object_name_not_found, try sh.createStatus("no.txt", .{ .disposition = D.open }));
    try t.expectStatus(St.object_name_not_found, try sh.createStatus("no.txt", .{ .disposition = D.overwrite }));
}

fn missingParent(t: *T) !void {
    const sh = try t.scratch();
    try t.expectStatus(St.object_path_not_found, try sh.createStatus("no\\a.txt", .{ .disposition = D.create }));
    try t.expectStatus(St.object_path_not_found, try sh.createStatus("no\\a.txt", .{ .disposition = D.open }));
    // A file in the middle of a path is not a directory.
    try sh.put("f", "x");
    try t.expectStatus(St.object_path_not_found, try sh.createStatus("f\\a.txt", .{ .disposition = D.open }));
}

/// Each disposition on an existing file and a missing one: the action
/// reported and the size left behind.
fn dispositions(t: *T) !void {
    const sh = try t.scratch();
    const cases = [_]struct { disp: u32, exists: bool, action: u32, eof: u64 }{
        .{ .disp = D.open, .exists = true, .action = Action.opened, .eof = 5 },
        .{ .disp = D.open_if, .exists = true, .action = Action.opened, .eof = 5 },
        .{ .disp = D.overwrite, .exists = true, .action = Action.overwritten, .eof = 0 },
        .{ .disp = D.overwrite_if, .exists = true, .action = Action.overwritten, .eof = 0 },
        .{ .disp = D.supersede, .exists = true, .action = Action.superseded, .eof = 0 },
        .{ .disp = D.create, .exists = false, .action = Action.created, .eof = 0 },
        .{ .disp = D.open_if, .exists = false, .action = Action.created, .eof = 0 },
        .{ .disp = D.overwrite_if, .exists = false, .action = Action.created, .eof = 0 },
        .{ .disp = D.supersede, .exists = false, .action = Action.created, .eof = 0 },
    };
    for (cases, 0..) |cs, i| {
        const name = try t.str("f{d}", .{i});
        if (cs.exists) try sh.put(name, "hello");
        const cr = try sh.create(name, .{ .disposition = cs.disp });
        try sh.close(cr.fid);
        try t.expect(cr.action == cs.action, "disposition {d} on {s} file: CreateAction {d}, want {d}", .{
            cs.disp, if (cs.exists) "an existing" else "a missing", cr.action, cs.action,
        });
        try t.expect(cr.eof == cs.eof, "disposition {d}: EndOfFile {d}, want {d}", .{ cs.disp, cr.eof, cs.eof });
        try t.expectEq(cs.eof, (try sh.get(name)).len, "size after reopening");
    }
}

fn badDisposition(t: *T) !void {
    const sh = try t.scratch();
    try t.expectStatus(St.invalid_parameter, try sh.createStatus("a.txt", .{ .disposition = 6 }));
}

fn directory(t: *T) !void {
    const sh = try t.scratch();
    const cr = try sh.create("d", .{ .disposition = D.create, .options = Opt.directory_file });
    try sh.close(cr.fid);
    try t.expectEq(Action.created, cr.action, "CreateAction");
    try t.expect(cr.attributes & proto.Attr.directory != 0, "attributes 0x{x} lack DIRECTORY", .{cr.attributes});
    // A directory opens without the directory option too.
    const again = try sh.create("d", .{ .access = Access.file_generic_read, .disposition = D.open });
    try sh.close(again.fid);
    try t.expect(again.attributes & proto.Attr.directory != 0, "attributes 0x{x} lack DIRECTORY", .{again.attributes});
    // Directories are made with CREATE or OPEN_IF only.
    try t.expectStatus(St.invalid_parameter, try sh.createStatus("e", .{ .disposition = D.overwrite_if, .options = Opt.directory_file }));
}

fn fileVsDirectory(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("f", "x");
    try sh.mkdir("d");
    try t.expectStatus(St.not_a_directory, try sh.createStatus("f", .{ .disposition = D.open, .options = Opt.directory_file }));
    try t.expectStatus(St.file_is_a_directory, try sh.createStatus("d", .{ .disposition = D.open, .options = Opt.non_directory_file }));
}

fn bothKindOptions(t: *T) !void {
    const sh = try t.scratch();
    try t.expectStatus(St.invalid_parameter, try sh.createStatus("a", .{ .disposition = D.open_if, .options = Opt.directory_file | Opt.non_directory_file }));
}

fn caseInsensitive(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("Mixed.TXT", "abc");
    const cr = try sh.create("mixed.txt", .{ .disposition = D.open });
    try sh.close(cr.fid);
    try t.expectEq(@as(u64, 3), cr.eof, "EndOfFile");
    try t.expectStatus(St.object_name_collision, try sh.createStatus("MIXED.txt", .{ .disposition = D.create }));
}

fn unicodeName(t: *T) !void {
    const sh = try t.scratch();
    const name = "caf\u{e9} \u{65e5}\u{672c} \u{1f600}.txt";
    try sh.put(name, "unicode");
    try t.expect(std.mem.eql(u8, "unicode", try sh.get(name)), "read back differs", .{});
    const entries = try sh.list("", .{ .pattern = name });
    try t.expectEq(@as(usize, 1), entries.len, "matching entries");
    try t.expect(std.mem.eql(u8, name, entries[0].name), "listed as {s}", .{entries[0].name});
}

/// Characters no Windows file name may hold.
fn invalidNames(t: *T) !void {
    const sh = try t.scratch();
    for ([_][]const u8{ "a*b", "a?b", "a<b", "a>b", "a|b", "a\"b", "a\x01b" }) |name| {
        const s = try sh.createStatus(name, .{ .disposition = D.create });
        if (s != St.object_name_invalid) return t.fail("name {f}: want OBJECT_NAME_INVALID, got {s} (0x{x:0>8})", .{ std.zig.fmtString(name), St.name(s), s });
    }
}

/// zsmbd refuses `..` anywhere rather than resolving it.
fn dotDot(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    try sh.mkdir("d");
    try t.expectStatus(St.object_name_invalid, try sh.createStatus("d\\..\\a.txt", .{ .disposition = D.create }));
    try t.expectStatus(St.object_name_invalid, try sh.createStatus("..", .{ .disposition = D.open }));
}

/// Named streams are refused; `::$DATA` is the file itself.
fn streamName(t: *T) !void {
    try t.only(.zsmbd);
    const sh = try t.scratch();
    try sh.put("a.txt", "abc");
    try t.expectStatus(St.object_name_invalid, try sh.createStatus("a.txt:s", .{ .disposition = D.open_if }));
    const cr = try sh.create("a.txt::$DATA", .{ .disposition = D.open });
    try sh.close(cr.fid);
    try t.expectEq(@as(u64, 3), cr.eof, "EndOfFile");
}

/// A second open must fit the first's sharing, and the first must fit the
/// second's.
fn shareModes(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    const rw = Access.read_data | Access.write_data;
    const first = try sh.open("a.txt", .{ .access = rw, .share = Share.read, .disposition = D.open });
    // Writing is not shared.
    try t.expectStatus(St.sharing_violation, try sh.createStatus("a.txt", .{ .access = Access.write_data, .share = Share.read | Share.write, .disposition = D.open }));
    // Reading is, but the second open must share writing with the first.
    try t.expectStatus(St.sharing_violation, try sh.createStatus("a.txt", .{ .access = Access.read_data, .share = Share.read, .disposition = D.open }));
    try t.expectStatus(St.success, try sh.createStatus("a.txt", .{ .access = Access.read_data, .share = Share.read | Share.write, .disposition = D.open }));
    // Attributes alone never conflict.
    try t.expectStatus(St.success, try sh.createStatus("a.txt", .{ .access = Access.read_attributes, .share = 0, .disposition = D.open }));
    // Another connection sees the same.
    const other = try t.session();
    const tc = try other.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const r = try other.create(tc.treeId(), try sh.path("a.txt"), .{ .access = Access.write_data, .share = Share.read | Share.write, .disposition = D.open });
    defer r.deinit();
    try t.expectStatus(St.sharing_violation, r.status());
    try sh.close(first);
    try t.expectStatus(St.success, try sh.createStatus("a.txt", .{ .access = rw, .share = 0, .disposition = D.open }));
}

fn shareDelete(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    const first = try sh.open("a.txt", .{ .access = Access.read_data, .share = Share.read | Share.write, .disposition = D.open });
    defer sh.close(first) catch {};
    try t.expectStatus(St.sharing_violation, try sh.createStatus("a.txt", .{ .access = Access.delete, .disposition = D.open }));
}

fn deleteOnClose(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    const fid = try sh.open("a.txt", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open, .options = Opt.delete_on_close });
    try sh.close(fid);
    try t.expectStatus(St.object_name_not_found, try sh.createStatus("a.txt", .{ .disposition = D.open }));
    // A directory, too.
    try sh.mkdir("d");
    const dfid = try sh.open("d", .{ .access = Access.delete | Access.read_attributes, .disposition = D.open, .options = Opt.delete_on_close | Opt.directory_file });
    try sh.close(dfid);
    try t.expectStatus(St.object_name_not_found, try sh.createStatus("d", .{ .disposition = D.open }));
    // And a file made with it never outlives its handle.
    const nfid = try sh.open("n.txt", .{ .disposition = D.create, .options = Opt.delete_on_close });
    try sh.close(nfid);
    try t.expectStatus(St.object_name_not_found, try sh.createStatus("n.txt", .{ .disposition = D.open }));
}

fn deleteOnCloseAccess(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    try t.expectStatus(St.access_denied, try sh.createStatus("a.txt", .{ .access = Access.read_data, .disposition = D.open, .options = Opt.delete_on_close }));
    try t.expectStatus(St.success, try sh.createStatus("a.txt", .{ .disposition = D.open }));
}

/// Once delete is pending, new opens fail until the last handle closes.
fn deletePending(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    const keep = try sh.open("a.txt", .{ .access = Access.read_data, .disposition = D.open });
    const del = try sh.open("a.txt", .{ .access = Access.delete, .disposition = D.open, .options = Opt.delete_on_close });
    try sh.close(del);
    try t.expectStatus(St.delete_pending, try sh.createStatus("a.txt", .{ .access = Access.read_data, .disposition = D.open }));
    try sh.close(keep);
    try t.expectStatus(St.object_name_not_found, try sh.createStatus("a.txt", .{ .disposition = D.open }));
}

fn deleteNonemptyDir(t: *T) !void {
    const sh = try t.scratch();
    try sh.mkdir("d");
    try sh.put("d\\a.txt", "x");
    const r = try sh.createRaw("d", .{ .access = Access.delete, .disposition = D.open, .options = Opt.delete_on_close | Opt.directory_file });
    defer r.deinit();
    if (r.status() == St.success) {
        // Windows refuses at open; a server may instead keep the directory
        // when the handle closes. Either way it must survive.
        try sh.close(cl.Created.parse(r).?.fid);
    } else try t.expectStatus(St.directory_not_empty, r.status());
    try t.expectEq(@as(usize, "x".len), (try sh.get("d\\a.txt")).len, "file in the directory");
}

fn readOnlyAttribute(t: *T) !void {
    const sh = try t.scratch();
    const cr = try sh.create("ro.txt", .{ .disposition = D.create, .attributes = proto.Attr.readonly });
    try sh.close(cr.fid);
    const again = try sh.create("ro.txt", .{ .access = Access.file_generic_read, .disposition = D.open });
    try sh.close(again.fid);
    try t.expect(again.attributes & proto.Attr.readonly != 0, "attributes 0x{x} lack READONLY", .{again.attributes});
    try t.expectStatus(St.access_denied, try sh.createStatus("ro.txt", .{ .access = Access.write_data, .disposition = D.open }));
    try t.expectStatus(St.cannot_delete, try sh.createStatus("ro.txt", .{ .access = Access.delete, .disposition = D.open, .options = Opt.delete_on_close }));
    // Overwriting truncates, whatever access is asked for.
    try t.expectStatus(St.access_denied, try sh.createStatus("ro.txt", .{ .access = Access.read_attributes, .disposition = D.overwrite }));
}

/// An open asking for no access at all SHOULD fail (Windows's do).
fn zeroAccess(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    try t.expectStatus(St.access_denied, try sh.createStatus("a.txt", .{ .access = 0, .disposition = D.open }));
}

fn closePostquery(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a.txt", .{ .disposition = D.create });
    try sh.write(fid, 0, "0123456789");
    const r = try sh.c.close(sh.tree, fid, true);
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    const b = r.body();
    try t.expect(b.len >= 60, "CLOSE response is {d} bytes", .{b.len});
    try t.expectEq(@as(u16, 60), cl.get16(b, 0), "StructureSize");
    try t.expectEq(@as(u16, 1), cl.get16(b, 2), "Flags");
    try t.expectEq(@as(u64, 10), cl.get64(b, 48), "EndOfFile");
    try t.expect(cl.get64(b, 24) != 0, "LastWriteTime is zero", .{});

    const fid2 = try sh.open("a.txt", .{ .disposition = D.open });
    const plain = try sh.c.close(sh.tree, fid2, false);
    defer plain.deinit();
    try t.expectStatus(St.success, plain.status());
    try t.expect(std.mem.allEqual(u8, plain.body()[2..60], 0), "CLOSE without postquery returned attributes", .{});
}

fn closeTwice(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a.txt", .{ .disposition = D.create });
    try sh.close(fid);
    const r = try sh.c.close(sh.tree, fid, false);
    defer r.deinit();
    try t.expectStatus(St.file_closed, r.status());
    // A handle that never existed.
    const bogus = try sh.c.close(sh.tree, .{ .persistent = 0x1234, .volatile_ = 0x5678 }, false);
    defer bogus.deinit();
    try t.expectStatus(St.file_closed, bogus.status());
}

/// A handle belongs to the tree that opened it.
fn otherTreeHandle(t: *T) !void {
    const sh = try t.scratch();
    const fid = try sh.open("a.txt", .{ .disposition = D.create });
    const tc = try sh.c.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const r = try sh.c.close(tc.treeId(), fid, false);
    defer r.deinit();
    try t.expectStatus(St.file_closed, r.status());
    try sh.close(fid);
}

fn treeDisconnectCloses(t: *T) !void {
    const sh = try t.scratch();
    try sh.put("a.txt", "x");
    const tc = try sh.c.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const tree = tc.treeId();
    const r = try sh.c.create(tree, try sh.path("a.txt"), .{ .access = Access.read_data | Access.write_data, .share = 0, .disposition = D.open });
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    try t.expectStatus(St.sharing_violation, try sh.createStatus("a.txt", .{ .access = Access.read_data, .disposition = D.open }));
    const d = try sh.c.treeDisconnect(tree);
    defer d.deinit();
    try t.expectStatus(St.success, d.status());
    try t.expectStatus(St.success, try sh.createStatus("a.txt", .{ .access = Access.read_data, .disposition = D.open }));
}
