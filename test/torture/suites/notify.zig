//! CHANGE_NOTIFY and CANCEL (MS-SMB2 3.3.5.19, 3.3.5.16): every pending
//! notify gets exactly one final response, on a change, on CLOSE, on
//! TREE_DISCONNECT, on LOGOFF, and on CANCEL. A client waits for that
//! response (macOS's unmount does, in the kernel), so a missing one hangs it.

const std = @import("std");
const proto = @import("proto");
const cl = @import("../client.zig");
const h = @import("../harness.zig");
const T = h.T;
const St = proto.Status;
const D = proto.Disposition;
const Access = proto.Access;

pub const tests = [_]h.Test{
    .{ .name = "notify.pending", .spec = "MS-SMB2 3.3.5.19", .run = pending },
    .{ .name = "notify.change", .spec = "MS-SMB2 3.3.5.19", .run = change },
    .{ .name = "notify.change-other-connection", .spec = "MS-SMB2 3.3.5.19", .run = changeOtherConnection },
    .{ .name = "notify.watch-tree", .spec = "MS-SMB2 3.3.5.19", .run = watchTree },
    .{ .name = "notify.close", .spec = "MS-SMB2 3.3.5.10", .run = close },
    .{ .name = "notify.tree-disconnect", .spec = "MS-SMB2 3.3.5.8", .run = treeDisconnect },
    .{ .name = "notify.logoff", .spec = "MS-SMB2 3.3.5.6", .run = logoff },
    .{ .name = "notify.cancel", .spec = "MS-SMB2 3.3.5.16", .run = cancel },
    .{ .name = "notify.cancel-unsigned", .spec = "MS-SMB2 3.3.5.16", .run = cancelUnsigned },
    .{ .name = "notify.cancel-no-session", .spec = "MS-SMB2 3.3.5.16", .run = cancelNoSession },
    .{ .name = "notify.cancel-unknown", .spec = "MS-SMB2 3.3.5.16", .run = cancelUnknown },
    .{ .name = "notify.cancel-after-final", .spec = "MS-SMB2 3.3.5.16", .run = cancelAfterFinal },
    .{ .name = "notify.gmac", .spec = "MS-SMB2 3.3.4.1.1, 3.1.4.1", .run = gmac },
};

const dir_open: cl.OpenOptions = .{ .access = Access.file_generic_read, .disposition = D.open, .options = proto.CreateOptions.directory_file };

const Watch = struct {
    fid: cl.FileId,
    /// The CHANGE_NOTIFY's message ID.
    id: u64,
    async_id: u64,
};

/// A CHANGE_NOTIFY pending on directory `name`, with its interim response
/// checked.
fn watch(t: *T, sh: h.Share, name: []const u8, o: cl.NotifyOptions) !Watch {
    const fid = try sh.open(name, dir_open);
    const id = sh.c.next_id;
    const r = try sh.c.changeNotify(sh.tree, fid, o);
    defer r.deinit();
    try t.expectStatus(St.pending, r.status());
    const async_id = r.asyncId() orelse return t.fail("the interim response is not flagged async", .{});
    try t.expect(async_id != 0, "AsyncId is 0", .{});
    return .{ .fid = fid, .id = id, .async_id = async_id };
}

/// The final response to CHANGE_NOTIFY `id`, which must come.
fn expectFinal(t: *T, c: *cl.Client, id: u64, want: u32) !void {
    const r = c.final(id) catch |e| switch (e) {
        error.Timeout => return t.fail("no final response to CHANGE_NOTIFY {d}; a client would wait forever", .{id}),
        else => return e,
    };
    defer r.deinit();
    try t.expectStatus(want, r.status());
    try t.expect(r.asyncId() != null, "the final response is not flagged async", .{});
}

/// A change's final response: records, or "enumerate the directory".
fn expectChanged(t: *T, c: *cl.Client, id: u64) !void {
    const r = c.final(id) catch |e| switch (e) {
        error.Timeout => return t.fail("no final response to CHANGE_NOTIFY {d} after a change", .{id}),
        else => return e,
    };
    defer r.deinit();
    const s = r.status();
    try t.expect(s == St.success or s == St.notify_enum_dir, "status: want SUCCESS or NOTIFY_ENUM_DIR, got {s} (0x{x:0>8})", .{ St.name(s), s });
}

/// Nothing arrived beyond what the test waited for: an ECHO's response is
/// the only one left.
fn expectQuiet(t: *T, c: *cl.Client) !void {
    const r = try c.echo();
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    if (c.stash.items.len > 0) {
        const x = c.stash.items[0];
        return t.fail("an extra response to message {d}: {s}", .{ x.messageId(), St.name(x.status()) });
    }
}

fn pending(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    try sh.close(w.fid);
    try expectFinal(t, sh.c, w.id, St.notify_cleanup);
    try expectQuiet(t, sh.c);
}

fn change(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    try sh.put("hal9000.txt", "I'm sorry, Dave.");
    try expectChanged(t, sh.c, w.id);
    // Completed once: closing the handle sends nothing more for it.
    try sh.close(w.fid);
    try expectQuiet(t, sh.c);
}

fn changeOtherConnection(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    const c2 = try t.session();
    const tc = try c2.treeConnect(t.env.host, t.env.share);
    defer tc.deinit();
    try t.expectStatus(St.success, tc.status());
    const other: h.Share = .{ .t = t, .c = c2, .tree = tc.treeId(), .dir = sh.dir };
    try other.put("art.txt", "perihelion");
    try expectChanged(t, sh.c, w.id);
    try sh.close(w.fid);
    try expectQuiet(t, sh.c);
}

fn watchTree(t: *T) !void {
    const sh = try t.scratch();
    try sh.mkdir("sub");
    const w = try watch(t, sh, "", .{ .watch_tree = true });
    try sh.put("sub\\deep.txt", "x");
    try expectChanged(t, sh.c, w.id);
    try sh.close(w.fid);
    try expectQuiet(t, sh.c);
}

fn close(t: *T) !void {
    const sh = try t.scratch();
    try sh.mkdir("a");
    try sh.mkdir("b");
    const wa = try watch(t, sh, "a", .{});
    const wb = try watch(t, sh, "b", .{});
    try sh.close(wa.fid);
    try expectFinal(t, sh.c, wa.id, St.notify_cleanup);
    // Another handle's notify stays pending until its own CLOSE.
    try t.expect(for (sh.c.stash.items) |r| {
        if (r.messageId() == wb.id) break false;
    } else true, "closing one handle completed another's notify", .{});
    try sh.close(wb.fid);
    try expectFinal(t, sh.c, wb.id, St.notify_cleanup);
    try expectQuiet(t, sh.c);
}

fn treeDisconnect(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    const r = try sh.c.treeDisconnect(sh.tree);
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    try expectFinal(t, sh.c, w.id, St.notify_cleanup);
    try expectQuiet(t, sh.c);
}

fn logoff(t: *T) !void {
    const sh = try t.scratch();
    try sh.mkdir("a");
    try sh.mkdir("b");
    const ws = [_]Watch{
        try watch(t, sh, "", .{}),
        try watch(t, sh, "a", .{}),
        try watch(t, sh, "b", .{ .watch_tree = true }),
    };
    const r = try sh.c.logoff();
    defer r.deinit();
    try t.expectStatus(St.success, r.status());
    for (ws) |w| try expectFinal(t, sh.c, w.id, St.notify_cleanup);
}

fn cancel(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    try sh.c.cancel(w.id, w.async_id, .{});
    try expectFinal(t, sh.c, w.id, St.cancelled);
    try sh.close(w.fid);
    try expectQuiet(t, sh.c);
}

/// Only a CANCEL flagged signed is verified, even when the session signs.
fn cancelUnsigned(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    try sh.c.cancel(w.id, w.async_id, .{ .sign = false });
    try expectFinal(t, sh.c, w.id, St.cancelled);
    try sh.close(w.fid);
    try expectQuiet(t, sh.c);
}

/// The target is found by its async ID on the connection, whatever
/// session the CANCEL names.
fn cancelNoSession(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    try sh.c.cancel(w.id, w.async_id, .{ .sign = false, .session_id = 0 });
    try expectFinal(t, sh.c, w.id, St.cancelled);
    try sh.close(w.fid);
    try expectQuiet(t, sh.c);
}

fn cancelUnknown(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    try sh.c.cancel(w.id + 1000, w.async_id + 1000, .{});
    try expectQuiet(t, sh.c);
    try sh.close(w.fid);
    try expectFinal(t, sh.c, w.id, St.notify_cleanup);
    try expectQuiet(t, sh.c);
}

fn cancelAfterFinal(t: *T) !void {
    const sh = try t.scratch();
    const w = try watch(t, sh, "", .{});
    try sh.close(w.fid);
    try expectFinal(t, sh.c, w.id, St.notify_cleanup);
    try sh.c.cancel(w.id, w.async_id, .{});
    try expectQuiet(t, sh.c);
}

/// Under AES-GMAC signing, the final responses of a change and of a
/// CANCEL (whose nonce sets a bit of its own, as it shares its target's
/// MessageId) are signed, and verify (as the client reads each). The interims go unchecked: the server SHOULD NOT
/// sign them (MS-SMB2 3.3.4.2), which conn.zig's own tests hold zsmbd to.
fn gmac(t: *T) !void {
    const sh = try t.scratchWith(.{ .signing_algs = &.{ proto.SigningAlg.aes_gmac, proto.SigningAlg.aes_cmac } });
    try t.expectEq(@as(?u16, proto.SigningAlg.aes_gmac), sh.c.neg.signing_alg, "signing algorithm");
    for ([_]bool{ false, true }) |cancelled| {
        const fid = try sh.open("", dir_open);
        const id = sh.c.next_id;
        const interim = try sh.c.changeNotify(sh.tree, fid, .{});
        defer interim.deinit();
        try t.expectStatus(St.pending, interim.status());
        const async_id = interim.asyncId() orelse return t.fail("the interim response is not flagged async", .{});
        if (cancelled) try sh.c.cancel(id, async_id, .{}) else try sh.put("hal9000.txt", "I'm sorry, Dave.");
        const r = sh.c.final(id) catch |e| switch (e) {
            error.Timeout => return t.fail("no final response to CHANGE_NOTIFY {d}", .{id}),
            else => return e,
        };
        defer r.deinit();
        const s = r.status();
        if (cancelled) try t.expectStatus(St.cancelled, s) else try t.expect(s == St.success or s == St.notify_enum_dir, "status: want SUCCESS or NOTIFY_ENUM_DIR, got {s} (0x{x:0>8})", .{ St.name(s), s });
        try t.expect(r.signed(), "the final response is not signed", .{});
        try sh.close(fid);
    }
    try expectQuiet(t, sh.c);
}
