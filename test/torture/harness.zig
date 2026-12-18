//! What a test sees: the target (`Env`), a `T` that opens clients and
//! records failures, and the `Test` entry the suites list.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const proto = @import("proto");
const client = @import("client.zig");

/// The server a run is judged against. A test names the behavior it expects
/// of `zsmbd` and skips under another profile when that behavior is
/// zsmbd's own choice.
pub const Profile = enum { zsmbd, samba, windows };

pub const Env = struct {
    gpa: Allocator,
    io: Io,
    addr: net.IpAddress,
    /// The host part of share paths.
    host: []const u8,
    /// A disk share the user can read and write.
    share: []const u8,
    /// Another such share, for tests across shares; null skips them.
    share2: ?[]const u8 = null,
    user: []const u8,
    password: []const u8,
    profile: Profile,
    timeout_s: u32 = 5,
};

pub const Test = struct {
    /// `suite.name`.
    name: []const u8,
    /// The specification section the test checks.
    spec: []const u8,
    run: *const fn (*T) anyerror!void,
};

pub const T = struct {
    env: *const Env,
    gpa: Allocator,
    name: []const u8,
    /// Paths and other small allocations that last the test.
    arena: std.heap.ArenaAllocator,
    clients: std.ArrayList(*client.Client) = .empty,
    /// Scratch directories to remove when the test ends.
    scratches: std.ArrayList([]const u8) = .empty,
    failure: ?[]u8 = null,

    pub fn init(env: *const Env, name: []const u8) T {
        return .{ .env = env, .gpa = env.gpa, .name = name, .arena = .init(env.gpa) };
    }

    /// Closes the test's connections first, so their handles don't keep
    /// the scratch directories in use.
    pub fn deinit(t: *T) void {
        for (t.clients.items) |c| c.deinit();
        if (t.scratches.items.len > 0) t.cleanup();
        t.clients.deinit(t.gpa);
        t.scratches.deinit(t.gpa);
        t.arena.deinit();
        if (t.failure) |f| t.gpa.free(f);
    }

    /// Removes the scratch directories over a connection of its own, since
    /// the test's may be broken. Failures are ignored.
    fn cleanup(t: *T) void {
        const c = client.Client.connect(t.gpa, t.env.io, t.env.addr, t.env.timeout_s) catch return;
        defer c.deinit();
        const n = c.negotiate(.{}) catch return;
        n.deinit();
        const res = c.login(t.env.user, t.env.password) catch return;
        if (res.status != proto.Status.success) return;
        const r = c.treeConnect(t.env.host, t.env.share) catch return;
        defer r.deinit();
        if (r.status() != proto.Status.success) return;
        for (t.scratches.items) |dir| removeTree(t.gpa, c, r.treeId(), dir) catch {};
    }

    pub fn str(t: *T, comptime f: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(t.arena.allocator(), f, args);
    }

    /// A logged-on connection to the share and an empty directory of the
    /// test's own on it, removed when the test ends.
    pub fn scratch(t: *T) !Share {
        return t.scratchWith(.{});
    }

    /// `scratch`, negotiated with `o`.
    pub fn scratchWith(t: *T, o: client.NegotiateOptions) !Share {
        const c = try t.negotiatedWith(o);
        const res = try c.login(t.env.user, t.env.password);
        try t.expectStatus(proto.Status.success, res.status);
        const r = try c.treeConnect(t.env.host, t.env.share);
        defer r.deinit();
        try t.expectStatus(proto.Status.success, r.status());
        var rnd: [4]u8 = undefined;
        t.env.io.random(&rnd);
        const dir = try t.str("zsmbt-{s}-{x}", .{ t.name, rnd });
        const sh: Share = .{ .t = t, .c = c, .tree = r.treeId(), .dir = dir };
        const fid = try sh.open("", .{ .disposition = proto.Disposition.create, .options = proto.CreateOptions.directory_file });
        try t.scratches.append(t.gpa, dir);
        try sh.close(fid);
        return sh;
    }

    // ------------------------------------------------------------ clients

    /// A connection with nothing sent.
    pub fn dial(t: *T) !*client.Client {
        const c = try client.Client.connect(t.gpa, t.env.io, t.env.addr, t.env.timeout_s);
        errdefer c.deinit();
        try t.clients.append(t.gpa, c);
        return c;
    }

    /// A connection after a successful NEGOTIATE.
    pub fn negotiated(t: *T) !*client.Client {
        return t.negotiatedWith(.{});
    }

    /// A connection after a successful NEGOTIATE with `o`.
    pub fn negotiatedWith(t: *T, o: client.NegotiateOptions) !*client.Client {
        const c = try t.dial();
        const r = try c.negotiate(o);
        defer r.deinit();
        try t.expectStatus(proto.Status.success, r.status());
        return c;
    }

    /// A logged-on connection.
    pub fn session(t: *T) !*client.Client {
        const c = try t.negotiated();
        const res = try c.login(t.env.user, t.env.password);
        try t.expectStatus(proto.Status.success, res.status);
        return c;
    }

    // ------------------------------------------------------------ outcomes

    /// Skips the test unless the run is judged against `p`.
    pub fn only(t: *T, p: Profile) !void {
        if (t.env.profile != p) return error.SkipTest;
    }

    pub fn fail(t: *T, comptime fmt: []const u8, args: anytype) error{TestFailed} {
        if (t.failure) |f| t.gpa.free(f);
        t.failure = std.fmt.allocPrint(t.gpa, fmt, args) catch null;
        return error.TestFailed;
    }

    pub fn expect(t: *T, ok: bool, comptime fmt: []const u8, args: anytype) !void {
        if (!ok) return t.fail(fmt, args);
    }

    pub fn expectEq(t: *T, want: anytype, got: @TypeOf(want), what: []const u8) !void {
        if (want != got) return t.fail("{s}: want {any}, got {any}", .{ what, want, got });
    }

    pub fn expectStatus(t: *T, want: u32, got: u32) !void {
        if (want != got) return t.fail("status: want {s} (0x{x:0>8}), got {s} (0x{x:0>8})", .{
            proto.Status.name(want), want, proto.Status.name(got), got,
        });
    }

    /// Frames each client saw, newest last.
    pub fn writeTrace(t: *T, w: *Io.Writer) !void {
        for (t.clients.items, 0..) |c, i| {
            try w.print("  connection {d}:\n", .{i + 1});
            try c.writeTrace(w);
        }
    }
};

/// A test's directory on the share and the connection that made it. Names
/// are relative to the directory; "" is the directory itself.
pub const Share = struct {
    t: *T,
    c: *client.Client,
    tree: u32,
    dir: []const u8,

    /// `name` inside the directory, as a share-relative path.
    pub fn path(sh: Share, name: []const u8) ![]const u8 {
        if (name.len == 0) return sh.dir;
        return sh.t.str("{s}\\{s}", .{ sh.dir, name });
    }

    /// CREATE, whatever the outcome; the caller frees the reply.
    pub fn createRaw(sh: Share, name: []const u8, o: client.OpenOptions) !client.Reply {
        return sh.c.create(sh.tree, try sh.path(name), o);
    }

    /// CREATE's status (and closes any handle it opened).
    pub fn createStatus(sh: Share, name: []const u8, o: client.OpenOptions) !u32 {
        const r = try sh.createRaw(name, o);
        defer r.deinit();
        if (r.status() == proto.Status.success) {
            if (client.Created.parse(r)) |cr| {
                const x = try sh.c.close(sh.tree, cr.fid, false);
                x.deinit();
            }
        }
        return r.status();
    }

    /// CREATE that must succeed; returns its response's fields.
    pub fn create(sh: Share, name: []const u8, o: client.OpenOptions) !client.Created {
        const r = try sh.createRaw(name, o);
        defer r.deinit();
        try sh.t.expectStatus(proto.Status.success, r.status());
        return client.Created.parse(r) orelse return sh.t.fail("CREATE response is {d} bytes", .{r.body().len});
    }

    /// CREATE that must succeed; returns the handle.
    pub fn open(sh: Share, name: []const u8, o: client.OpenOptions) !client.FileId {
        return (try sh.create(name, o)).fid;
    }

    pub fn close(sh: Share, fid: client.FileId) !void {
        const r = try sh.c.close(sh.tree, fid, false);
        defer r.deinit();
        try sh.t.expectStatus(proto.Status.success, r.status());
    }

    /// WRITE that must write all of `data`.
    pub fn write(sh: Share, fid: client.FileId, off: u64, data: []const u8) !void {
        const r = try sh.c.write(sh.tree, fid, off, data, .{});
        defer r.deinit();
        try sh.t.expectStatus(proto.Status.success, r.status());
        const b = r.body();
        try sh.t.expect(b.len >= 8, "WRITE response is {d} bytes", .{b.len});
        try sh.t.expectEq(@as(u32, @intCast(data.len)), client.get32(b, 4), "WRITE count");
    }

    /// A file named `name` holding `data`, made anew.
    pub fn put(sh: Share, name: []const u8, data: []const u8) !void {
        const fid = try sh.open(name, .{ .disposition = proto.Disposition.overwrite_if });
        if (data.len > 0) try sh.write(fid, 0, data);
        try sh.close(fid);
    }

    /// A directory named `name`, made anew.
    pub fn mkdir(sh: Share, name: []const u8) !void {
        try sh.close(try sh.open(name, .{ .disposition = proto.Disposition.create, .options = proto.CreateOptions.directory_file }));
    }

    /// READ that must succeed; returns the data, owned by the test.
    pub fn read(sh: Share, fid: client.FileId, off: u64, len: u32) ![]const u8 {
        const r = try sh.c.read(sh.tree, fid, off, len, .{});
        defer r.deinit();
        try sh.t.expectStatus(proto.Status.success, r.status());
        return sh.t.arena.allocator().dupe(u8, try readData(sh.t, r));
    }

    /// The whole of file `name`, owned by the test.
    pub fn get(sh: Share, name: []const u8) ![]const u8 {
        const cr = try sh.create(name, .{ .access = proto.Access.file_generic_read, .disposition = proto.Disposition.open });
        defer sh.close(cr.fid) catch {};
        if (cr.eof == 0) return "";
        return sh.read(cr.fid, 0, @intCast(cr.eof));
    }

    /// QUERY_INFO that must succeed; returns the data, owned by the test.
    pub fn query(sh: Share, fid: client.FileId, class: u8, o: client.QueryInfoOptions) ![]const u8 {
        const r = try sh.c.queryInfo(sh.tree, fid, class, o);
        defer r.deinit();
        try sh.t.expectStatus(proto.Status.success, r.status());
        const data = client.infoData(r) orelse return sh.t.fail("QUERY_INFO data lies outside the response", .{});
        return sh.t.arena.allocator().dupe(u8, data);
    }

    /// QUERY_INFO's status.
    pub fn queryStatus(sh: Share, fid: client.FileId, class: u8, o: client.QueryInfoOptions) !u32 {
        const r = try sh.c.queryInfo(sh.tree, fid, class, o);
        defer r.deinit();
        return r.status();
    }

    /// SET_INFO of a file class; returns the status.
    pub fn setInfo(sh: Share, fid: client.FileId, class: u8, data: []const u8) !u32 {
        const r = try sh.c.setInfo(sh.tree, fid, class, data);
        defer r.deinit();
        return r.status();
    }

    /// Renames the open file to `to` (relative to the scratch directory);
    /// returns the status.
    pub fn rename(sh: Share, fid: client.FileId, to: []const u8, replace: bool) !u32 {
        const info = try client.renameInfo(sh.t.gpa, replace, 0, try sh.path(to));
        defer sh.t.gpa.free(info);
        return sh.setInfo(fid, proto.FileInfo.rename, info);
    }

    /// Whether `name` exists.
    pub fn exists(sh: Share, name: []const u8) !bool {
        const s = try sh.createStatus(name, .{ .access = proto.Access.read_attributes, .disposition = proto.Disposition.open });
        if (s == proto.Status.object_name_not_found) return false;
        try sh.t.expectStatus(proto.Status.success, s);
        return true;
    }

    /// Every entry of directory `name` matching `pattern`, in the server's
    /// order, read in calls of `out_len` bytes until NO_MORE_FILES.
    pub fn list(sh: Share, name: []const u8, o: client.QueryDirOptions) ![]client.DirEntry {
        const fid = try sh.open(name, .{ .access = proto.Access.file_generic_read, .disposition = proto.Disposition.open, .options = proto.CreateOptions.directory_file });
        defer sh.close(fid) catch {};
        return sh.listOpen(fid, o);
    }

    /// Like `list`, on an open directory, continuing its scan.
    pub fn listOpen(sh: Share, fid: client.FileId, o: client.QueryDirOptions) ![]client.DirEntry {
        const a = sh.t.arena.allocator();
        var out: std.ArrayList(client.DirEntry) = .empty;
        var q = o;
        while (true) {
            const r = try sh.c.queryDirectory(sh.tree, fid, q);
            defer r.deinit();
            if (r.status() == proto.Status.no_more_files) break;
            try sh.t.expectStatus(proto.Status.success, r.status());
            client.parseDir(a, r, o.class, &out) catch |e| return sh.t.fail("QUERY_DIRECTORY entries: {s}", .{@errorName(e)});
            q.flags &= ~proto.QueryDirFlags.restart_scans;
        }
        return out.items;
    }
};

/// The data of a successful READ response.
pub fn readData(t: *T, r: client.Reply) ![]const u8 {
    const b = r.body();
    try t.expect(b.len >= 16, "READ response is {d} bytes", .{b.len});
    return r.at(b[2], client.get32(b, 4)) orelse return t.fail("READ data lies outside the response", .{});
}

/// Deletes `path` and, if it is a directory, everything in it.
fn removeTree(gpa: Allocator, c: *client.Client, tree: u32, path: []const u8) !void {
    const St = proto.Status;
    const r = try c.create(tree, path, .{ .access = proto.Access.file_generic_read, .disposition = proto.Disposition.open });
    const cr = client.Created.parse(r);
    const status = r.status();
    r.deinit();
    if (status != St.success) return;
    const fid = (cr orelse return).fid;
    if (cr.?.attributes & proto.Attr.directory != 0) {
        var entries: std.ArrayList(client.DirEntry) = .empty;
        defer {
            for (entries.items) |e| gpa.free(e.name);
            entries.deinit(gpa);
        }
        while (true) {
            const q = try c.queryDirectory(tree, fid, .{ .class = proto.FileInfo.names });
            defer q.deinit();
            if (q.status() != St.success) break;
            try client.parseDir(gpa, q, proto.FileInfo.names, &entries);
        }
        (try c.close(tree, fid, false)).deinit();
        for (entries.items) |e| {
            if (std.mem.eql(u8, e.name, ".") or std.mem.eql(u8, e.name, "..")) continue;
            const child = try std.fmt.allocPrint(gpa, "{s}\\{s}", .{ path, e.name });
            defer gpa.free(child);
            try removeTree(gpa, c, tree, child);
        }
    } else (try c.close(tree, fid, false)).deinit();

    const del: client.OpenOptions = .{ .access = proto.Access.delete | proto.Access.read_attributes | proto.Access.write_attributes, .disposition = proto.Disposition.open, .options = proto.CreateOptions.delete_on_close };
    var d = try c.create(tree, path, del);
    if (d.status() == St.cannot_delete) {
        // Read-only: clear the attribute, then try again.
        d.deinit();
        const w = try c.create(tree, path, .{ .access = proto.Access.write_attributes, .disposition = proto.Disposition.open });
        defer w.deinit();
        const wc = client.Created.parse(w) orelse return;
        var basic: [40]u8 = @splat(0);
        std.mem.writeInt(u32, basic[32..36], proto.Attr.normal, .little);
        (try c.setInfo(tree, wc.fid, proto.FileInfo.basic, &basic)).deinit();
        (try c.close(tree, wc.fid, false)).deinit();
        d = try c.create(tree, path, del);
    }
    defer d.deinit();
    if (client.Created.parse(d)) |dc| if (d.status() == St.success) (try c.close(tree, dc.fid, false)).deinit();
}
