//! The activity view as JSON: the one serializer of `Server.activity`'s
//! snapshot, for zsmbd's control socket (`list activity`, which the web
//! console passes to its page unread) and C hosts (`smbd_activity_json`).
//! The server itself knows no JSON; it bounds its snapshot by the sizes
//! here, so the JSON stays within what readers take.

const std = @import("std");
const Io = std.Io;
const server = @import("server.zig");
const Activity = server.Activity;

/// What a session row and a tree row take in the JSON, their names aside
/// (`textBytes`), at most.
pub const session_row_bytes = 128;
pub const tree_row_bytes = 80;

/// The most bytes `s` takes as a JSON string's contents (`Text`): `"` and
/// `\` escaped in two, control characters in six, and each byte of an
/// invalid UTF-8 sequence replaced by U+FFFD in three.
pub fn textBytes(s: []const u8) usize {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const len = seqLen(s[i..]) orelse {
            n += replacement.len;
            i += 1;
            continue;
        };
        const b = s[i];
        n += if (b == '"' or b == '\\') 2 else if (b < 0x20 or b == 0x7f) 6 else len;
        i += len;
    }
    return n;
}

/// What stands for each byte of an invalid UTF-8 sequence.
const replacement = "\u{FFFD}";

/// The length of the valid UTF-8 sequence `s` starts with; null when it
/// starts with an invalid one (a stray, overlong, surrogate, or cut short).
fn seqLen(s: []const u8) ?usize {
    const n = std.unicode.utf8ByteSequenceLength(s[0]) catch return null;
    if (n > s.len) return null;
    _ = std.unicode.utf8Decode(s[0..n]) catch return null;
    return n;
}

/// Text written as a JSON string whatever its bytes: `std.json` writes
/// invalid UTF-8 as an array of numbers, which would change the field's
/// type and size, so each byte of an invalid sequence becomes U+FFFD.
const Text = struct {
    s: []const u8,

    pub fn jsonStringify(t: Text, j: *std.json.Stringify) Io.Writer.Error!void {
        try j.beginWriteRaw();
        defer j.endWriteRaw();
        const w = j.writer;
        try w.writeByte('"');
        var start: usize = 0;
        var i: usize = 0;
        while (i < t.s.len) {
            if (seqLen(t.s[i..])) |n| {
                i += n;
                continue;
            }
            try std.json.Stringify.encodeJsonStringChars(t.s[start..i], j.options, w);
            try w.writeAll(replacement);
            i += 1;
            start = i;
        }
        try std.json.Stringify.encodeJsonStringChars(t.s[start..], j.options, w);
        try w.writeByte('"');
    }
};

fn text(s: []const u8) Text {
    return .{ .s = s };
}

/// Writes `a` as one JSON object: `smb_running`, `server`, `connections`
/// (each with its `sessions` and their `trees`, and the `sessions_omitted`
/// and `trees_omitted` counts), `truncated`, `events` (oldest first), and
/// `stats`.
pub fn write(a: *const Activity, w: *Io.Writer) Io.Writer.Error!void {
    var j: std.json.Stringify = .{ .writer = w };
    try j.beginObject();
    try j.objectField("smb_running");
    try j.write(true);
    try j.objectField("server");
    try j.write(.{ .name = text(a.name), .port = a.port, .start_ms = a.start_ms, .now_ms = a.now_ms });

    try j.objectField("connections");
    try j.beginArray();
    for (a.connections) |c| {
        try j.beginObject();
        try j.objectField("id");
        try j.write(c.id);
        try j.objectField("peer");
        try j.write(text(c.peer));
        try j.objectField("connected_ms");
        try j.write(c.connected_ms);
        try j.objectField("opens");
        try j.write(c.opens);
        try j.objectField("sessions");
        try j.beginArray();
        for (c.sessions) |s| {
            try j.beginObject();
            try j.objectField("id");
            try j.write(s.id);
            try j.objectField("user");
            try j.write(text(s.user));
            try j.objectField("anonymous");
            try j.write(s.anonymous);
            try j.objectField("since_ms");
            try j.write(s.since_ms);
            try j.objectField("trees");
            try j.beginArray();
            for (s.trees) |t| try j.write(.{ .id = t.id, .share = text(t.share), .read_only = t.read_only, .since_ms = t.since_ms });
            try j.endArray();
            try j.objectField("trees_omitted");
            try j.write(s.trees_omitted);
            try j.endObject();
        }
        try j.endArray();
        try j.objectField("sessions_omitted");
        try j.write(c.sessions_omitted);
        try j.endObject();
    }
    try j.endArray();
    try j.objectField("truncated");
    try j.write(a.truncated);

    try j.objectField("events");
    try j.beginArray();
    for (a.events) |*e| try j.write(.{ .time_ms = e.time_ms, .conn_id = e.conn_id, .kind = @tagName(e.kind), .msg = text(e.msgStr()) });
    try j.endArray();

    try j.objectField("stats");
    try j.write(a.counters);
    try j.endObject();
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// What zsmbd 0.3's `writeActivity` wrote for the snapshot below; the
/// console's page reads this shape.
const golden =
    \\{"smb_running":true,"server":{"name":"HAL9000","port":4450,"start_ms":1000,"now_ms":1796463922254},"connections":[{"id":1,"peer":"192.0.2.1:50000","connected_ms":5,"opens":0,"sessions":[{"id":7,"user":"hal \"9000\"\\\u0007","anonymous":false,"since_ms":10,"trees":[{"id":3,"share":"data","read_only":true,"since_ms":11},{"id":4,"share":"pub","read_only":false,"since_ms":12}],"trees_omitted":0},{"id":8,"user":"","anonymous":true,"since_ms":13,"trees":[],"trees_omitted":0}],"sessions_omitted":0}],"truncated":false,"events":[{"time_ms":20,"conn_id":1,"kind":"auth","msg":"hal logged on from HAL9000?"},{"time_ms":21,"conn_id":0,"kind":"share","msg":"café"}],"stats":{"connections_now":1,"connections_total":0,"bytes_in":123,"bytes_out":0,"data_read":0,"data_written":0,"requests":4,"logon_failures":0}}
;

fn event(time_ms: i64, conn_id: u64, kind: server.EventKind, msg: []const u8) server.Event {
    var e: server.Event = .{ .time_ms = time_ms, .conn_id = conn_id, .kind = kind, .msg = undefined, .msg_len = @intCast(msg.len) };
    @memcpy(e.msg[0..msg.len], msg);
    return e;
}

test "the activity JSON keeps its shape, byte for byte" {
    var trees = [_]Activity.Tree{
        .{ .id = 3, .share = "data", .read_only = true, .since_ms = 11 },
        .{ .id = 4, .share = "pub", .read_only = false, .since_ms = 12 },
    };
    var sessions = [_]Activity.Session{
        .{ .id = 7, .user = "hal \"9000\"\\\x07", .anonymous = false, .since_ms = 10, .trees = &trees, .trees_omitted = 0 },
        .{ .id = 8, .user = "", .anonymous = true, .since_ms = 13, .trees = &.{}, .trees_omitted = 0 },
    };
    var conns = [_]Activity.Connection{
        .{ .id = 1, .peer = "192.0.2.1:50000", .connected_ms = 5, .opens = 0, .sessions = &sessions, .sessions_omitted = 0 },
    };
    var events = [_]server.Event{
        event(20, 1, .auth, "hal logged on from HAL9000?"),
        event(21, 0, .share, "caf\xc3\xa9"),
    };
    const a: Activity = .{
        .arena = .init(testing.allocator),
        .name = "HAL9000",
        .port = 4450,
        .start_ms = 1000,
        .now_ms = 1796463922254,
        .connections = &conns,
        .truncated = false,
        .events = &events,
        .counters = .{ .connections_now = 1, .bytes_in = 123, .requests = 4 },
    };
    var aw: Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try write(&a, &aw.writer);
    try testing.expectEqualStrings(golden, aw.written());
}

test "text sizes count escapes and replacements" {
    try testing.expectEqual(@as(usize, 3), textBytes("hal"));
    try testing.expectEqual(@as(usize, 2 + 2 + 6), textBytes("\"\\\x07"));
    try testing.expectEqual(@as(usize, 3 + 2), textBytes("caf\xc3\xa9"));
    try testing.expectEqual(@as(usize, 3 + 1 + 3 + 3), textBytes("\xe9t\xed\xa0"));
}

test "names that aren't UTF-8 are written as strings, within their counted size" {
    // A share on a Latin-1 path, say, or a C host's name: each byte of an
    // invalid sequence (stray, cut short, overlong, a surrogate) is U+FFFD.
    const latin1: [60]u8 = @splat(0xe9);
    const names = [_][]const u8{ "caf\xe9", &latin1, "\xc3", "\xc0\xaf", "\xed\xa0\x80", "ok\"\xff\\" };
    for (names) |name| {
        var trees = [_]Activity.Tree{.{ .id = 3, .share = name, .read_only = true, .since_ms = 11 }};
        var sessions = [_]Activity.Session{.{ .id = 7, .user = name, .anonymous = false, .since_ms = 10, .trees = &trees, .trees_omitted = 0 }};
        var conns = [_]Activity.Connection{.{ .id = 1, .peer = name, .connected_ms = 5, .opens = 0, .sessions = &sessions, .sessions_omitted = 0 }};
        var events = [_]server.Event{event(21, 0, .share, name)};
        const a: Activity = .{ .arena = .init(testing.allocator), .name = name, .port = 4450, .start_ms = 1000, .now_ms = 2000, .connections = &conns, .truncated = false, .events = &events, .counters = .{} };
        var aw: Io.Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        try write(&a, &aw.writer);
        try testing.expect(std.unicode.utf8ValidateSlice(aw.written()));
        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, aw.written(), .{});
        defer parsed.deinit();
        const tree = parsed.value.object.get("connections").?.array.items[0].object.get("sessions").?.array.items[0].object.get("trees").?.array.items[0];
        const share = tree.object.get("share").?;
        try testing.expect(share == .string);
        // The string's contents, as written, are no longer than counted.
        var one: Io.Writer.Allocating = .init(testing.allocator);
        defer one.deinit();
        var j: std.json.Stringify = .{ .writer = &one.writer };
        try j.write(text(name));
        try testing.expect(one.written().len - 2 <= textBytes(name));
        try testing.expect(parsed.value.object.get("events").?.array.items[0].object.get("msg").? == .string);
    }
}

test "a server's activity writes as it always did" {
    // The state behind `golden`, through `Server.activity`: the JSON
    // matches byte for byte, but for the moment it was taken.
    var t: @import("conn.zig").TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const c = t.conn;
    c.connected_ms = 5;
    const peer = "192.0.2.1:50000";
    @memcpy(c.peer[0..peer.len], peer);
    c.peer_len = peer.len;
    t.srv.start_ms = 1000;
    t.srv.smb_port = 4450;
    _ = try t.srv.setConfig(.{ .server_name = "hal9000" });
    try t.srv.conns.append(gpa, c);
    defer _ = t.srv.conns.pop();
    try t.srv.admitSession(c.id, 7, "hal \"9000\"\\\x07", @splat(0), false);
    t.srv.watchTree(c.id, 7, 3, "data", "/srv/data", true);
    t.srv.watchTree(c.id, 7, 4, "pub", "/srv/pub", false);
    try t.srv.admitSession(c.id, 8, "", @splat(0), false);
    for (t.srv.watch.getPtr(c.id).?.items, 0..) |*w, i| w.since_ms = @intCast(10 + i);
    t.srv.log(c.id, .auth, "hal logged on from {s}", .{"HAL9000\x01"});
    t.srv.log(0, .share, "caf\xc3\xa9", .{});
    t.srv.events[0].time_ms = 20;
    t.srv.events[1].time_ms = 21;
    _ = t.srv.stats.bytes_in.fetchAdd(123, .monotonic);
    _ = t.srv.stats.requests.fetchAdd(4, .monotonic);
    var a = try t.srv.activity(gpa);
    defer a.deinit();
    a.now_ms = 1796463922254;
    var aw: Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try write(&a, &aw.writer);
    try testing.expectEqualStrings(golden, aw.written());
}

test "a connection's opens count its pipes" {
    var t: @import("conn.zig").TestConn = undefined;
    try t.init();
    defer t.deinit();
    const gpa = testing.allocator;
    const c = t.conn;
    try t.srv.conns.append(gpa, c);
    defer _ = t.srv.conns.pop();
    // Two opens in the table, as attachPipe leaves an IPC$ open: no node
    // holds them.
    try c.opens.map.put(gpa, 1, undefined);
    try c.opens.map.put(gpa, 2, undefined);
    defer c.opens.map.clearRetainingCapacity();
    var a = try t.srv.activity(gpa);
    defer a.deinit();
    try testing.expectEqual(@as(u32, 2), a.connections[0].opens);
}

test "a snapshot survives running out of memory at every allocation" {
    var t: @import("conn.zig").TestConn = undefined;
    try t.init();
    defer t.deinit();
    const c = t.conn;
    try t.srv.conns.append(testing.allocator, c);
    defer _ = t.srv.conns.pop();
    try t.srv.admitSession(c.id, 7, "hal", @splat(0), false);
    t.srv.watchTree(c.id, 7, 3, "data", "/srv/data", true);
    t.srv.log(c.id, .auth, "hal logged on", .{});
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn one(gpa: std.mem.Allocator, srv: *server.Server) !void {
            var a = try srv.activity(gpa);
            a.deinit();
        }
    }.one, .{&t.srv});
}
