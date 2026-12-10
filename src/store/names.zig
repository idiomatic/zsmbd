//! What a user name, share name, share path, and comment may hold: the
//! character-level rules, checked by policy (auth.zig) on every change and
//! by the store on every load of a hand-edited file, so the two can't
//! disagree. They live in the store, not policy, because the store's own
//! formats need them: the control socket's list lines are separated by
//! tabs. Whether a share's
//! directory exists is policy's question, asked only when a share is
//! added or changed. Text that comes from elsewhere (a control socket's
//! reply) is shown escaped (`writeEscaped`).

const std = @import("std");
const fold = @import("../shared/fold.zig");

pub const Error = error{
    InvalidUserName,
    InvalidShareName,
    ReservedShareName,
    PathNotAbsolute,
    InvalidPath,
    InvalidComment,
    InvalidSetting,
};

/// Longest user name, in bytes.
pub const max_user_name = 64;
/// Longest share name, in bytes (Samba's limit; Windows shows 80).
pub const max_share_name = 80;
/// Longest share comment, in bytes.
pub const max_comment = 256;
/// Longest text setting value, in bytes; `server_name`'s, a NetBIOS name.
pub const max_setting = 64;
pub const max_server_name = 15;

/// A control character (C0, DEL, or C1, U+0080 to U+009F, which a
/// terminal may take as an escape sequence) or one of `bad`.
pub fn hasBadChar(s: []const u8, bad: []const u8) bool {
    for (s, 0..) |ch, i| {
        if (ch < 0x20 or ch == 0x7f) return true;
        if (ch == 0xc2 and i + 1 < s.len and s[i + 1] >= 0x80 and s[i + 1] <= 0x9f) return true;
        if (std.mem.indexOfScalar(u8, bad, ch) != null) return true;
    }
    return false;
}

/// yes, true, on, or 1; no, false, off, or 0 (case-insensitive). The one
/// reading of a boolean setting.
pub fn parseBool(v: []const u8) ?bool {
    for ([_][]const u8{ "yes", "true", "on", "1" }) |t| if (std.ascii.eqlIgnoreCase(v, t)) return true;
    for ([_][]const u8{ "no", "false", "off", "0" }) |f| if (std.ascii.eqlIgnoreCase(v, f)) return false;
    return null;
}

/// The settings whose values are booleans; the others are text.
pub const boolean_settings = [_][]const u8{ "signing_required", "encrypt" };

pub fn isBooleanSetting(key: []const u8) bool {
    for (boolean_settings) |k| if (std.mem.eql(u8, k, key)) return true;
    return false;
}

/// Whether `value` is one setting `key` (a known one) may take: a
/// boolean, or text of at most 64 bytes (`server_name` 15) without
/// characters Windows refuses in names or control characters; empty text
/// means the default. Checked on every load of a hand-edited file, and by
/// `set` and the console, so a bad value can't wait to stop `serve`.
pub fn settingValue(key: []const u8, value: []const u8) Error!void {
    if (isBooleanSetting(key)) {
        if (parseBool(value) == null) return error.InvalidSetting;
        return;
    }
    if (hasBadChar(value, "\\/:*?\"<>|") or !std.unicode.utf8ValidateSlice(value)) return error.InvalidSetting;
    if (value.len > if (std.mem.eql(u8, key, "server_name")) @as(usize, max_server_name) else max_setting) return error.InvalidSetting;
}

/// Text from outside (a hand-edited file) formatted as `writeEscaped`
/// shows it, for messages: `{f}`.
pub fn escaped(s: []const u8) Escaped {
    return .{ .s = s };
}

pub const Escaped = struct {
    s: []const u8,
    pub fn format(e: Escaped, w: *std.Io.Writer) std.Io.Writer.Error!void {
        return writeEscaped(w, e.s);
    }
};

/// Whether `s` holds a control character, which nothing the store keeps
/// may (setting values included): it would reach a terminal or split a line.
pub fn hasControl(s: []const u8) bool {
    return hasBadChar(s, "");
}

/// One piece of text as `writeEscaped` shows it: `\xNN` for a control
/// character (C0, DEL, or C1, U+0080 to U+009F) or a byte that isn't
/// UTF-8, else the bytes as they are; `len` is how much of the input it
/// covers.
const Piece = struct { esc: ?u8, len: usize };

fn pieceAt(s: []const u8, i: usize) Piece {
    const b = s[i];
    if (b < 0x80) return .{ .esc = if (b < 0x20 or b == 0x7f) b else null, .len = 1 };
    const n = std.unicode.utf8ByteSequenceLength(b) catch return .{ .esc = b, .len = 1 };
    if (i + n > s.len) return .{ .esc = b, .len = 1 };
    const cp = std.unicode.utf8Decode(s[i..][0..n]) catch return .{ .esc = b, .len = 1 };
    if (cp <= 0x9f) return .{ .esc = @intCast(cp), .len = n };
    return .{ .esc = null, .len = n };
}

/// Writes `s` for a terminal or a log: its control characters, and bytes
/// that aren't UTF-8, as `\xNN`, so text from another process (a control
/// socket's reply) can't send escape sequences or split a line.
pub fn writeEscaped(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    var i: usize = 0;
    while (i < s.len) {
        const p = pieceAt(s, i);
        if (p.esc) |b| try w.print("\\x{x:0>2}", .{b}) else try w.writeAll(s[i..][0..p.len]);
        i += p.len;
    }
}

/// `s` escaped as `writeEscaped` does, in `buf`, cut before the first
/// character that wouldn't fit.
pub fn escapeInto(buf: []u8, s: []const u8) []const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const p = pieceAt(s, i);
        const need: usize = if (p.esc != null) 4 else p.len;
        if (n + need > buf.len) break;
        if (p.esc) |b| {
            _ = std.fmt.bufPrint(buf[n..], "\\x{x:0>2}", .{b}) catch unreachable;
        } else @memcpy(buf[n..][0..p.len], s[i..][0..p.len]);
        n += need;
        i += p.len;
    }
    return buf[0..n];
}

/// `s` escaped as `writeEscaped` does, allocated with `gpa`.
pub fn escapeAlloc(gpa: std.mem.Allocator, s: []const u8) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    writeEscaped(&out.writer, s) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

pub fn userName(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_user_name or hasBadChar(name, "\\/@\"") or !std.unicode.utf8ValidateSlice(name))
        return error.InvalidUserName;
    // It would read as an option on the command line.
    if (name[0] == '-') return error.InvalidUserName;
}

pub fn shareName(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_share_name or hasBadChar(name, "\\/:*?\"<>|") or !std.unicode.utf8ValidateSlice(name))
        return error.InvalidShareName;
    if (name[0] == '-') return error.InvalidShareName;
    // The pipe share every client connects to.
    if (sameShare(name, "IPC$")) return error.ReservedShareName;
}

/// Whether share names `a` and `b` name one share: equal under Unicode
/// simple case folding, as TREE_CONNECT matches a client's name (libsmbd's
/// `vfs.eqlFold`), so no two shares are told apart only by case.
pub fn sameShare(a: []const u8, b: []const u8) bool {
    return fold.eql(a, b);
}

pub fn comment(text: []const u8) Error!void {
    if (text.len > max_comment or hasBadChar(text, "") or !std.unicode.utf8ValidateSlice(text)) return error.InvalidComment;
}

/// An absolute path without control characters; it need not exist.
pub fn sharePath(path: []const u8) Error!void {
    if (path.len == 0 or path[0] != '/') return error.PathNotAbsolute;
    if (hasBadChar(path, "")) return error.InvalidPath;
}

/// What each rule says, for messages.
pub fn describe(e: Error) []const u8 {
    return switch (e) {
        error.InvalidUserName => "user names are 1-64 characters, don't start with -, and may not contain \\ / @ \" or control characters",
        error.InvalidShareName => "share names are 1-80 characters, don't start with -, and may not contain \\ / : * ? \" < > | or control characters",
        error.ReservedShareName => "IPC$ is reserved",
        error.PathNotAbsolute => "the share path must be absolute",
        error.InvalidPath => "the share path may not contain control characters",
        error.InvalidComment => "share comments are at most 256 characters, without control characters",
        error.InvalidSetting => "booleans are yes or no; other settings are at most 64 characters (server_name 15), without \\ / : * ? \" < > | or control characters",
    };
}

test "names" {
    const t = std.testing;
    try userName("hal#9000");
    try t.expectError(error.InvalidUserName, userName("a\tb"));
    // C1: U+009B is a terminal's CSI.
    try t.expectError(error.InvalidUserName, userName("c\xc2\x9b31mX"));
    try t.expectError(error.InvalidComment, comment("a\xc2\x85b"));
    try t.expectError(error.InvalidPath, sharePath("/srv/\xc2\x9b"));
    try userName("caf\xc3\xa9");
    try settingValue("encrypt", "on");
    try settingValue("workgroup", "");
    try t.expectError(error.InvalidSetting, settingValue("encrypt", "maybe"));
    try t.expectError(error.InvalidSetting, settingValue("server_name", "A-NAME-TOO-LONG-X"));
    try t.expectError(error.InvalidSetting, settingValue("workgroup", "a/b"));
    try t.expectError(error.InvalidSetting, settingValue("workgroup", "\xff"));
    try userName("#hal");
    try userName(" hal:9000 ");
    try t.expectError(error.InvalidUserName, userName("-x"));
    try t.expectError(error.InvalidShareName, shareName("--help"));
    try userName("x-");
    try shareName("Public Files");
    try t.expectError(error.InvalidShareName, shareName("a\x1bb"));
    try shareName("Global");
    try shareName(" docs ");
    try sharePath("/srv/docs ");
    try comment("Team # files");
    try t.expectError(error.InvalidComment, comment("a\tb"));
    try sharePath("/srv/no/such/dir");
    try t.expectError(error.PathNotAbsolute, sharePath("srv"));
    try t.expectError(error.InvalidPath, sharePath("/srv\x1b[2J"));
}

test "escaping leaves text alone and shows control characters" {
    const t = std.testing;
    var buf: [64]u8 = undefined;
    try t.expectEqualStrings("caf\xc3\xa9 \\ ok", escapeInto(&buf, "caf\xc3\xa9 \\ ok"));
    try t.expectEqualStrings("a\\x1b]0;x\\x07b\\x09c\\x7f", escapeInto(&buf, "a\x1b]0;x\x07b\tc\x7f"));
    // C1 controls (CSI as U+009B) and bytes that aren't UTF-8.
    try t.expectEqualStrings("\\x9b2J\\xff\\xc3", escapeInto(&buf, "\xc2\x9b2J\xff\xc3"));
    // Cut before what doesn't fit, never inside an escape or a character.
    try t.expectEqualStrings("ab", escapeInto(buf[0..5], "ab\x1b"));
    try t.expectEqualStrings("a", escapeInto(buf[0..2], "a\xc3\xa9"));
    const a = try escapeAlloc(t.allocator, "x\ny");
    defer t.allocator.free(a);
    try t.expectEqualStrings("x\\x0ay", a);
}
