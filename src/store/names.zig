//! What a user name, share name, share path, and comment may hold: the
//! character-level rules, checked by policy (auth.zig) on every change and
//! by the store on every load of a hand-edited file, so the two can't
//! disagree. They live in the store, not policy, because the store's own
//! formats need them: the control socket's list lines are separated by
//! tabs, and user names keep the rules of 0.4's users file (no `:`, no
//! leading `#` or `;`, no space at either end), so its names convert to
//! the config file unchanged. Whether a share's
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
};

/// Longest user name, in bytes.
pub const max_user_name = 64;
/// Longest share name, in bytes (Samba's limit; Windows shows 80).
pub const max_share_name = 80;
/// Longest share comment, in bytes.
pub const max_comment = 256;

/// A control character (C0 or DEL) or one of `bad`.
pub fn hasBadChar(s: []const u8, bad: []const u8) bool {
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7f) return true;
        if (std.mem.indexOfScalar(u8, bad, ch) != null) return true;
    }
    return false;
}

/// The plain-text files trim spaces around fields and names, so a name
/// with them would read back as a different one.
fn spaceAtEdge(s: []const u8) bool {
    return s.len > 0 and (s[0] == ' ' or s[s.len - 1] == ' ');
}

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
    if (name.len == 0 or name.len > max_user_name or hasBadChar(name, "\\/:@\"") or !std.unicode.utf8ValidateSlice(name))
        return error.InvalidUserName;
    // As 0.4's users file, where such a line was a comment, required.
    if (spaceAtEdge(name) or name[0] == '#' or name[0] == ';') return error.InvalidUserName;
}

pub fn shareName(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_share_name or hasBadChar(name, "\\/:*?\"<>|") or !std.unicode.utf8ValidateSlice(name))
        return error.InvalidShareName;
    if (spaceAtEdge(name)) return error.InvalidShareName;
    // `[global]` holds a configuration file's settings.
    if (sameShare(name, "IPC$") or sameShare(name, "global")) return error.ReservedShareName;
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

/// An absolute path without control characters or a space at its end;
/// it need not exist.
pub fn sharePath(path: []const u8) Error!void {
    if (path.len == 0 or path[0] != '/') return error.PathNotAbsolute;
    if (hasBadChar(path, "") or spaceAtEdge(path)) return error.InvalidPath;
}

/// What each rule says, for messages.
pub fn describe(e: Error) []const u8 {
    return switch (e) {
        error.InvalidUserName => "user names are 1-64 characters, may not contain \\ / : @ \" or control characters, start with # or ;, or start or end with a space",
        error.InvalidShareName => "share names are 1-80 characters, may not contain \\ / : * ? \" < > | or control characters, or start or end with a space",
        error.ReservedShareName => "IPC$ and global are reserved",
        error.PathNotAbsolute => "the share path must be absolute",
        error.InvalidPath => "the share path may not contain control characters or end with a space",
        error.InvalidComment => "share comments are at most 256 characters, without control characters",
    };
}

test "names" {
    const t = std.testing;
    try userName("hal#9000");
    try t.expectError(error.InvalidUserName, userName("a\tb"));
    try t.expectError(error.InvalidUserName, userName("#hal"));
    try shareName("Public Files");
    try t.expectError(error.InvalidShareName, shareName("a\x1bb"));
    try t.expectError(error.ReservedShareName, shareName("Global"));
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
