//! What a user name, share name, share path, and comment may hold: the
//! character-level rules, checked by policy (auth.zig) on every change and
//! by the store on every load of a hand-edited file, so the two can't
//! disagree. They live in the store, not policy, because the store's own
//! formats need them: its files trim spaces around fields, `#` and `;`
//! start comments, `:` separates a users-file line's fields, and the
//! control socket's list lines are separated by tabs. Whether a share's
//! directory exists is policy's question, asked only when a share is
//! added or changed.

const std = @import("std");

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

pub fn userName(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_user_name or hasBadChar(name, "\\/:@\"") or !std.unicode.utf8ValidateSlice(name))
        return error.InvalidUserName;
    // A users-file line starting with # or ; is a comment.
    if (spaceAtEdge(name) or name[0] == '#' or name[0] == ';') return error.InvalidUserName;
}

pub fn shareName(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_share_name or hasBadChar(name, "\\/:*?\"<>|") or !std.unicode.utf8ValidateSlice(name))
        return error.InvalidShareName;
    if (spaceAtEdge(name)) return error.InvalidShareName;
    // `[global]` holds a configuration file's settings.
    if (std.ascii.eqlIgnoreCase(name, "IPC$") or std.ascii.eqlIgnoreCase(name, "global")) return error.ReservedShareName;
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
