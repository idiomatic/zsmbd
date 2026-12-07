//! Whose symbolic links a path resolution follows when what it reaches is
//! more than the person naming it may reach: a share's root (which the
//! server's clients then get), and a store file root's CLI or console
//! rewrites. A link is followed only where nobody but root or the process
//! itself could have put it, so another local user can't redirect either
//! by swapping a link in.

/// Whether a symbolic link in a directory with owner `owner` and mode
/// `mode` can only have been put there by root or by `self` (the
/// process's effective user): the directory belongs to one of them, and
/// no group or others can write it.
pub fn linksTrusted(owner: u32, mode: u32, self: u32) bool {
    return (owner == 0 or owner == self) and mode & 0o022 == 0;
}

const std = @import("std");

test "links are trusted only in directories root or the process owns and others can't write" {
    try std.testing.expect(linksTrusted(0, 0o40755, 501));
    try std.testing.expect(linksTrusted(501, 0o40700, 501));
    try std.testing.expect(!linksTrusted(502, 0o40755, 501));
    // /tmp: root's, but anyone can add a link.
    try std.testing.expect(!linksTrusted(0, 0o41777, 501));
    try std.testing.expect(!linksTrusted(0, 0o40775, 501));
    try std.testing.expect(!linksTrusted(501, 0o40757, 501));
}
