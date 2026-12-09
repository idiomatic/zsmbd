//! `serve --user NAME`: the account `serve` becomes once it has done what
//! needs root (bound its SMB listener, raised its descriptor limit, made
//! its control socket), before it handles a request. NAME is a user name
//! only, looked up with getpwnam(3); a numeric user ID isn't accepted.

const std = @import("std");
const builtin = @import("builtin");
const uid_t = std.c.uid_t;
const gid_t = std.c.gid_t;

/// The account to run as: its name (for its supplementary groups), user
/// ID, and primary group.
pub const Account = struct {
    name: [:0]const u8,
    uid: uid_t,
    gid: gid_t,
};

pub const NameError = error{
    /// An empty NAME.
    Empty,
    /// NAME has a colon: 0.3's `serve --user LOGIN:PASSWORD`, an SMB
    /// login, which 0.4 moved to a users file and 0.5 to the config file.
    Login,
};

/// Checks the form of NAME before any lookup.
pub fn checkName(name: []const u8) NameError!void {
    if (name.len == 0) return error.Empty;
    if (std.mem.indexOfScalar(u8, name, ':') != null) return error.Login;
}

/// The account named `name`, from the system's user database; null when
/// there is none.
pub fn lookup(name: [:0]const u8) ?Account {
    const pw = std.c.getpwnam(name) orelse return null;
    return .{ .name = name, .uid = pw.uid, .gid = pw.gid };
}

/// What `--user` does, given the effective user ID `serve` started with.
pub const Plan = enum {
    /// Root becoming another user.
    drop,
    /// Already that user (root naming root too): nothing to do.
    stay,
};

/// Only root can become another user; naming oneself is a no-op.
pub fn plan(euid: uid_t, target: uid_t) error{NeedsRoot}!Plan {
    if (target == euid) return .stay;
    if (euid != 0) return error.NeedsRoot;
    return .drop;
}

pub const DropError = error{ InitGroups, SetGid, SetUid, NotDropped };

// initgroups(3): macOS declares the group an int, Linux's libcs a gid_t.
const InitGroupsGid = if (builtin.os.tag.isDarwin()) c_int else gid_t;
extern "c" fn initgroups(user: [*:0]const u8, group: InitGroupsGid) c_int;

/// Becomes `a`, for good: its supplementary groups, then its group, then
/// its user, in that order (each needs the privilege the next gives up),
/// then checks that nothing of root is left. Through libc, which applies
/// each change to every thread of the process (a raw system call on Linux
/// would change only the calling thread).
pub fn dropTo(a: Account) DropError!void {
    if (initgroups(a.name, @intCast(a.gid)) != 0) return error.InitGroups;
    if (std.c.setgid(a.gid) != 0) return error.SetGid;
    if (std.c.setuid(a.uid) != 0) return error.SetUid;
    return verify(a);
}

/// Checks that the real and effective user and group IDs are `a`'s, and,
/// for an account other than root, that root can't be regained (a saved
/// set-user-ID of 0 would let setuid(0) succeed).
pub fn verify(a: Account) error{NotDropped}!void {
    if (std.c.getuid() != a.uid or std.c.geteuid() != a.uid) return error.NotDropped;
    if (std.c.getgid() != a.gid or std.c.getegid() != a.gid) return error.NotDropped;
    if (a.uid != 0 and std.c.setuid(0) == 0) return error.NotDropped;
}

test "NAME is a user name, not 0.3's LOGIN:PASSWORD" {
    try checkName("nobody");
    try checkName("hal9000");
    try std.testing.expectError(error.Empty, checkName(""));
    try std.testing.expectError(error.Login, checkName("hal:secret"));
    try std.testing.expectError(error.Login, checkName(":"));
}

test "only root becomes another user; naming oneself is a no-op" {
    try std.testing.expectEqual(Plan.drop, try plan(0, 65534));
    try std.testing.expectEqual(Plan.stay, try plan(0, 0));
    try std.testing.expectEqual(Plan.stay, try plan(501, 501));
    try std.testing.expectError(error.NeedsRoot, plan(501, 502));
    try std.testing.expectError(error.NeedsRoot, plan(501, 0));
}

test "lookup finds the current user and no unknown one" {
    const pw = std.c.getpwuid(std.c.geteuid()) orelse return error.SkipZigTest;
    const name = std.mem.sliceTo(pw.name orelse return error.SkipZigTest, 0);
    var buf: [256]u8 = undefined;
    const z = try std.fmt.bufPrintSentinel(&buf, "{s}", .{name}, 0);
    const a = lookup(z) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(std.c.geteuid(), a.uid);
    try std.testing.expectEqual(null, lookup("zsmbd-no-such-user-9000"));
}

test "verify accepts the current IDs and refuses others" {
    const me: Account = .{ .name = "me", .uid = std.c.getuid(), .gid = std.c.getgid() };
    // Root, or a set-ID test runner, would pass or fail for other reasons.
    if (me.uid == 0 or me.uid != std.c.geteuid() or me.gid != std.c.getegid()) return error.SkipZigTest;
    try verify(me);
    try std.testing.expectError(error.NotDropped, verify(.{ .name = "x", .uid = me.uid +% 1, .gid = me.gid }));
    try std.testing.expectError(error.NotDropped, verify(.{ .name = "x", .uid = me.uid, .gid = me.gid +% 1 }));
}

test "without root, dropping to another user fails and changes nothing" {
    const uid = std.c.geteuid();
    if (uid == 0) return error.SkipZigTest;
    const gid = std.c.getegid();
    try std.testing.expect(std.meta.isError(dropTo(.{ .name = "nobody", .uid = uid +% 1, .gid = gid +% 1 })));
    try std.testing.expectEqual(uid, std.c.geteuid());
    try std.testing.expectEqual(gid, std.c.getegid());
}
