//! User/share management shared by the CLI and the admin web server:
//! input validation, settings, and SMB passwords.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const db_mod = @import("../store/store.zig");
const Db = db_mod.Db;
const crypto = @import("../shared/crypto.zig");
const names = db_mod.names;

pub const ValidationError = names.Error || error{
    EmptyPassword,
    PathNotDirectory,
    InvalidSetting,
};

pub fn describe(err: anyerror) []const u8 {
    return switch (err) {
        inline error.InvalidUserName, error.InvalidShareName, error.ReservedShareName, error.PathNotAbsolute, error.InvalidPath, error.InvalidComment => |e| names.describe(e),
        error.EmptyPassword => "a password can't be empty",
        error.PathNotDirectory => "the share path must be an existing directory",
        error.InvalidSetting => "unknown setting or invalid value",
        error.InvalidNtHash => "an NT hash is 32 hexadecimal digits",
        error.NotFound => "not found",
        error.Store => "a configuration or users file has errors (see above)",
        error.Ephemeral => "it was given to serve (--share or --users -), so it can't change until serve restarts",
        error.NoUserStore => "users come from stdin (--users -), so none can be added or changed",
        error.NameTaken => "a stored entry has that name",
        error.InvalidShareSpec => "expected NAME:PATH[:OPTIONS[:TEXT]]",
        error.InvalidOption => "share options are ro, rw, guest, and noguest, separated by commas",
        error.InvalidLogin => "expected users-file lines, name:nt_hash",
        error.DuplicateLogin => "a login may be given once",
        error.DuplicateShare => "a share name may be given once",
        error.UserExists => "user exists; set its password with `user passwd`",
        error.ShareExists => "share exists; change it with `share comment`, `readonly`, `readwrite`, `guest`, or `noguest`, or `share del` it first",
        else => @errorName(err),
    };
}

const hasBadChar = names.hasBadChar;

/// The character-level rules are the store's (names.zig), which checks
/// hand-edited files by them too.
pub fn validateUserName(name: []const u8) ValidationError!void {
    return names.userName(name);
}

/// Only an empty password is refused; strength is the user's call.
pub fn validatePassword(pw: []const u8) ValidationError!void {
    if (pw.len == 0) return error.EmptyPassword;
}

pub fn validateShareName(name: []const u8) ValidationError!void {
    return names.shareName(name);
}

pub fn validateComment(comment: []const u8) ValidationError!void {
    return names.comment(comment);
}

/// Checks that `path` is an absolute path to an existing directory. A
/// hand-edited file is checked only by `names.sharePath`: a directory
/// that's missing (an unmounted disk) mustn't break the whole file.
pub fn validateSharePath(gpa: Allocator, path: []const u8) !void {
    try names.sharePath(path);
    const z = try gpa.dupeSentinel(u8, path, 0);
    defer gpa.free(z);
    // Opening it as a directory both checks that it exists and its type.
    const fd = std.c.openat(std.c.AT.FDCWD, z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, @as(c_uint, 0));
    if (fd < 0) return error.PathNotDirectory;
    _ = std.c.close(fd);
}

// ---------------------------------------------------------------- settings

pub const Setting = struct {
    key: []const u8,
    kind: enum { text, boolean },
    default: []const u8,
    help: []const u8,
};

/// The complete list of server settings. Everything else has a fixed default.
pub const settings = [_]Setting{
    .{ .key = "server_name", .kind = .text, .default = "", .help = "NetBIOS name shown to clients (default: host name, max 15 characters)" },
    .{ .key = "workgroup", .kind = .text, .default = "WORKGROUP", .help = "Workgroup / domain name shown to clients" },
    .{ .key = "signing_required", .kind = .boolean, .default = yes, .help = "Require message signing (recommended; required by Windows 11 24H2)" },
    .{ .key = "encrypt", .kind = .boolean, .default = no, .help = "Require SMB 3 encryption for all sessions" },
};

pub fn findSetting(key: []const u8) ?Setting {
    for (settings) |s| if (std.mem.eql(u8, s.key, key)) return s;
    return null;
}

const parseBool = db_mod.parseBool;

/// How booleans are written, as the docs and the config file's examples
/// write them; `parseBool` reads true/false, on/off, and 1/0 too.
const yes = "yes";
const no = "no";

/// Validates and normalizes a setting value (booleans become yes or no).
pub fn normalizeSetting(key: []const u8, value: []const u8) ValidationError![]const u8 {
    const s = findSetting(key) orelse return error.InvalidSetting;
    switch (s.kind) {
        .boolean => {
            const b = parseBool(value) orelse return error.InvalidSetting;
            return if (b) yes else no;
        },
        .text => {
            if (hasBadChar(value, "\\/:*?\"<>|")) return error.InvalidSetting;
            if (std.mem.eql(u8, key, "server_name") and value.len > 15) return error.InvalidSetting;
            if (value.len > 64) return error.InvalidSetting;
            return value;
        },
    }
}

/// The four settings with their defaults applied, as the SMB server takes
/// them.
pub const ServerSettings = struct {
    server_name: []u8,
    workgroup: []u8,
    signing_required: bool,
    encrypt: bool,

    pub fn free(s: ServerSettings, gpa: Allocator) void {
        gpa.free(s.server_name);
        gpa.free(s.workgroup);
    }
};

/// Reads the settings from the store, each checked as `set` checks it (a
/// hand-edited file may hold anything): a bad one is logged and fails with
/// `InvalidSetting`. An empty text setting means its default.
pub fn serverSettings(gpa: Allocator, db: *Db) !ServerSettings {
    const name = try textSetting(gpa, db, "server_name") orelse try defaultServerName(gpa);
    errdefer gpa.free(name);
    const wg = try textSetting(gpa, db, "workgroup") orelse try gpa.dupe(u8, "WORKGROUP");
    errdefer gpa.free(wg);
    return .{
        .server_name = name,
        .workgroup = wg,
        .signing_required = try boolSetting(gpa, db, "signing_required", true),
        .encrypt = try boolSetting(gpa, db, "encrypt", false),
    };
}

/// A text setting as stored, null when absent or empty.
fn textSetting(gpa: Allocator, db: *Db, key: []const u8) !?[]u8 {
    const v = (try db.getSetting(gpa, key)) orelse return null;
    errdefer gpa.free(v);
    if (v.len == 0) {
        gpa.free(v);
        return null;
    }
    _ = normalizeSetting(key, v) catch {
        std.log.warn("setting {s} = {s}: {s}", .{ key, v, describe(error.InvalidSetting) });
        return error.InvalidSetting;
    };
    return v;
}

fn boolSetting(gpa: Allocator, db: *Db, key: []const u8, default: bool) !bool {
    const v = (try db.getSetting(gpa, key)) orelse return default;
    defer gpa.free(v);
    return parseBool(v) orelse {
        std.log.warn("setting {s} = {s}: expected yes or no", .{ key, v });
        return error.InvalidSetting;
    };
}

/// The host name up to its first dot, at most 15 characters.
fn defaultServerName(gpa: Allocator) ![]u8 {
    var buf: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const h = std.posix.gethostname(&buf) catch return gpa.dupe(u8, "ZSMBD");
    const short = h[0 .. std.mem.indexOfScalar(u8, h, '.') orelse h.len];
    return gpa.dupe(u8, short[0..@min(short.len, 15)]);
}

// ---------------------------------------------------------------- users

/// Create a user with no password, who can't sign in until one is set.
pub fn addUser(db: *Db, name: []const u8) !void {
    try validateUserName(name);
    try db.putUser(name, .keep);
}

/// Set a user's SMB password, stored as the NT hash NTLM needs.
pub fn setPassword(gpa: Allocator, db: *Db, name: []const u8, password: []const u8) !void {
    try validatePassword(password);
    const u = (try db.findUser(gpa, name)) orelse return error.NotFound;
    defer gpa.free(u.name);
    try db.putUser(u.name, .{ .set = try crypto.ntHash(gpa, password) });
}

/// Clear a user's password, so they can't sign in.
pub fn clearPassword(gpa: Allocator, db: *Db, name: []const u8) !void {
    const u = (try db.findUser(gpa, name)) orelse return error.NotFound;
    defer gpa.free(u.name);
    try db.putUser(u.name, .clear);
}

/// Delete a user.
pub fn deleteUser(db: *Db, name: []const u8) !void {
    if (!try db.deleteUser(name)) return error.NotFound;
}

test "validation" {
    try validateUserName("alice");
    try std.testing.expectError(error.InvalidUserName, validateUserName("a\\b"));
    try std.testing.expectError(error.InvalidUserName, validateUserName(""));
    try validateShareName("Public Files");
    try std.testing.expectError(error.ReservedShareName, validateShareName("ipc$"));
    try std.testing.expectError(error.InvalidShareName, validateShareName("a/b"));
    // Names the text files would read back differently.
    try std.testing.expectError(error.ReservedShareName, validateShareName("Global"));
    try std.testing.expectError(error.InvalidShareName, validateShareName(" docs"));
    try std.testing.expectError(error.InvalidShareName, validateShareName("docs "));
    try std.testing.expectError(error.InvalidUserName, validateUserName(" admin"));
    try std.testing.expectError(error.InvalidUserName, validateUserName("#hal"));
    try std.testing.expectError(error.InvalidUserName, validateUserName(";hal"));
    try validateUserName("hal#9000");
    try std.testing.expectError(error.InvalidPath, validateSharePath(std.testing.allocator, "/tmp "));
    // Booleans are written yes or no, whatever spelling was given.
    try std.testing.expectEqualStrings("yes", try normalizeSetting("encrypt", "YES"));
    try std.testing.expectEqualStrings("yes", try normalizeSetting("encrypt", "true"));
    try std.testing.expectEqualStrings("no", try normalizeSetting("signing_required", "false"));
    for (settings) |s| if (s.kind == .boolean) try std.testing.expect(std.mem.eql(u8, s.default, yes) or std.mem.eql(u8, s.default, no));
    try std.testing.expectError(error.InvalidSetting, normalizeSetting("server_name", "THIS-NAME-IS-TOO-LONG"));
    try std.testing.expectError(error.InvalidSetting, normalizeSetting("bogus", "x"));
}

fn testDb() !Db {
    return Db.memory(std.testing.allocator, std.testing.io);
}

test "settings read yes and no as hand-edited text files write them" {
    var db = try testDb();
    defer db.close();
    const gpa = std.testing.allocator;
    const defaults = try serverSettings(gpa, &db);
    defer defaults.free(gpa);
    try std.testing.expect(defaults.signing_required and !defaults.encrypt);
    try std.testing.expectEqualStrings("WORKGROUP", defaults.workgroup);
    try db.setSetting("encrypt", "yes");
    try db.setSetting("signing_required", "No");
    const s = try serverSettings(gpa, &db);
    defer s.free(gpa);
    try std.testing.expect(s.encrypt and !s.signing_required);
}

test "a user's password is set and cleared" {
    const gpa = std.testing.allocator;
    var db = try testDb();
    defer db.close();
    try addUser(&db, "hal");
    try std.testing.expectEqual(null, try db.ntHash("hal"));
    try std.testing.expectError(error.EmptyPassword, setPassword(gpa, &db, "hal", ""));
    try setPassword(gpa, &db, "HAL", "open-the-pod-bay-doors");
    try std.testing.expectEqual(try crypto.ntHash(gpa, "open-the-pod-bay-doors"), (try db.ntHash("hal")).?);
    try clearPassword(gpa, &db, "hal");
    try std.testing.expectEqual(null, try db.ntHash("hal"));
    try std.testing.expectError(error.NotFound, setPassword(gpa, &db, "skynet", "x"));
    try deleteUser(&db, "hal");
    try std.testing.expectError(error.NotFound, deleteUser(&db, "hal"));
    try std.testing.expectError(error.InvalidUserName, addUser(&db, "a/b"));
}

test "settings: one list of names, empty means default, bad values refused" {
    for (settings, db_mod.setting_keys) |s, k| try std.testing.expectEqualStrings(k, s.key);
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    const gpa = std.testing.allocator;
    var db = try testDb();
    defer db.close();
    try db.setSetting("workgroup", "");
    try db.setSetting("encrypt", "on");
    const s = try serverSettings(gpa, &db);
    defer s.free(gpa);
    try std.testing.expectEqualStrings("WORKGROUP", s.workgroup);
    try std.testing.expect(s.encrypt);
    // As a hand edit could leave it.
    try db.setSetting("server_name", "THIS-NAME-IS-TOO-LONG");
    try std.testing.expectError(error.InvalidSetting, serverSettings(gpa, &db));
}
