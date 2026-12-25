//! The config file (`--config FILE`): settings, users, and shares, one
//! record per line, or in memory when `serve` is given no file (or its
//! records on stdin, `--config -`). The file may be edited by hand; a
//! changed file is reloaded on the next lookup, and zsmbd's own edits keep
//! everything they don't change (comments, order, a record's own spelling):
//!
//!     # Whole lines starting with # are comments.
//!     set workgroup HOME
//!     user hal 942ebbe1a8d15349adc17914761007a3
//!     user art
//!     share data /srv/data
//!     share docs "/srv/Team Docs" ro comment="Team files"
//!
//! Fields are separated by spaces or tabs; `"…"` quotes a field (or part of
//! one), with `\"` and `\\` its only escapes. A user's NT hash is 32 hex
//! digits, or absent for a user who can't sign in. Share options, in any
//! order and each at most once: `ro` or `rw`, `guest` or `noguest`,
//! `comment=TEXT`. NT hashes
//! are password-equivalent, so the whole file is a secret: mode 0600, and
//! every copy of its text is wiped before it's freed.
//!
//! Callers serialize access (Db.mutex).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const tf = @import("textfile.zig");
const File = tf.File;
const Error = tf.Error;
const fail = tf.fail;
const Share = types.Share;
const User = types.User;
const Change = types.Change;
const names = @import("names.zig");
const fold = @import("../shared/fold.zig");
const Problem = tf.Problem;

pub const UserRec = struct {
    name: []u8,
    nt_hash: ?[16]u8,
};

const Setting = struct { key: []u8, value: []u8 };

/// A record line's first word.
const Kind = enum { set, user, share };

/// What the file holds, parsed.
const Parsed = struct {
    settings: std.ArrayList(Setting) = .empty,
    /// Holds hashes: grown and freed wiped (`types.appendSecret`).
    users: std.ArrayList(UserRec) = .empty,
    shares: std.ArrayList(Share) = .empty,

    fn deinit(p: *Parsed, gpa: Allocator) void {
        for (p.settings.items) |x| {
            gpa.free(x.key);
            gpa.free(x.value);
        }
        p.settings.deinit(gpa);
        for (p.users.items) |u| gpa.free(u.name);
        types.deinitSecret(UserRec, gpa, &p.users);
        for (p.shares.items) |s| s.free(gpa);
        p.shares.deinit(gpa);
    }

    fn clone(p: *const Parsed, gpa: Allocator) Allocator.Error!Parsed {
        var out: Parsed = .{};
        errdefer out.deinit(gpa);
        for (p.settings.items) |x| try out.putSetting(gpa, x.key, x.value);
        for (p.users.items) |u| try out.addUser(gpa, u.name, u.nt_hash);
        try out.shares.ensureTotalCapacity(gpa, p.shares.items.len);
        for (p.shares.items) |s| out.shares.appendAssumeCapacity(try s.dupe(gpa));
        return out;
    }

    fn findSetting(p: *const Parsed, key: []const u8) ?usize {
        for (p.settings.items, 0..) |x, i| if (std.mem.eql(u8, x.key, key)) return i;
        return null;
    }

    fn findUser(p: *const Parsed, name: []const u8) ?usize {
        for (p.users.items, 0..) |x, i| if (std.ascii.eqlIgnoreCase(x.name, name)) return i;
        return null;
    }

    fn findShare(p: *const Parsed, name: []const u8) ?usize {
        for (p.shares.items, 0..) |x, i| if (names.sameShare(x.name, name)) return i;
        return null;
    }

    fn putSetting(p: *Parsed, gpa: Allocator, key: []const u8, value: []const u8) Allocator.Error!void {
        const i = p.findSetting(key) orelse return p.addSetting(gpa, key, value);
        const v = try gpa.dupe(u8, value);
        gpa.free(p.settings.items[i].value);
        p.settings.items[i].value = v;
    }

    /// Appends a setting, not looking for one of its key: the caller has
    /// looked.
    fn addSetting(p: *Parsed, gpa: Allocator, key: []const u8, value: []const u8) Allocator.Error!void {
        try p.settings.ensureUnusedCapacity(gpa, 1);
        const k = try gpa.dupe(u8, key);
        errdefer gpa.free(k);
        p.settings.appendAssumeCapacity(.{ .key = k, .value = try gpa.dupe(u8, value) });
    }

    fn addUser(p: *Parsed, gpa: Allocator, name: []const u8, nt_hash: ?[16]u8) Allocator.Error!void {
        const n = try gpa.dupe(u8, name);
        errdefer gpa.free(n);
        try types.appendSecret(UserRec, gpa, &p.users, .{ .name = n, .nt_hash = nt_hash });
    }

    /// Replaces the share of `s`'s name (under folding, taking `s`'s
    /// spelling), or adds it.
    fn putShare(p: *Parsed, gpa: Allocator, s: Share) Allocator.Error!void {
        const i = p.findShare(s.name) orelse return p.addShare(gpa, s);
        var copy = try s.dupe(gpa);
        copy.ephemeral = false;
        p.shares.items[i].free(gpa);
        p.shares.items[i] = copy;
    }

    /// Appends a share, not looking for one of its name: the caller has
    /// looked.
    fn addShare(p: *Parsed, gpa: Allocator, s: Share) Allocator.Error!void {
        try p.shares.ensureUnusedCapacity(gpa, 1);
        var copy = try s.dupe(gpa);
        copy.ephemeral = false;
        p.shares.appendAssumeCapacity(copy);
    }
};

/// Hashing that matches each kind's name rule: setting keys exactly, user
/// names ASCII case-insensitively, share names under Unicode simple case
/// folding (`names.sameShare`).
const UserCtx = struct {
    pub fn hash(_: UserCtx, s: []const u8) u64 {
        var h: std.hash.Wyhash = .init(0);
        for (s) |c| h.update(&.{std.ascii.toLower(c)});
        return h.final();
    }
    pub fn eql(_: UserCtx, a: []const u8, b: []const u8) bool {
        return std.ascii.eqlIgnoreCase(a, b);
    }
};

const ShareCtx = struct {
    pub fn hash(_: ShareCtx, s: []const u8) u64 {
        var h: std.hash.Wyhash = .init(0);
        var it: fold.Units = .{ .s = s };
        while (it.next()) |u| h.update(std.mem.asBytes(&u));
        return h.final();
    }
    pub fn eql(_: ShareCtx, a: []const u8, b: []const u8) bool {
        return names.sameShare(a, b);
    }
};

/// Each entry of a `Parsed` by its name, so finding every line's entry
/// costs the file's length, not its square (a file of many records would
/// otherwise stall whoever edits or loads it). Keys borrow the entries'
/// strings; rebuild it after the entries change.
const Index = struct {
    settings: std.StringHashMapUnmanaged(usize) = .empty,
    users: std.HashMapUnmanaged([]const u8, usize, UserCtx, std.hash_map.default_max_load_percentage) = .empty,
    shares: std.HashMapUnmanaged([]const u8, usize, ShareCtx, std.hash_map.default_max_load_percentage) = .empty,

    fn of(gpa: Allocator, p: *const Parsed) Allocator.Error!Index {
        var ix: Index = .{};
        errdefer ix.deinit(gpa);
        try ix.settings.ensureTotalCapacity(gpa, @intCast(p.settings.items.len));
        try ix.users.ensureTotalCapacity(gpa, @intCast(p.users.items.len));
        try ix.shares.ensureTotalCapacity(gpa, @intCast(p.shares.items.len));
        for (p.settings.items, 0..) |x, i| ix.settings.putAssumeCapacity(x.key, i);
        for (p.users.items, 0..) |x, i| ix.users.putAssumeCapacity(x.name, i);
        for (p.shares.items, 0..) |x, i| ix.shares.putAssumeCapacity(x.name, i);
        return ix;
    }

    fn deinit(ix: *Index, gpa: Allocator) void {
        ix.settings.deinit(gpa);
        ix.users.deinit(gpa);
        ix.shares.deinit(gpa);
    }

    /// The entry a record line of `rec`'s kind and name stands for.
    fn find(ix: *const Index, rec: Record) ?usize {
        return switch (rec) {
            .set => |x| ix.settings.get(x.key),
            .user => |u| ix.users.get(u.name),
            .share => |x| ix.shares.get(x.name),
        };
    }
};

/// Settings, users, and shares in one file, or in memory.
pub const Conf = struct {
    gpa: Allocator,
    /// Null: in memory only, so changes end with the process.
    file: ?File = null,
    /// The file as last read or written, so an edit keeps its comments and
    /// order. Holds hashes: wiped when replaced.
    text: []u8 = &.{},
    parsed: Parsed = .{},
    /// Where problems are reported (the store's).
    report: ?*Problem = null,
    /// What messages call an in-memory store's text: `memory`, or the
    /// source `fromText` was given (`stdin`).
    source: []const u8 = "memory",

    pub fn open(gpa: Allocator, io: Io, path: []const u8, report: ?*Problem) Error!*Conf {
        const c = try gpa.create(Conf);
        // Once `file` is open, `close` frees `c` too.
        c.* = .{ .gpa = gpa, .report = report, .file = File.open(gpa, io, path, report) catch |e| {
            gpa.destroy(c);
            return e;
        } };
        errdefer c.close();
        try c.refresh();
        if (c.file.?.health != .good) return error.Store;
        return c;
    }

    /// Settings, users, and shares that live only in memory, starting
    /// empty.
    pub fn memory(gpa: Allocator, report: ?*Problem) Allocator.Error!*Conf {
        const c = try gpa.create(Conf);
        c.* = .{ .gpa = gpa, .report = report };
        return c;
    }

    /// In memory, starting with the records of `text` (`--config -`), which
    /// `source` names in messages; the caller wipes `text`.
    pub fn fromText(gpa: Allocator, source: []const u8, text: []const u8, report: ?*Problem) Error!*Conf {
        const c = try memory(gpa, report);
        errdefer c.close();
        c.source = source;
        c.parsed = try parse(gpa, report, source, text);
        return c;
    }

    pub fn close(c: *Conf) void {
        const gpa = c.gpa;
        c.parsed.deinit(gpa);
        freeSecret(gpa, c.text);
        if (c.file) |*f| f.close();
        gpa.destroy(c);
    }

    /// Reload the file if it changed. A file that no longer parses is
    /// reported once, and the previous contents stay in use.
    fn refresh(c: *Conf) Error!void {
        const f = if (c.file) |*f| f else return;
        const text = try f.changed() orelse return;
        if (parse(c.gpa, &f.parse_error, f.path, text)) |p| {
            c.parsed.deinit(c.gpa);
            c.parsed = p;
            freeSecret(c.gpa, c.text);
            c.text = text;
            f.health = .good;
            if (f.stamp.exists) f.checkPrivate();
        } else |e| {
            freeSecret(c.gpa, text);
            if (e == error.OutOfMemory) return e;
            f.markBroken();
        }
    }

    /// A copy of the current records to change, after the file is re-read
    /// and checked writable; `commit` installs it.
    fn begin(c: *Conf) Error!Parsed {
        try c.refresh();
        if (c.file) |*f| try f.writable();
        return c.parsed.clone(c.gpa);
    }

    /// Writes `next` (the file's text re-rendered around it, then parsed
    /// back, so nothing is written that wouldn't load), and installs it.
    /// On failure nothing changes, in the file or in memory.
    fn commit(c: *Conf, next: *Parsed) Error!void {
        const name = if (c.file) |f| f.path else c.source;
        const text = try render(c.gpa, c.text, next);
        errdefer freeSecret(c.gpa, text);
        var back = try parse(c.gpa, c.report, name, text);
        errdefer back.deinit(c.gpa);
        if (c.file) |*f| try f.write(text, file_mode);
        c.parsed.deinit(c.gpa);
        c.parsed = back;
        freeSecret(c.gpa, c.text);
        // In memory, an edit renders from nothing; the text isn't kept.
        if (c.file != null) c.text = text else {
            c.text = &.{};
            freeSecret(c.gpa, text);
        }
    }

    /// NT hashes are password-equivalent: the owner's alone, and a rewrite
    /// may keep a tighter mode but never a looser one.
    const file_mode: tf.Mode = .{ .create = 0o600, .max = 0o600 };

    // ------------------------------------------------------------ settings

    pub fn getSetting(c: *Conf, gpa: Allocator, key: []const u8) Error!?[]u8 {
        try c.refresh();
        const i = c.parsed.findSetting(key) orelse return null;
        return try gpa.dupe(u8, c.parsed.settings.items[i].value);
    }

    pub fn setSetting(c: *Conf, key: []const u8, value: []const u8) Error!void {
        return c.setSettings(&.{.{ .key = key, .value = value }});
    }

    /// Sets each setting in one rewrite: all of them, or, on a failure,
    /// none.
    pub fn setSettings(c: *Conf, values: []const types.SettingValue) Error!void {
        var next = try c.begin();
        defer next.deinit(c.gpa);
        for (values) |v| try next.putSetting(c.gpa, v.key, v.value);
        try c.commit(&next);
    }

    // ------------------------------------------------------------ shares

    pub fn listShares(c: *Conf, gpa: Allocator) Error![]Share {
        try c.refresh();
        var out: std.ArrayList(Share) = .empty;
        errdefer {
            for (out.items) |x| x.free(gpa);
            out.deinit(gpa);
        }
        try out.ensureUnusedCapacity(gpa, c.parsed.shares.items.len);
        for (c.parsed.shares.items) |x| out.appendAssumeCapacity(try x.dupe(gpa));
        types.sortByName(Share, out.items);
        return out.toOwnedSlice(gpa);
    }

    pub fn putShare(c: *Conf, sh: Share) Error!void {
        var next = try c.begin();
        defer next.deinit(c.gpa);
        try next.putShare(c.gpa, sh);
        try c.commit(&next);
    }

    pub fn deleteShare(c: *Conf, name: []const u8) Error!bool {
        var next = try c.begin();
        defer next.deinit(c.gpa);
        const i = next.findShare(name) orelse return false;
        next.shares.orderedRemove(i).free(c.gpa);
        try c.commit(&next);
        return true;
    }

    // ------------------------------------------------------------ users

    pub fn ntHash(c: *Conf, name: []const u8) Error!?[16]u8 {
        try c.refresh();
        return c.parsed.users.items[c.parsed.findUser(name) orelse return null].nt_hash;
    }

    /// User `name`, with the name as stored; the caller frees it.
    pub fn findUser(c: *Conf, gpa: Allocator, name: []const u8) Error!?User {
        try c.refresh();
        const x = c.parsed.users.items[c.parsed.findUser(name) orelse return null];
        return .{ .name = try gpa.dupe(u8, x.name), .has_password = x.nt_hash != null };
    }

    /// Creates or updates a user, setting, keeping, or clearing the hash; a
    /// kept hash of a new user is absent. An existing user keeps the name
    /// as stored.
    pub fn putUser(c: *Conf, name: []const u8, nt_hash: Change([16]u8)) Error!void {
        var next = try c.begin();
        defer next.deinit(c.gpa);
        const i = next.findUser(name) orelse blk: {
            try next.addUser(c.gpa, name, null);
            break :blk next.users.items.len - 1;
        };
        const x = &next.users.items[i];
        switch (nt_hash) {
            .keep => {},
            .clear => x.nt_hash = null,
            .set => |h| x.nt_hash = h,
        }
        try c.commit(&next);
    }

    pub fn deleteUser(c: *Conf, name: []const u8) Error!bool {
        var next = try c.begin();
        defer next.deinit(c.gpa);
        const i = next.findUser(name) orelse return false;
        c.gpa.free(next.users.orderedRemove(i).name);
        try c.commit(&next);
        return true;
    }

    pub fn listUsers(c: *Conf, gpa: Allocator) Error![]User {
        try c.refresh();
        var out: std.ArrayList(User) = .empty;
        errdefer {
            for (out.items) |x| gpa.free(x.name);
            out.deinit(gpa);
        }
        try out.ensureUnusedCapacity(gpa, c.parsed.users.items.len);
        for (c.parsed.users.items) |x| out.appendAssumeCapacity(.{ .name = try gpa.dupe(u8, x.name), .has_password = x.nt_hash != null });
        types.sortByName(User, out.items);
        return out.toOwnedSlice(gpa);
    }
};

const freeSecret = tf.wipeFree;

// ---------------------------------------------------------------- fields

/// Most fields a record line has: `share NAME PATH` and three options.
pub const max_fields = 6;

pub const Fields = struct {
    items: [max_fields][]const u8 = undefined,
    len: usize = 0,
};

pub const SplitError = error{ UnclosedQuote, BadEscape, TooManyFields };

pub fn describeSplit(e: SplitError) []const u8 {
    return switch (e) {
        error.UnclosedQuote => "a quote isn't closed",
        error.BadEscape => "in quotes, a backslash comes only before \" or \\",
        error.TooManyFields => "too many fields",
    };
}

/// Splits `line` into fields at spaces and tabs, each decoded into
/// `scratch` (at least `line.len` bytes: decoding never lengthens). A `"`
/// anywhere in a field starts a quoted part, which may hold spaces and
/// tabs, and `\"` and `\\`.
pub fn split(line: []const u8, scratch: []u8, f: *Fields) SplitError!void {
    var i: usize = 0;
    var o: usize = 0;
    while (true) {
        while (i < line.len and isSpace(line[i])) i += 1;
        if (i == line.len) return;
        if (f.len == max_fields) return error.TooManyFields;
        const start = o;
        while (i < line.len and !isSpace(line[i])) {
            if (line[i] != '"') {
                scratch[o] = line[i];
                o += 1;
                i += 1;
                continue;
            }
            i += 1;
            while (true) {
                if (i == line.len) return error.UnclosedQuote;
                const ch = line[i];
                if (ch == '"') {
                    i += 1;
                    break;
                }
                if (ch == '\\') {
                    if (i + 1 == line.len or (line[i + 1] != '"' and line[i + 1] != '\\')) return error.BadEscape;
                    scratch[o] = line[i + 1];
                    o += 1;
                    i += 2;
                    continue;
                }
                scratch[o] = ch;
                o += 1;
                i += 1;
            }
        }
        f.items[f.len] = scratch[start..o];
        f.len += 1;
    }
}

fn isSpace(ch: u8) bool {
    return ch == ' ' or ch == '\t';
}

/// Whether `s` is written in quotes: it is empty, or holds a space, tab,
/// or quote.
fn needsQuotes(s: []const u8) bool {
    return s.len == 0 or std.mem.indexOfAny(u8, s, " \t\"") != null;
}

/// How long `writeField` writes `s`.
fn fieldLen(s: []const u8) usize {
    if (!needsQuotes(s)) return s.len;
    return 2 + s.len + std.mem.count(u8, s, "\"") + std.mem.count(u8, s, "\\");
}

pub fn writeField(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    if (!needsQuotes(s)) return w.writeAll(s);
    try w.writeByte('"');
    for (s) |ch| {
        if (ch == '"' or ch == '\\') try w.writeByte('\\');
        try w.writeByte(ch);
    }
    try w.writeByte('"');
}

// ---------------------------------------------------------------- records

/// One record, its strings pointing into the parse's scratch or the
/// caller's lists.
const Record = union(Kind) {
    set: struct { key: []const u8, value: []const u8 },
    user: struct { name: []const u8, nt_hash: ?[16]u8 },
    share: Share,
};

const comment_option = "comment=";

/// What a share's option words say: each null when not given.
pub const ShareOptions = struct {
    read_only: ?bool = null,
    guest_ok: ?bool = null,
    comment: ?[]const u8 = null,

    /// `s` with the options given applied.
    pub fn apply(o: ShareOptions, s: Share) Share {
        var t = s;
        if (o.read_only) |v| t.read_only = v;
        if (o.guest_ok) |v| t.guest_ok = v;
        if (o.comment) |c| t.comment = c;
        return t;
    }
};

pub const OptionError = error{ UnknownOption, RepeatedOption } || names.Error;

/// A share's option words, as the config file, the CLI, and
/// `serve --share` all take them: `ro` or `rw`, `guest` or `noguest`,
/// `comment=TEXT` (empty clears), each at most once. On an error, `bad`
/// is the word.
pub fn shareOptions(words: []const []const u8, bad: *[]const u8) OptionError!ShareOptions {
    var o: ShareOptions = .{};
    for (words) |w| {
        bad.* = w;
        if (std.mem.eql(u8, w, "ro") or std.mem.eql(u8, w, "rw")) {
            if (o.read_only != null) return error.RepeatedOption;
            o.read_only = w[1] == 'o';
        } else if (std.mem.eql(u8, w, "guest") or std.mem.eql(u8, w, "noguest")) {
            if (o.guest_ok != null) return error.RepeatedOption;
            o.guest_ok = w[0] == 'g';
        } else if (std.mem.startsWith(u8, w, comment_option)) {
            if (o.comment != null) return error.RepeatedOption;
            const t = w[comment_option.len..];
            try names.comment(t);
            o.comment = t;
        } else return error.UnknownOption;
    }
    return o;
}

/// What `shareOptions`'s error says, for a message that names the word
/// (`optionWord`).
pub fn describeOption(e: OptionError) []const u8 {
    return switch (e) {
        error.UnknownOption => "unknown share option (options are ro, rw, guest, noguest, and comment=TEXT)",
        error.RepeatedOption => "repeats, or contradicts, an earlier option",
        else => |x| names.describe(x),
    };
}

/// An option word as a message names it: `comment=` without its text.
pub fn optionWord(bad: []const u8) []const u8 {
    return bad[0..if (std.mem.startsWith(u8, bad, comment_option)) comment_option.len else bad.len];
}

/// The line a share is written as, without its newline.
pub fn writeShare(w: *Io.Writer, s: Share) Io.Writer.Error!void {
    return writeRecord(w, .{ .share = s });
}

/// The line a setting is written as, without its newline.
pub fn writeSet(w: *Io.Writer, key: []const u8, value: []const u8) Io.Writer.Error!void {
    return writeRecord(w, .{ .set = .{ .key = key, .value = value } });
}

/// The line `rec` is written as, without its newline, exactly
/// `recordLen(rec)` bytes.
fn writeRecord(w: *Io.Writer, rec: Record) Io.Writer.Error!void {
    switch (rec) {
        .set => |s| {
            try w.writeAll("set ");
            try writeField(w, s.key);
            try w.writeByte(' ');
            try writeField(w, s.value);
        },
        .user => |u| {
            try w.writeAll("user ");
            try writeField(w, u.name);
            if (u.nt_hash) |h| {
                var hex = std.fmt.bytesToHex(h, .lower);
                defer std.crypto.secureZero(u8, &hex);
                try w.writeByte(' ');
                try w.writeAll(&hex);
            }
        },
        .share => |s| {
            try w.writeAll("share ");
            try writeField(w, s.name);
            try w.writeByte(' ');
            try writeField(w, s.path);
            if (s.read_only) try w.writeAll(" ro");
            if (s.guest_ok) try w.writeAll(" guest");
            if (s.comment.len > 0) {
                try w.writeAll(" " ++ comment_option);
                try writeField(w, s.comment);
            }
        },
    }
}

fn recordLen(rec: Record) usize {
    return switch (rec) {
        .set => |s| "set ".len + fieldLen(s.key) + 1 + fieldLen(s.value),
        .user => |u| "user ".len + fieldLen(u.name) + if (u.nt_hash != null) @as(usize, 33) else 0,
        .share => |s| "share ".len + fieldLen(s.name) + 1 + fieldLen(s.path) +
            (if (s.read_only) " ro".len else 0) + (if (s.guest_ok) " guest".len else 0) +
            (if (s.comment.len > 0) 1 + comment_option.len + fieldLen(s.comment) else 0),
    };
}

/// One user record line, `user NAME [NT_HASH]` and a newline, for
/// `zsmbd hash`; the caller wipes and frees it.
pub fn formatUserLine(gpa: Allocator, name: []const u8, nt_hash: ?[16]u8) Allocator.Error![]u8 {
    const rec: Record = .{ .user = .{ .name = name, .nt_hash = nt_hash } };
    const out = try gpa.alloc(u8, recordLen(rec) + 1);
    var w: Io.Writer = .fixed(out);
    writeRecord(&w, rec) catch unreachable;
    w.writeByte('\n') catch unreachable;
    return out;
}

/// Whether two records of a kind say the same, so a line that says it
/// already is left as written.
fn sameRecord(a: Record, b: Record) bool {
    return switch (a) {
        .set => |x| std.mem.eql(u8, x.key, b.set.key) and std.mem.eql(u8, x.value, b.set.value),
        .user => |x| std.mem.eql(u8, x.name, b.user.name) and std.meta.eql(x.nt_hash, b.user.nt_hash),
        .share => |x| std.mem.eql(u8, x.name, b.share.name) and std.mem.eql(u8, x.path, b.share.path) and
            std.mem.eql(u8, x.comment, b.share.comment) and x.read_only == b.share.read_only and x.guest_ok == b.share.guest_ok,
    };
}

/// A line without its carriage return, if it ends with one.
fn chomp(raw: []const u8) []const u8 {
    return if (raw.len > 0 and raw[raw.len - 1] == '\r') raw[0 .. raw.len - 1] else raw;
}

/// Blank, or a comment.
fn isNote(line: []const u8) bool {
    const t = std.mem.trim(u8, line, " \t");
    return t.len == 0 or t[0] == '#';
}

/// Parses line `n` of `file`, decoding its fields into `scratch` (at least
/// as long as the line); null for a blank line or a comment. Names, paths,
/// comments, and values are checked by the store's rules (names.zig), as
/// policy checks every change, so a hand edit can't load what the CLI or
/// console would refuse; a share's directory may be missing (an unmounted
/// disk) without breaking the file.
fn parseLine(prob: ?*Problem, file: []const u8, n: usize, raw: []const u8, scratch: []u8) Error!?Record {
    const line = chomp(raw);
    if (isNote(line)) return null;
    for (line) |ch| if ((ch < 0x20 and ch != '\t') or ch == 0x7f) return fail(prob, "{s}:{d}: control characters aren't allowed", .{ file, n });
    var f: Fields = .{};
    split(line, scratch, &f) catch |e| return fail(prob, "{s}:{d}: {s}", .{ file, n, describeSplit(e) });
    const fields = f.items[0..f.len];
    const kind = std.meta.stringToEnum(Kind, fields[0]) orelse
        return fail(prob, "{s}:{d}: expected a set, user, or share line", .{ file, n });
    switch (kind) {
        .set => {
            if (fields.len != 3) return fail(prob, "{s}:{d}: expected set KEY VALUE", .{ file, n });
            // A misspelled setting would be silently ignored otherwise.
            for (types.setting_keys) |k| {
                if (std.mem.eql(u8, k, fields[1])) break;
            } else return fail(prob, "{s}:{d}: unknown setting `{f}`", .{ file, n, names.escaped(fields[1]) });
            names.settingValue(fields[1], fields[2]) catch |e| return fail(prob, "{s}:{d}: set {s}: {s}", .{ file, n, fields[1], names.describe(e) });
            return .{ .set = .{ .key = fields[1], .value = fields[2] } };
        },
        .user => {
            if (fields.len < 2 or fields.len > 3) return fail(prob, "{s}:{d}: expected user NAME [NT_HASH]", .{ file, n });
            names.userName(fields[1]) catch |e| return fail(prob, "{s}:{d}: {s}", .{ file, n, names.describe(e) });
            var nt: ?[16]u8 = null;
            if (fields.len == 3) {
                var h: [16]u8 = undefined;
                if (fields[2].len != 32) return fail(prob, "{s}:{d}: an NT hash is 32 hex digits", .{ file, n });
                _ = std.fmt.hexToBytes(&h, fields[2]) catch return fail(prob, "{s}:{d}: an NT hash is 32 hex digits", .{ file, n });
                nt = h;
            }
            return .{ .user = .{ .name = fields[1], .nt_hash = nt } };
        },
        .share => {
            if (fields.len < 3) return fail(prob, "{s}:{d}: expected share NAME PATH [ro|rw] [guest|noguest] [comment=TEXT]", .{ file, n });
            names.shareName(fields[1]) catch |e| return fail(prob, "{s}:{d}: {s}", .{ file, n, names.describe(e) });
            names.sharePath(fields[2]) catch |e| return fail(prob, "{s}:{d}: {s}", .{ file, n, names.describe(e) });
            var bad: []const u8 = "";
            const o = shareOptions(fields[3..], &bad) catch |e| return fail(prob, "{s}:{d}: `{f}`: {s}", .{ file, n, names.escaped(optionWord(bad)), describeOption(e) });
            return .{ .share = o.apply(.{ .name = fields[1], .path = fields[2] }) };
        },
    }
}

/// The longest line of `text`.
fn longestLine(text: []const u8) usize {
    var most: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| most = @max(most, l.len);
    return most;
}

/// Parses the file's text; `file` names it in error messages, which go to
/// `prob` too. A setting, user, or share given twice is an error, as a
/// hand edit that duplicated one would otherwise lose one of them.
fn parse(gpa: Allocator, prob: ?*Problem, file: []const u8, text: []const u8) Error!Parsed {
    var p: Parsed = .{};
    errdefer p.deinit(gpa);
    // Duplicates are found through it, keyed by the names `p` holds.
    var ix: Index = .{};
    defer ix.deinit(gpa);
    // Fields are decoded here; it may hold a hash, so it's wiped.
    const scratch = try gpa.alloc(u8, longestLine(text));
    defer freeSecret(gpa, scratch);
    var it = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (it.next()) |raw| {
        n += 1;
        const rec = try parseLine(prob, file, n, raw, scratch) orelse continue;
        if (ix.find(rec) != null) return switch (rec) {
            .set => |x| fail(prob, "{s}:{d}: setting {s} appears twice", .{ file, n, x.key }),
            .user => |u| fail(prob, "{s}:{d}: user {s} appears twice", .{ file, n, u.name }),
            .share => |x| fail(prob, "{s}:{d}: share {s} appears twice", .{ file, n, x.name }),
        };
        switch (rec) {
            .set => |x| {
                try p.addSetting(gpa, x.key, x.value);
                try ix.settings.put(gpa, p.settings.items[p.settings.items.len - 1].key, p.settings.items.len - 1);
            },
            .user => |u| {
                try p.addUser(gpa, u.name, u.nt_hash);
                try ix.users.put(gpa, p.users.items[p.users.items.len - 1].name, p.users.items.len - 1);
            },
            .share => |x| {
                try p.addShare(gpa, x);
                try ix.shares.put(gpa, p.shares.items[p.shares.items.len - 1].name, p.shares.items.len - 1);
            },
        }
    }
    return p;
}

// ---------------------------------------------------------------- editing

/// The record of entry `i` of `kind` in `p`.
fn entry(p: *const Parsed, kind: Kind, i: usize) Record {
    return switch (kind) {
        .set => .{ .set = .{ .key = p.settings.items[i].key, .value = p.settings.items[i].value } },
        .user => .{ .user = .{ .name = p.users.items[i].name, .nt_hash = p.users.items[i].nt_hash } },
        .share => .{ .share = p.shares.items[i] },
    };
}

fn count(p: *const Parsed, kind: Kind) usize {
    return switch (kind) {
        .set => p.settings.items.len,
        .user => p.users.items.len,
        .share => p.shares.items.len,
    };
}

const header =
    \\# zsmbd configuration: settings (set KEY VALUE), users
    \\# (user NAME [NT_HASH]), and shares (share NAME PATH [ro] [guest]
    \\# [comment=TEXT]). NT hashes are password-equivalent: keep it private.
    \\
;

/// One line of the old text, as `render` sees it.
const LineInfo = struct {
    kind: ?Kind = null,
    /// The entry the line becomes; null drops it (a record no entry has).
    entry: ?usize = null,
    /// The entry says what the line says: it is kept as written.
    same: bool = false,
};

/// The file's text for `p`, from its last `text`: comments, blank lines,
/// and unchanged records kept as written, in order; a changed record
/// rewritten in place, a removed one dropped; and new records after the
/// last line of their kind, or, with none of it, before the first of a
/// later kind (and the comments right above it), or at the end. A new file
/// gets a header. It holds hashes, so it's built in one buffer allocated
/// up front, the most it can take: one that grew would leave copies
/// behind, unwiped.
fn render(gpa: Allocator, text: []const u8, p: *const Parsed) Error![]u8 {
    const body = if (text.len > 0 and text[text.len - 1] == '\n') text[0 .. text.len - 1] else text;
    const nlines = if (text.len == 0) 0 else std.mem.count(u8, body, "\n") + 1;
    const info = try gpa.alloc(LineInfo, nlines);
    defer gpa.free(info);
    @memset(info, .{});
    var written: [3][]bool = undefined;
    var made: usize = 0;
    defer for (written[0..made]) |w| gpa.free(w);
    for (std.enums.values(Kind)) |k| {
        written[@backingInt(k)] = try gpa.alloc(bool, count(p, k));
        @memset(written[@backingInt(k)], false);
        made += 1;
    }
    const scratch = try gpa.alloc(u8, longestLine(body));
    defer freeSecret(gpa, scratch);
    var ix: Index = try .of(gpa, p);
    defer ix.deinit(gpa);
    // Each line, so a walk back over comments reads none twice.
    const lines = try gpa.alloc([]const u8, nlines);
    defer gpa.free(lines);

    // Which entry each line stands for, and where each kind is.
    var first: [3]?usize = @splat(null);
    var last: [3]?usize = @splat(null);
    var it = std.mem.splitScalar(u8, body, '\n');
    var i: usize = 0;
    while (it.next()) |raw| : (i += 1) {
        if (text.len == 0) break;
        lines[i] = raw;
        // The text was parsed before, so a line that doesn't is kept as is.
        const rec = (parseLine(null, "", i + 1, raw, scratch) catch null) orelse continue;
        const k = @backingInt(std.meta.activeTag(rec));
        info[i].kind = std.meta.activeTag(rec);
        if (first[k] == null) first[k] = i;
        last[k] = i;
        const e = ix.find(rec) orelse continue;
        if (written[k][e]) continue;
        written[k][e] = true;
        info[i].entry = e;
        info[i].same = sameRecord(rec, entry(p, std.meta.activeTag(rec), e));
    }

    // Where each kind's new records go: after line `at`, before it, or at
    // the end.
    const Anchor = union(enum) { after: usize, before: usize, end };
    var anchor: [3]Anchor = undefined;
    for (std.enums.values(Kind)) |k| {
        const ki = @backingInt(k);
        anchor[ki] = if (last[ki]) |l| .{ .after = l } else blk: {
            for (ki + 1..3) |later| if (first[later]) |f| {
                var a = f;
                while (a > 0 and isNoteComment(lines[a - 1])) a -= 1;
                break :blk .{ .before = a };
            };
            break :blk .end;
        };
    }

    // The most it can take: the old text, the header, every entry's line
    // (a changed record's replaces one counted in the old text), and a
    // blank line beside each kind's new group.
    var most: usize = text.len + 1 + header.len + 3;
    for (std.enums.values(Kind)) |k| for (0..count(p, k)) |e| {
        most += recordLen(entry(p, k, e)) + 1;
    };
    const buf = try gpa.alloc(u8, most);
    defer freeSecret(gpa, buf);
    var w: Io.Writer = .fixed(buf);
    const out = &w;
    if (text.len == 0) out.writeAll(header) catch unreachable;

    it = std.mem.splitScalar(u8, body, '\n');
    i = 0;
    while (it.next()) |raw| : (i += 1) {
        if (text.len == 0) break;
        for (std.enums.values(Kind)) |k| if (anchor[@backingInt(k)] == .before and anchor[@backingInt(k)].before == i) {
            if (writeNew(out, p, k, &written)) out.writeByte('\n') catch unreachable;
        };
        if (info[i].kind) |k| {
            if (info[i].entry) |e| {
                if (info[i].same) out.writeAll(raw) catch unreachable else writeRecord(out, entry(p, k, e)) catch unreachable;
                out.writeByte('\n') catch unreachable;
            }
            if (anchor[@backingInt(k)] == .after and anchor[@backingInt(k)].after == i) _ = writeNew(out, p, k, &written);
        } else {
            out.writeAll(raw) catch unreachable;
            out.writeByte('\n') catch unreachable;
        }
    }
    for (std.enums.values(Kind)) |k| if (anchor[@backingInt(k)] == .end and hasNew(k, &written)) {
        const so_far = out.buffered();
        if (so_far.len > 0 and !std.mem.endsWith(u8, so_far, "\n\n")) out.writeByte('\n') catch unreachable;
        _ = writeNew(out, p, k, &written);
    };
    return gpa.dupe(u8, out.buffered());
}

fn isNoteComment(line: []const u8) bool {
    const t = std.mem.trim(u8, line, " \t\r");
    return t.len > 0 and t[0] == '#';
}

fn hasNew(k: Kind, written: *const [3][]bool) bool {
    return std.mem.indexOfScalar(bool, written[@backingInt(k)], false) != null;
}

/// Writes kind `k`'s entries no line has written yet, each on a line of
/// its own; whether there were any.
fn writeNew(out: *Io.Writer, p: *const Parsed, k: Kind, written: *[3][]bool) bool {
    var any = false;
    for (written[@backingInt(k)], 0..) |*done, e| if (!done.*) {
        done.* = true;
        any = true;
        writeRecord(out, entry(p, k, e)) catch unreachable;
        out.writeByte('\n') catch unreachable;
    };
    return any;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const tmpPath = tf.tmpPath;
const readBack = tf.readBack;

fn quiet() std.log.Level {
    const saved = testing.log_level;
    testing.log_level = .err;
    return saved;
}

test "records keep hand edits, and new ones go beside their kind" {
    const saved = quiet();
    defer testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "zsmbd.conf", .data =
        \\# my server
        \\set   workgroup HOME
        \\
        \\# the team
        \\user hal
        \\
        \\# shares
        \\share data /srv/data   ro
        \\share old /srv/old
        \\
    });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const c = try Conf.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "zsmbd.conf"), null);
    defer c.close();

    const wg = (try c.getSetting(testing.allocator, "workgroup")).?;
    defer testing.allocator.free(wg);
    try testing.expectEqualStrings("HOME", wg);
    try c.setSetting("server_name", "HAL9000");
    try c.putUser("art", .{ .set = @splat(0xab) });
    try c.putShare(.{ .name = "Team Docs", .path = "/srv/Team Docs", .comment = "Say \"hi\"", .guest_ok = true });
    try c.putShare(.{ .name = "DATA", .path = "/srv/data", .read_only = true });
    try testing.expect(try c.deleteShare("old"));
    const text = try readBack(&tmp, "zsmbd.conf");
    defer testing.allocator.free(text);
    try testing.expectEqualStrings(
        \\# my server
        \\set   workgroup HOME
        \\set server_name HAL9000
        \\
        \\# the team
        \\user hal
        \\user art abababababababababababababababab
        \\
        \\# shares
        \\share DATA /srv/data ro
        \\share "Team Docs" "/srv/Team Docs" guest comment="Say \"hi\""
        \\
    , text);
    const st = try tmp.dir.statFile(testing.io, "zsmbd.conf", .{});
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);

    const shares = try c.listShares(testing.allocator);
    defer types.freeShares(testing.allocator, shares);
    try testing.expectEqual(@as(usize, 2), shares.len);
    try testing.expectEqualStrings("Say \"hi\"", shares[1].comment);
    try testing.expect(shares[1].guest_ok and !shares[1].read_only);
    try testing.expect((try c.ntHash("ART")) != null);
    try testing.expectEqual(null, try c.ntHash("hal"));

    // A broken edit keeps the last good contents and blocks changes.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "zsmbd.conf", .data = "share art /srv/art\nbogus\n" });
    const again = try c.listShares(testing.allocator);
    defer types.freeShares(testing.allocator, again);
    try testing.expectEqualStrings("DATA", again[0].name);
    try testing.expectError(error.Store, c.setSetting("workgroup", "SKYNET"));
}

test "a new file gets a header and its kinds in order; a missing kind goes before the next" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const c = try Conf.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "etc/zsmbd.conf"), null);
    defer c.close();
    try c.putShare(.{ .name = "data", .path = "/srv/data" });
    try c.putUser("hal", .keep);
    try c.setSetting("encrypt", "yes");
    const text = try readBack(&tmp, "etc/zsmbd.conf");
    defer testing.allocator.free(text);
    try testing.expectEqualStrings(header ++
        \\
        \\set encrypt yes
        \\
        \\user hal
        \\
        \\share data /srv/data
        \\
    , text);
}

test "users: set, keep, clear, and delete a hash" {
    const c = try Conf.memory(testing.allocator, null);
    defer c.close();
    const h: [16]u8 = @splat(0xab);
    try c.putUser("hal", .{ .set = h });
    try c.putUser("admin", .keep);
    try testing.expectEqual(h, (try c.ntHash("HAL")).?);
    try testing.expectEqual(null, try c.ntHash("admin"));
    try c.putUser("ADMIN", .{ .set = h });
    try c.putUser("admin", .keep);
    try testing.expectEqual(h, (try c.ntHash("admin")).?);
    // The name keeps its stored spelling.
    const u = (try c.findUser(testing.allocator, "Admin")).?;
    defer testing.allocator.free(u.name);
    try testing.expectEqualStrings("admin", u.name);
    try c.putUser("admin", .clear);
    try testing.expectEqual(null, try c.ntHash("admin"));
    try testing.expect(try c.deleteUser("hal"));
    try testing.expect(!try c.deleteUser("hal"));
    const users = try c.listUsers(testing.allocator);
    defer types.freeUsers(testing.allocator, users);
    try testing.expect(users.len == 1 and !users[0].has_password);
}

test "records from text in memory, as --config - gives them" {
    const saved = quiet();
    defer testing.log_level = saved;
    const c = try Conf.fromText(testing.allocator, "stdin", "user hal 00112233445566778899aabbccddeeff\nshare docs / ro\n", null);
    defer c.close();
    try testing.expect((try c.ntHash("hal")) != null);
    const shares = try c.listShares(testing.allocator);
    defer types.freeShares(testing.allocator, shares);
    try testing.expect(shares.len == 1 and shares[0].read_only);
    var p: Problem = .{};
    try testing.expectError(error.Store, Conf.fromText(testing.allocator, "stdin", "user hal nothex\n", &p));
    try testing.expectStringStartsWith(p.text(), "stdin:1: an NT hash");
}

test "user names with colons, a leading # or ;, or edge spaces read back" {
    const c = try Conf.fromText(testing.allocator, "stdin",
        \\user " hal:9000 " 00112233445566778899aabbccddeeff
        \\user #art 00112233445566778899aabbccddeeff
        \\user ;skynet
        \\
    , null);
    defer c.close();
    try testing.expect((try c.ntHash(" hal:9000 ")) != null);
    try testing.expect((try c.ntHash("#art")) != null);
    try testing.expect((try c.findUser(testing.allocator, "hal:9000")) == null);
    const u = (try c.findUser(testing.allocator, ";skynet")).?;
    defer testing.allocator.free(u.name);
}

test "errors name their line" {
    const saved = quiet();
    defer testing.log_level = saved;
    const gpa = testing.allocator;
    for ([_]struct { []const u8, []const u8 }{
        .{ "set encrpyt yes\n", "c:1: unknown setting `encrpyt`" },
        .{ "set workgroup\n", "c:1: expected set KEY VALUE" },
        .{ "\nuser\n", "c:2: expected user NAME" },
        .{ "user hal 0011\n", "c:1: an NT hash is 32 hex digits" },
        .{ "user a@b\n", "c:1: user names are" },
        .{ "user hal\nuser HAL\n", "c:2: user HAL appears twice" },
        .{ "share data\n", "c:1: expected share NAME PATH" },
        .{ "share da\"ta /srv\n", "c:1: a quote isn't closed" },
        .{ "share data \"/s\\rv\"\n", "c:1: in quotes, a backslash" },
        .{ "share data /srv ro ro\n", "c:1: `ro`: repeats, or contradicts" },
        .{ "share data /srv ro rw\n", "c:1: `rw`: repeats, or contradicts" },
        .{ "share data /srv comment=a comment=b\n", "c:1: `comment=`: repeats" },
        .{ "share data /srv readonly\n", "c:1: `readonly`: unknown share option" },
        .{ "share data srv\n", "c:1: the share path must be absolute" },
        .{ "share IPC$ /srv\n", "c:1: IPC$ is reserved" },
        .{ "set encrypt maybe\n", "c:1: set encrypt: booleans are yes or no" },
        .{ "set server_name A-NAME-TOO-LONG-X\n", "c:1: set server_name: booleans" },
        // Echoed text is escaped: U+009B is a terminal's CSI.
        .{ "set work\xc2\x9bgroup x\n", "c:1: unknown setting `work\\x9bgroup`" },
        .{ "share d /srv \xc2\x9b\n", "c:1: `\\x9b`: unknown share option" },
        .{ "user a\xc2\x9bb\n", "c:1: user names are" },
        .{ "share data /srv comment=\"a\tb\"\n", "c:1: `comment=`: share comments are" },
        .{ "share \u{212A}ey /srv\nshare key /srv\n", "c:2: share key appears twice" },
        .{ "share a /b ro guest comment=x y\n", "c:1: too many fields" },
        .{ "set workgroup HO\x1bME\n", "c:1: control characters" },
        .{ "set workgroup A\nset workgroup B\n", "c:2: setting workgroup appears twice" },
        .{ "workgroup = HOME\n", "c:1: expected a set, user, or share line" },
        .{ "bogus\n", "c:1: expected a set, user, or share line" },
    }) |case| {
        var p: Problem = .{};
        try testing.expectError(error.Store, parse(gpa, &p, "c", case[0]));
        try testing.expectStringStartsWith(p.text(), case[1]);
    }
    // A share's directory may be missing, and lines may end in CRLF.
    var ok = try parse(gpa, null, "c", "# x\r\nshare usb /Volumes/skynet/not/mounted\r\n  \t\n");
    defer ok.deinit(gpa);
    try testing.expectEqualStrings("/Volumes/skynet/not/mounted", ok.shares.items[0].path);
}

test "a broken file's refusals name its line" {
    const saved = quiet();
    defer testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var p: Problem = .{};
    const path = try tmpPath(&tmp, &buf, "zsmbd.conf");
    const c = try Conf.open(testing.allocator, testing.io, path, &p);
    defer c.close();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "zsmbd.conf", .data = "set workgroup HOME\nshare a\tb /srv\n" });
    try testing.expectError(error.Store, c.setSetting("workgroup", "PERIHELION"));
    var want: [std.fs.max_path_bytes + 64]u8 = undefined;
    try testing.expectStringStartsWith(p.text(), try std.fmt.bufPrint(&want, "{s}:2: the share path must be absolute", .{path}));
    try testing.expect(std.mem.endsWith(u8, p.text(), "; fix it before making changes"));
    // A file that doesn't parse fails to open.
    try testing.expectError(error.Store, Conf.open(testing.allocator, testing.io, path, null));
}

test "a file that can't be checked keeps its last good contents, reported" {
    // Root reaches the directory whatever its mode.
    if (std.c.geteuid() == 0) return error.SkipZigTest;
    const saved = quiet();
    defer testing.log_level = saved;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "d", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "d/zsmbd.conf", .data = "set workgroup HOME\n" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var p: Problem = .{};
    const c = try Conf.open(testing.allocator, io, try tmpPath(&tmp, &buf, "d/zsmbd.conf"), &p);
    defer c.close();
    // Its directory's path can no longer be looked up.
    // Through its parent: once it is 000, its own descriptor can't.
    try tmp.parent_dir.setFilePermissions(io, &tmp.sub_path, .fromMode(0o000), .{});
    defer tmp.parent_dir.setFilePermissions(io, &tmp.sub_path, .fromMode(0o755), .{}) catch {};
    for (0..2) |_| {
        const v = (try c.getSetting(testing.allocator, "workgroup")).?;
        defer testing.allocator.free(v);
        try testing.expectEqualStrings("HOME", v);
    }
    try testing.expect(std.mem.indexOf(u8, p.text(), "cannot check") != null);
    try testing.expectError(error.Store, c.setSetting("workgroup", "PERIHELION"));
    // Reachable again, and unchanged, it keeps its contents, and changes
    // go through.
    try tmp.parent_dir.setFilePermissions(io, &tmp.sub_path, .fromMode(0o755), .{});
    try c.setSetting("workgroup", "PERIHELION");
    const v = (try c.getSetting(testing.allocator, "workgroup")).?;
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("PERIHELION", v);
}

test "an entry the file can't hold is refused, and nothing changes" {
    const saved = quiet();
    defer testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const c = try Conf.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "zsmbd.conf"), null);
    defer c.close();
    try c.putShare(.{ .name = "docs", .path = "/srv" });
    try testing.expectError(error.Store, c.putShare(.{ .name = "ipc$", .path = "/tmp" }));
    try testing.expectError(error.Store, c.putShare(.{ .name = "bad", .path = "/a\nb" }));
    try testing.expectError(error.Store, c.setSettings(&.{ .{ .key = "workgroup", .value = "AWAY" }, .{ .key = "bad key", .value = "x" } }));
    const shares = try c.listShares(testing.allocator);
    defer types.freeShares(testing.allocator, shares);
    try testing.expectEqual(@as(usize, 1), shares.len);
    try testing.expectEqual(null, try c.getSetting(testing.allocator, "workgroup"));
    const text = try readBack(&tmp, "zsmbd.conf");
    defer testing.allocator.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "AWAY") == null);
}

test "fields quote what needs it, and read back as written" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "plain", "two words", "", "say \"hi\"", "back\\slash", "tab\there", "\"" }) |s| {
        var out: [64]u8 = undefined;
        var w: Io.Writer = .fixed(&out);
        try writeField(&w, s);
        try testing.expectEqual(fieldLen(s), w.buffered().len);
        const scratch = try gpa.alloc(u8, w.buffered().len);
        defer gpa.free(scratch);
        var f: Fields = .{};
        try split(w.buffered(), scratch, &f);
        try testing.expectEqual(@as(usize, 1), f.len);
        try testing.expectEqualStrings(s, f.items[0]);
    }
    // Quotes join with the rest of a field, as in a shell.
    var scratch: [32]u8 = undefined;
    var f: Fields = .{};
    try split("a\"b c\"d  e", &scratch, &f);
    try testing.expectEqual(@as(usize, 2), f.len);
    try testing.expectEqualStrings("ab cd", f.items[0]);
}

test "share options: each once, the defaults spelled out too" {
    var bad: []const u8 = "";
    const o = try shareOptions(&.{ "rw", "noguest", "comment=" }, &bad);
    try testing.expect(o.read_only == false and o.guest_ok == false);
    try testing.expectEqualStrings("", o.comment.?);
    const s = o.apply(.{ .name = "d", .path = "/d", .read_only = true, .guest_ok = true, .comment = "x" });
    try testing.expect(!s.read_only and !s.guest_ok and s.comment.len == 0);
    // What isn't given stays.
    const kept = (try shareOptions(&.{"guest"}, &bad)).apply(.{ .name = "d", .path = "/d", .read_only = true });
    try testing.expect(kept.read_only and kept.guest_ok);
    try testing.expectError(error.RepeatedOption, shareOptions(&.{ "guest", "noguest" }, &bad));
    try testing.expectEqualStrings("noguest", bad);
    try testing.expectError(error.UnknownOption, shareOptions(&.{"readonly"}, &bad));
    try testing.expectError(error.InvalidComment, shareOptions(&.{"comment=a\x01"}, &bad));
    try testing.expectEqualStrings("comment=", optionWord(bad));
    // The file takes them, and writes the defaults left out.
    var p = try parse(testing.allocator, null, "c", "share a /a rw noguest\n");
    defer p.deinit(testing.allocator);
    try testing.expect(!p.shares.items[0].read_only and !p.shares.items[0].guest_ok);
    var buf: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeShare(&w, p.shares.items[0]);
    try testing.expectEqualStrings("share a /a", w.buffered());
}

test "a hash line for another machine" {
    const line = try formatUserLine(testing.allocator, "hal", @splat(0xcd));
    defer testing.allocator.free(line);
    try testing.expectEqualStrings("user hal cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n", line);
}

test "fuzz: config parsing and editing" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            const gpa = testing.allocator;
            var p = parse(gpa, null, "fuzz.conf", in) catch return;
            defer p.deinit(gpa);
            // What loads passes the rules every change is checked by.
            for (p.shares.items) |x| {
                try names.shareName(x.name);
                try names.sharePath(x.path);
                try names.comment(x.comment);
            }
            for (p.users.items) |x| try names.userName(x.name);
            for (p.settings.items) |x| try testing.expect(!names.hasControl(x.value));
            // Anything that parses still parses after zsmbd's edits, the
            // edits take effect, and the rest reads back the same.
            var next = try p.clone(gpa);
            defer next.deinit(gpa);
            try next.putSetting(gpa, "workgroup", "PERIHELION");
            try next.putShare(gpa, .{ .name = "hal", .path = "/srv/hal", .comment = "a \"b\"" });
            if (next.findUser("art")) |i| gpa.free(next.users.orderedRemove(i).name) else try next.addUser(gpa, "art", @splat(7));
            const text = try render(gpa, in, &next);
            defer freeSecret(gpa, text);
            var back = try parse(gpa, null, "edited.conf", text);
            defer back.deinit(gpa);
            try testing.expectEqual(next.settings.items.len, back.settings.items.len);
            try testing.expectEqual(next.users.items.len, back.users.items.len);
            try testing.expectEqual(next.shares.items.len, back.shares.items.len);
            var ix: Index = try .of(gpa, &back);
            defer ix.deinit(gpa);
            for (std.enums.values(Kind)) |k| for (0..count(&next, k)) |e| {
                const want = entry(&next, k, e);
                const i = ix.find(want).?;
                try testing.expect(sameRecord(want, entry(&back, k, i)));
            };
            // Editing nothing leaves the text as it was.
            const same = try render(gpa, in, &p);
            defer freeSecret(gpa, same);
            if (in.len > 0 and in[in.len - 1] == '\n') try testing.expectEqualStrings(in, same);
        }
    }.one, &.{
        "# c\nset workgroup HOME\n\nuser hal 00112233445566778899aabbccddeeff\nshare data /srv ro\n",
        "share \"Team Docs\" \"/srv/a b\" guest comment=\"x \\\"y\\\"\"\nuser art\n",
        "set server_name X\r\n",
    });
}

test "parsing frees what it made at every allocation failure" {
    const saved = quiet();
    defer testing.log_level = saved;
    try std.testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: Allocator) !void {
            var p = try parse(gpa, null, "c", "set workgroup A\nuser hal 00112233445566778899aabbccddeeff\nuser art\nshare data /a comment=x\n");
            defer p.deinit(gpa);
            var next = try p.clone(gpa);
            defer next.deinit(gpa);
            const text = try render(gpa, "# x\nshare data /b\n", &next);
            freeSecret(gpa, text);
        }
    }.run, .{});
}

/// An allocator that counts the buffers of at least `big` bytes it hands
/// out, for the test of code that keeps hashes from being copied: a
/// growing buffer is a new one each time, and the copy it leaves behind
/// can't be wiped.
const GrowthCheck = struct {
    child: Allocator,
    big: usize,
    count: usize = 0,

    fn allocator(w: *GrowthCheck) Allocator {
        return .{ .ptr = w, .vtable = &.{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ret: usize) ?[*]u8 {
        const w: *GrowthCheck = @ptrCast(@alignCast(ctx));
        // Text is bytes; the index's maps and the line list are aligned wider.
        if (len >= w.big and a == .@"1") w.count += 1;
        return w.child.rawAlloc(len, a, ret);
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ret: usize) void {
        const w: *GrowthCheck = @ptrCast(@alignCast(ctx));
        w.child.rawFree(m, a, ret);
    }
};

test "a rewrite's buffer never grows, so it leaves no copy of a hash behind" {
    const h: [16]u8 = @splat(0xcd);
    const hex = std.fmt.bytesToHex(h, .lower);
    var w: GrowthCheck = .{ .child = testing.allocator, .big = 1024 };
    const gpa = w.allocator();
    var p: Parsed = .{};
    defer p.deinit(testing.allocator);
    for (0..40) |i| {
        var nb: [8]u8 = undefined;
        try p.addUser(testing.allocator, try std.fmt.bufPrint(&nb, "user{d}", .{i}), h);
    }
    // New, and rewritten from a file with comments and a user who's gone.
    for ([_][]const u8{ "", "# team\nuser user3\n\n# gone\nuser skynet\nuser user1" }) |text| {
        w.count = 0;
        const out = try render(gpa, text, &p);
        defer freeSecret(gpa, out);
        try testing.expect(std.mem.indexOf(u8, out, "user user39 " ++ hex ++ "\n") != null);
        try testing.expect(std.mem.indexOf(u8, out, "skynet") == null);
        // The working buffer and the result: nothing in between.
        try testing.expectEqual(@as(usize, 2), w.count);
    }
}

test "loading and editing take time in proportion to the file, not its square" {
    // 20,000 users, 20,000 comment lines above the first share, and 5,000
    // shares: a quadratic step here took tens of seconds.
    const gpa = std.heap.smp_allocator;
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    for (0..20_000) |i| try text.print(gpa, "user u{d}\n", .{i});
    for (0..20_000) |i| try text.print(gpa, "# note {d}\n", .{i});
    for (0..5_000) |i| try text.print(gpa, "share s{d} /srv\n", .{i});
    const start = Io.Clock.awake.now(testing.io);
    var p = try parse(gpa, null, "big", text.items);
    defer p.deinit(gpa);
    try p.putSetting(gpa, "workgroup", "HOME");
    const out = try render(gpa, text.items, &p);
    defer freeSecret(gpa, out);
    const ms = start.durationTo(Io.Clock.awake.now(testing.io)).toMilliseconds();
    try testing.expectEqual(@as(usize, 20_000), p.users.items.len);
    try testing.expect(std.mem.startsWith(u8, out, "set workgroup HOME\n\nuser u0\n"));
    // Linear work takes well under a second, even in a Debug build.
    try testing.expect(ms < 5_000);
}
