//! Settings and shares in a plain-text file (`--config FILE`), or in memory
//! when `serve` is given none. The file may be edited by hand; a changed
//! file is reloaded on the next lookup. zsmbd's own edits keep everything they don't change
//! (comments, order, layout):
//!
//!     # Settings come before the first section; comments are whole lines.
//!     server_name = FILES
//!     # One section per share; read_only and guest_ok default to no.
//!     [data]
//!     path = /srv/data
//!     comment = Team files
//!     read_only = yes
//!
//! Callers serialize access (Db.mutex).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const db = @import("types.zig");
const tf = @import("textfile.zig");
const File = tf.File;
const Error = tf.Error;
const fail = tf.fail;
const trim = tf.trim;
const Share = db.Share;

const names = @import("names.zig");
const Problem = tf.Problem;

const Setting = struct { key: []u8, value: []u8 };

/// Settings and shares in one configuration file.
pub const Conf = struct {
    gpa: Allocator,
    /// Null: in memory only, so changes end with the process.
    file: ?File = null,
    text: []u8 = &.{},
    settings: std.ArrayList(Setting) = .empty,
    shares: std.ArrayList(Share) = .empty,
    /// Where problems are reported (the store's).
    report: ?*Problem = null,

    pub fn open(gpa: Allocator, io: Io, path: []const u8, report: ?*Problem) Error!*Conf {
        const c = try gpa.create(Conf);
        // Once `file` is open, `close` frees `c` too.
        c.* = .{ .gpa = gpa, .report = report, .file = File.open(gpa, io, path, report) catch |e| {
            gpa.destroy(c);
            return e;
        } };
        errdefer c.close();
        try c.refresh();
        if (c.file.?.broken) return error.Store;
        return c;
    }

    /// Settings and shares that live only in memory, starting empty.
    pub fn memory(gpa: Allocator, report: ?*Problem) Allocator.Error!*Conf {
        const c = try gpa.create(Conf);
        c.* = .{ .gpa = gpa, .report = report };
        return c;
    }

    pub fn close(c: *Conf) void {
        const gpa = c.gpa;
        c.clear();
        if (c.file) |*f| f.close();
        gpa.destroy(c);
    }

    fn clear(c: *Conf) void {
        const gpa = c.gpa;
        for (c.settings.items) |x| {
            gpa.free(x.key);
            gpa.free(x.value);
        }
        c.settings.deinit(gpa);
        for (c.shares.items) |x| x.free(gpa);
        c.shares.deinit(gpa);
        gpa.free(c.text);
        c.text = &.{};
    }

    /// Reload the file if it changed. A file that no longer parses is
    /// reported once, and the previous contents stay in use.
    fn refresh(c: *Conf) Error!void {
        const f = if (c.file) |*f| f else return;
        const text = try f.changed() orelse return;
        if (c.install(text, &f.parse_error)) {
            f.broken = false;
        } else |e| {
            c.gpa.free(text);
            if (e == error.OutOfMemory) return e;
            f.markBroken();
        }
    }

    /// Parse `text` (taking ownership on success) as the new configuration.
    fn install(c: *Conf, text: []u8, p: ?*Problem) Error!void {
        const gpa = c.gpa;
        var settings: std.ArrayList(Setting) = .empty;
        var shares: std.ArrayList(Share) = .empty;
        errdefer {
            for (settings.items) |x| {
                gpa.free(x.key);
                gpa.free(x.value);
            }
            settings.deinit(gpa);
            for (shares.items) |x| x.free(gpa);
            shares.deinit(gpa);
        }
        try parseConf(gpa, p, if (c.file) |f| f.path else "settings", text, &settings, &shares);
        c.clear();
        c.text = text;
        c.settings = settings;
        c.shares = shares;
    }

    fn edit(c: *Conf) Error!Editor {
        try c.refresh();
        if (c.file) |*f| try f.writable();
        return Editor.init(c.gpa, c.text);
    }

    /// Install edited text: parse it, then write it.
    fn commit(c: *Conf, ed: *Editor) Error!void {
        const text = try ed.text();
        c.install(text, c.report) catch |e| {
            c.gpa.free(text);
            return e;
        };
        if (c.file) |*f| try f.write(c.text, file_mode);
    }

    /// No secrets: readable by all when new, and a hand-set mode is kept.
    const file_mode: tf.Mode = .{ .create = 0o644, .max = 0o777 };

    pub fn getSetting(c: *Conf, gpa: Allocator, key: []const u8) Error!?[]u8 {
        try c.refresh();
        for (c.settings.items) |x| if (std.mem.eql(u8, x.key, key)) return try gpa.dupe(u8, x.value);
        return null;
    }

    pub fn setSetting(c: *Conf, key: []const u8, value: []const u8) Error!void {
        return c.setSettings(&.{.{ .key = key, .value = value }});
    }

    /// Sets each setting in one rewrite: all of them, or, on a failure,
    /// none.
    pub fn setSettings(c: *Conf, values: []const db.SettingValue) Error!void {
        var ed = try c.edit();
        defer ed.deinit();
        for (values) |v| try ed.set(ed.global(), v.key, v.value);
        try c.commit(&ed);
    }

    pub fn listShares(c: *Conf, gpa: Allocator) Error![]Share {
        try c.refresh();
        var out: std.ArrayList(Share) = .empty;
        errdefer {
            for (out.items) |x| x.free(gpa);
            out.deinit(gpa);
        }
        try out.ensureUnusedCapacity(gpa, c.shares.items.len);
        for (c.shares.items) |x| out.appendAssumeCapacity(try x.dupe(gpa));
        db.sortByName(Share, out.items);
        return out.toOwnedSlice(gpa);
    }

    pub fn putShare(c: *Conf, sh: Share) Error!void {
        var ed = try c.edit();
        defer ed.deinit();
        const r = ed.section(sh.name) orelse try ed.addSection(sh.name);
        try ed.setHeader(r, sh.name);
        // Each edit can move the section's lines, so find it again. A name
        // the file would read differently (`global`, surrounding spaces) is
        // refused by validation; here it is an error rather than a panic.
        try ed.set(try ed.sectionOf(sh.name), "path", sh.path);
        if (sh.comment.len > 0) try ed.set(try ed.sectionOf(sh.name), "comment", sh.comment) else ed.remove(try ed.sectionOf(sh.name), "comment");
        if (sh.read_only) try ed.set(try ed.sectionOf(sh.name), "read_only", "yes") else ed.remove(try ed.sectionOf(sh.name), "read_only");
        if (sh.guest_ok) try ed.set(try ed.sectionOf(sh.name), "guest_ok", "yes") else ed.remove(try ed.sectionOf(sh.name), "guest_ok");
        try c.commit(&ed);
    }

    pub fn deleteShare(c: *Conf, name: []const u8) Error!bool {
        var ed = try c.edit();
        defer ed.deinit();
        const r = ed.section(name) orelse return false;
        ed.removeSection(r);
        try c.commit(&ed);
        return true;
    }
};

const Line = union(enum) {
    blank,
    header: []const u8,
    pair: struct { key: []const u8, value: []const u8 },
    bad,
};

fn classify(raw: []const u8) Line {
    const l = trim(raw);
    if (l.len == 0 or l[0] == '#' or l[0] == ';') return .blank;
    if (l[0] == '[') {
        if (l[l.len - 1] != ']') return .bad;
        return .{ .header = trim(l[1 .. l.len - 1]) };
    }
    const eq = std.mem.indexOfScalar(u8, l, '=') orelse return .bad;
    const key = trim(l[0..eq]);
    if (key.len == 0) return .bad;
    return .{ .pair = .{ .key = key, .value = trim(l[eq + 1 ..]) } };
}

fn isGlobal(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "global");
}

/// yes, true, on, or 1; no, false, off, or 0 (case-insensitive). The one
/// reading of a boolean, for share options and settings alike.
pub fn parseBool(v: []const u8) ?bool {
    for ([_][]const u8{ "yes", "true", "on", "1" }) |t| if (std.ascii.eqlIgnoreCase(v, t)) return true;
    for ([_][]const u8{ "no", "false", "off", "0" }) |f| if (std.ascii.eqlIgnoreCase(v, f)) return false;
    return null;
}

/// Parses configuration text; `file` names it in error messages, which go
/// to `p` too. Names, paths, comments, and setting values are checked by
/// the store's rules (names.zig), as policy checks every change, so a hand
/// edit can't load what the CLI or console would refuse; a share's
/// directory may be missing (an unmounted disk) without breaking the file.
fn parseConf(gpa: Allocator, prob: ?*Problem, file: []const u8, text: []const u8, settings: *std.ArrayList(Setting), shares: *std.ArrayList(Share)) Error!void {
    var share: ?*Share = null;
    // The line of `share`'s header, for an error about the whole section.
    var share_line: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (it.next()) |raw| {
        n += 1;
        switch (classify(raw)) {
            .blank => {},
            .bad => return fail(prob, "{s}:{d}: expected `key = value` or `[share]`", .{ file, n }),
            .header => |name| {
                if (share) |sh| if (sh.path.len == 0) return fail(prob, "{s}:{d}: share [{s}] has no path", .{ file, share_line, sh.name });
                if (isGlobal(name)) {
                    share = null;
                    continue;
                }
                names.shareName(name) catch |e| return fail(prob, "{s}:{d}: {s}", .{ file, n, names.describe(e) });
                for (shares.items) |x| if (names.sameShare(x.name, name)) return fail(prob, "{s}:{d}: share [{s}] appears twice", .{ file, n, name });
                const sh = try shares.addOne(gpa);
                sh.* = .{ .name = &.{}, .path = &.{}, .comment = &.{} };
                sh.name = try gpa.dupe(u8, name);
                share = sh;
                share_line = n;
            },
            .pair => |p| if (names.hasControl(p.key)) {
                return fail(prob, "{s}:{d}: control characters aren't allowed", .{ file, n });
            } else if (share) |sh| {
                if (std.mem.eql(u8, p.key, "path")) {
                    names.sharePath(p.value) catch |e| return fail(prob, "{s}:{d}: {s}", .{ file, n, names.describe(e) });
                    // Copy before freeing, so a failed copy leaves no freed slice.
                    const v = try gpa.dupe(u8, p.value);
                    gpa.free(sh.path);
                    sh.path = v;
                } else if (std.mem.eql(u8, p.key, "comment")) {
                    names.comment(p.value) catch |e| return fail(prob, "{s}:{d}: {s}", .{ file, n, names.describe(e) });
                    const v = try gpa.dupe(u8, p.value);
                    gpa.free(sh.comment);
                    sh.comment = v;
                } else if (std.mem.eql(u8, p.key, "read_only") or std.mem.eql(u8, p.key, "guest_ok")) {
                    const v = parseBool(p.value) orelse return fail(prob, "{s}:{d}: {s} is yes or no", .{ file, n, p.key });
                    if (p.key[0] == 'r') sh.read_only = v else sh.guest_ok = v;
                } else return fail(prob, "{s}:{d}: unknown share option `{s}`", .{ file, n, p.key });
            } else {
                // A misspelled setting would be silently ignored otherwise.
                for (db.setting_keys) |k| {
                    if (std.mem.eql(u8, k, p.key)) break;
                } else return fail(prob, "{s}:{d}: unknown setting `{s}`", .{ file, n, p.key });
                if (names.hasControl(p.value)) return fail(prob, "{s}:{d}: control characters aren't allowed", .{ file, n });
                const old = for (settings.items) |*x| {
                    if (std.mem.eql(u8, x.key, p.key)) break x;
                } else null;
                if (old) |x| {
                    const v = try gpa.dupe(u8, p.value);
                    gpa.free(x.value);
                    x.value = v;
                } else {
                    try settings.ensureUnusedCapacity(gpa, 1);
                    const k = try gpa.dupe(u8, p.key);
                    errdefer gpa.free(k);
                    settings.appendAssumeCapacity(.{ .key = k, .value = try gpa.dupe(u8, p.value) });
                }
            },
        }
    }
    if (share) |sh| if (sh.path.len == 0) return fail(prob, "{s}:{d}: share [{s}] has no path", .{ file, share_line, sh.name });
}

// ---------------------------------------------------------------- editing

/// Line-based editor for zsmbd.conf that leaves untouched lines as they are.
const Editor = struct {
    arena: std.heap.ArenaAllocator,
    lines: std.ArrayList([]const u8) = .empty,

    const Range = struct { header: ?usize, start: usize, end: usize };

    fn init(gpa: Allocator, conf: []const u8) Error!Editor {
        var ed: Editor = .{ .arena = .init(gpa) };
        errdefer ed.arena.deinit();
        const a = ed.arena.allocator();
        if (conf.len == 0) {
            try ed.lines.append(a, "# zsmbd settings (key = value), then one [section] per share.");
        } else {
            var it = std.mem.splitScalar(u8, if (conf[conf.len - 1] == '\n') conf[0 .. conf.len - 1] else conf, '\n');
            while (it.next()) |l| try ed.lines.append(a, l);
        }
        return ed;
    }

    fn deinit(ed: *Editor) void {
        ed.arena.deinit();
    }

    fn text(ed: *Editor) Error![]u8 {
        const gpa = ed.arena.child_allocator;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        for (ed.lines.items) |l| {
            try out.appendSlice(gpa, l);
            try out.append(gpa, '\n');
        }
        return out.toOwnedSlice(gpa);
    }

    fn headerAt(ed: *Editor, i: usize) ?[]const u8 {
        return switch (classify(ed.lines.items[i])) {
            .header => |h| h,
            else => null,
        };
    }

    fn endOf(ed: *Editor, start: usize) usize {
        var i = start;
        while (i < ed.lines.items.len and ed.headerAt(i) == null) i += 1;
        return i;
    }

    /// The settings that come before the first section.
    fn global(ed: *Editor) Range {
        return .{ .header = null, .start = 0, .end = ed.endOf(0) };
    }

    fn section(ed: *Editor, name: []const u8) ?Range {
        for (ed.lines.items, 0..) |_, i| {
            const h = ed.headerAt(i) orelse continue;
            if (!isGlobal(h) and names.sameShare(h, name)) return .{ .header = i, .start = i + 1, .end = ed.endOf(i + 1) };
        }
        return null;
    }

    fn sectionOf(ed: *Editor, name: []const u8) Error!Range {
        return ed.section(name) orelse fail(null, "share [{s}] can't be written to this file", .{name});
    }

    fn addSection(ed: *Editor, name: []const u8) Error!Range {
        const a = ed.arena.allocator();
        const n = ed.lines.items.len;
        if (n > 0 and trim(ed.lines.items[n - 1]).len > 0) try ed.lines.append(a, "");
        try ed.lines.append(a, try std.fmt.allocPrint(a, "[{s}]", .{name}));
        const h = ed.lines.items.len - 1;
        return .{ .header = h, .start = h + 1, .end = h + 1 };
    }

    fn setHeader(ed: *Editor, r: Range, name: []const u8) Error!void {
        ed.lines.items[r.header.?] = try std.fmt.allocPrint(ed.arena.allocator(), "[{s}]", .{name});
    }

    fn isKey(ed: *Editor, i: usize, key: []const u8) bool {
        return switch (classify(ed.lines.items[i])) {
            .pair => |p| std.mem.eql(u8, p.key, key),
            else => false,
        };
    }

    /// Set `key` in region `r`. The parser keeps a key's last value, so the
    /// last occurrence is replaced and earlier ones are removed. A setting is
    /// also removed from `[global]` sections, which would override it.
    fn set(ed: *Editor, r: Range, key: []const u8, value: []const u8) Error!void {
        const a = ed.arena.allocator();
        const line = try std.fmt.allocPrint(a, "{s} = {s}", .{ key, value });
        if (r.header == null) ed.removeFromGlobalSections(key);
        var keep: ?usize = null;
        var i = r.end;
        while (i > r.start) {
            i -= 1;
            if (!ed.isKey(i, key)) continue;
            if (keep) |*k| {
                _ = ed.lines.orderedRemove(i);
                k.* -= 1;
            } else keep = i;
        }
        if (keep) |k| {
            ed.lines.items[k] = line;
            return;
        }
        const end = r.end;
        // After the region's last setting; else after its opening comments.
        var at = r.start;
        for (r.start..end) |j| switch (classify(ed.lines.items[j])) {
            .pair => at = j + 1,
            else => {},
        };
        if (at == r.start) {
            while (at < end and trim(ed.lines.items[at]).len > 0) at += 1;
        }
        if (at < ed.lines.items.len and ed.headerAt(at) != null) try ed.lines.insert(a, at, "");
        try ed.lines.insert(a, at, line);
    }

    fn removeFromGlobalSections(ed: *Editor, key: []const u8) void {
        var in_global = false;
        var i: usize = 0;
        while (i < ed.lines.items.len) {
            if (ed.headerAt(i)) |h| in_global = isGlobal(h);
            if (in_global and ed.isKey(i, key)) _ = ed.lines.orderedRemove(i) else i += 1;
        }
    }

    /// Remove every occurrence of `key` in region `r`.
    fn remove(ed: *Editor, r: Range, key: []const u8) void {
        var i = r.end;
        while (i > r.start) {
            i -= 1;
            if (ed.isKey(i, key)) _ = ed.lines.orderedRemove(i);
        }
    }

    /// Remove a section, leaving the comments and blank lines at its end,
    /// which introduce the next section.
    fn removeSection(ed: *Editor, r: Range) void {
        var start = r.header.?;
        var end = r.end;
        while (end > r.start and classify(ed.lines.items[end - 1]) == .blank) end -= 1;
        if (start > 0 and trim(ed.lines.items[start - 1]).len == 0) start -= 1;
        ed.lines.replaceRangeAssumeCapacity(start, end - start, &.{});
    }
};
// ---------------------------------------------------------------- tests

const testing = std.testing;
const tmpPath = tf.tmpPath;
const readBack = tf.readBack;

test "settings and shares keep hand edits" {
    // A broken file is logged as a warning, which here is expected.
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "zsmbd.conf", .data =
        \\# my server
        \\workgroup = HOME
        \\
        \\# team files
        \\[data]
        \\path = /srv/data
        \\read_only = yes
        \\
    });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const c = try Conf.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "zsmbd.conf"), null);
    defer c.close();

    const wg = (try c.getSetting(testing.allocator, "workgroup")).?;
    defer testing.allocator.free(wg);
    try testing.expectEqualStrings("HOME", wg);
    try c.setSetting("server_name", "HAL9000");
    try c.setSetting("workgroup", "PERIHELION");
    try c.putShare(.{ .name = "art", .path = "/srv/art", .comment = "Pictures", .guest_ok = true });
    try c.putShare(.{ .name = "DATA", .path = "/srv/data2" });
    const text = try readBack(&tmp, "zsmbd.conf");
    defer testing.allocator.free(text);
    try testing.expectEqualStrings(
        \\# my server
        \\workgroup = PERIHELION
        \\server_name = HAL9000
        \\
        \\# team files
        \\[DATA]
        \\path = /srv/data2
        \\
        \\[art]
        \\path = /srv/art
        \\comment = Pictures
        \\guest_ok = yes
        \\
    , text);

    try testing.expect(try c.deleteShare("data"));
    try testing.expect(!try c.deleteShare("data"));
    const shares = try c.listShares(testing.allocator);
    defer db.freeShares(testing.allocator, shares);
    try testing.expectEqual(@as(usize, 1), shares.len);
    try testing.expect(shares[0].guest_ok and !shares[0].read_only);

    // A broken edit keeps the last good contents and blocks changes.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "zsmbd.conf", .data = "[art]\npath = /srv/art\nbogus\n" });
    const again = try c.listShares(testing.allocator);
    defer db.freeShares(testing.allocator, again);
    try testing.expectEqualStrings("art", again[0].name);
    try testing.expectError(error.Store, c.setSetting("workgroup", "SKYNET"));
}

fn freeParsed(gpa: Allocator, settings: *std.ArrayList(Setting), shares: *std.ArrayList(Share)) void {
    for (settings.items) |x| {
        gpa.free(x.key);
        gpa.free(x.value);
    }
    settings.deinit(gpa);
    for (shares.items) |x| x.free(gpa);
    shares.deinit(gpa);
}

test "fuzz: configuration parsing and editing" {
    try @import("../shared/fuzz.zig").run({}, struct {
        fn one(_: void, in: []const u8) !void {
            const gpa = testing.allocator;
            var settings: std.ArrayList(Setting) = .empty;
            var shares: std.ArrayList(Share) = .empty;
            defer freeParsed(gpa, &settings, &shares);
            parseConf(gpa, null, "fuzz.conf", in, &settings, &shares) catch return;
            // What loads passes the rules every change is checked by.
            for (shares.items) |x| {
                try names.shareName(x.name);
                try names.sharePath(x.path);
                try names.comment(x.comment);
            }
            for (settings.items) |x| try testing.expect(!names.hasControl(x.value));
            // Anything that parses still parses after zsmbd's edits, and
            // the edits take effect.
            var ed = try Editor.init(gpa, in);
            defer ed.deinit();
            try ed.set(ed.global(), "workgroup", "PERIHELION");
            const r = ed.section("hal") orelse try ed.addSection("hal");
            try ed.setHeader(r, "hal");
            try ed.set(ed.section("hal").?, "path", "/srv/hal");
            const text = try ed.text();
            defer gpa.free(text);
            var s2: std.ArrayList(Setting) = .empty;
            var sh2: std.ArrayList(Share) = .empty;
            defer freeParsed(gpa, &s2, &sh2);
            try parseConf(gpa, null, "edited.conf", text, &s2, &sh2);
            const found = for (sh2.items) |x| {
                if (std.ascii.eqlIgnoreCase(x.name, "hal")) break std.mem.eql(u8, x.path, "/srv/hal");
            } else false;
            try testing.expect(found);
            const wg = for (s2.items) |x| {
                if (std.mem.eql(u8, x.key, "workgroup")) break x.value;
            } else "";
            try testing.expectEqualStrings("PERIHELION", wg);
        }
    }.one, &.{ "# c\nworkgroup = HOME\n\n[data]\npath = /srv\nread_only = yes\n", "[global]\nserver_name=X\n[hal]\npath=/a\ncomment = c\n", "a=b\n[x]\npath=/\n" });
}

test "a file that doesn't parse fails to open" {
    // Its errors are logged as warnings, which here are expected.
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "zsmbd.conf", .data = "not a setting\n" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    try testing.expectError(error.Store, Conf.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "zsmbd.conf"), null));
}

test "in memory, changes apply and nothing is written" {
    const c = try Conf.memory(testing.allocator, null);
    defer c.close();
    try c.setSetting("workgroup", "HOME");
    try c.putShare(.{ .name = "docs", .path = "/srv/docs", .read_only = true });
    const wg = (try c.getSetting(testing.allocator, "workgroup")).?;
    defer testing.allocator.free(wg);
    try testing.expectEqualStrings("HOME", wg);
    const shares = try c.listShares(testing.allocator);
    defer db.freeShares(testing.allocator, shares);
    try testing.expect(shares.len == 1 and shares[0].read_only);
    try testing.expect(try c.deleteShare("DOCS"));
}

test "a share the file can't hold is an error, not a crash" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const c = try Conf.open(testing.allocator, testing.io, try tmpPath(&tmp, &buf, "zsmbd.conf"), null);
    defer c.close();
    try testing.expectError(error.Store, c.putShare(.{ .name = "global", .path = "/tmp" }));
    try testing.expectError(error.Store, c.putShare(.{ .name = " docs", .path = "/tmp" }));
}

test "errors name their line, and unknown settings are errors" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    const gpa = testing.allocator;
    const Parsed = struct {
        settings: std.ArrayList(Setting) = .empty,
        shares: std.ArrayList(Share) = .empty,
        fn deinit(p: *@This()) void {
            for (p.settings.items) |x| {
                testing.allocator.free(x.key);
                testing.allocator.free(x.value);
            }
            p.settings.deinit(testing.allocator);
            for (p.shares.items) |x| x.free(testing.allocator);
            p.shares.deinit(testing.allocator);
        }
    };
    for ([_][]const u8{ "encrpyt = yes\n", "[data]\ncomment = x\n\n[pub]\npath = /srv\n", "[\u{212A}ey]\npath = /srv\n[key]\npath = /srv\n" }) |text| {
        var p: Parsed = .{};
        defer p.deinit();
        try testing.expectError(error.Store, parseConf(gpa, null, "c", text, &p.settings, &p.shares));
    }
    var p: Parsed = .{};
    defer p.deinit();
    try parseConf(gpa, null, "c", "encrypt = on\n[data]\npath = /srv\nread_only = off\n", &p.settings, &p.shares);
    try testing.expectEqual(@as(?bool, true), parseBool(p.settings.items[0].value));
    try testing.expect(!p.shares.items[0].read_only);
}

test "hand edits are checked as changes are, naming file and line" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    const gpa = testing.allocator;
    for ([_]struct { []const u8, []const u8 }{
        .{ "[da\tta]\npath = /srv\n", "c:1: share names are" },
        .{ "[IPC$]\npath = /srv\n", "c:1: IPC$ and global are reserved" },
        .{ "[data]\npath = srv\n", "c:2: the share path must be absolute" },
        .{ "[data]\npath = /srv\ncomment = a\tb\n", "c:3: share comments are" },
        .{ "\n[data]\npath = /srv\ncomment = \x1b[2J\n", "c:4: share comments are" },
        .{ "\n[data]\npath = /srv\nco\x1bmment = x\n", "c:4: control characters" },
        .{ "workgroup = HO\x1bME\n", "c:1: control characters" },
    }) |case| {
        var settings: std.ArrayList(Setting) = .empty;
        var shares: std.ArrayList(Share) = .empty;
        defer freeParsed(gpa, &settings, &shares);
        var p: Problem = .{};
        try testing.expectError(error.Store, parseConf(gpa, &p, "c", case[0], &settings, &shares));
        try testing.expectStringStartsWith(p.text(), case[1]);
    }
    // A share's directory may be missing: the file still loads.
    var settings: std.ArrayList(Setting) = .empty;
    var shares: std.ArrayList(Share) = .empty;
    defer freeParsed(gpa, &settings, &shares);
    try parseConf(gpa, null, "c", "[usb]\npath = /Volumes/skynet/not/mounted\n", &settings, &shares);
}

test "a broken file's refusals name its line" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    var p: Problem = .{};
    const path = try tmpPath(&tmp, &buf, "zsmbd.conf");
    const c = try Conf.open(testing.allocator, testing.io, path, &p);
    defer c.close();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "zsmbd.conf", .data = "workgroup = HOME\n[a\tb]\npath = /srv\n" });
    try testing.expectError(error.Store, c.setSetting("workgroup", "PERIHELION"));
    var want: [std.fs.max_path_bytes + 64]u8 = undefined;
    try testing.expectStringStartsWith(p.text(), try std.fmt.bufPrint(&want, "{s}:2: share names are", .{path}));
    try testing.expect(std.mem.endsWith(u8, p.text(), "; fix it before making changes"));
}

test "parsing frees what it made at every allocation failure" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    try std.testing.checkAllAllocationFailures(testing.allocator, struct {
        fn parse(gpa: Allocator) !void {
            var settings: std.ArrayList(Setting) = .empty;
            var shares: std.ArrayList(Share) = .empty;
            defer {
                for (settings.items) |x| {
                    gpa.free(x.key);
                    gpa.free(x.value);
                }
                settings.deinit(gpa);
                for (shares.items) |x| x.free(gpa);
                shares.deinit(gpa);
            }
            try parseConf(gpa, null, "c", "workgroup = A\nworkgroup = B\n[data]\npath = /a\npath = /b\ncomment = x\ncomment = y\n", &settings, &shares);
            const copy = try shares.items[0].dupe(gpa);
            copy.free(gpa);
        }
    }.parse, .{});
}
