//! Unicode simple case folding (statuses C and S of CaseFolding.txt,
//! docs/specifications/CaseFolding.txt), for every case-insensitive name
//! comparison: lookup fallback, wildcard matching, and renames.
//!
//! The table is built at compile time from the file itself (the build
//! adds it as the anonymous import `case_folding`), as runs of code points
//! that map by one offset, every one or every other code point: about 200
//! runs for some 1,500 mappings.
//!
//! Windows differs: NTFS compares names by upper-casing each UTF-16 unit
//! through the volume's upcase table, so a few names Windows tells apart
//! fold equal here (the Kelvin sign and `k`, `ẞ` and `ß`, the Ångström
//! sign and `å`, and characters beyond the BMP, which Windows never
//! changes).

const std = @import("std");

/// A run of mappings: `lo`, `lo + stride`, ... up to `hi` map to
/// themselves plus `delta`; the code points between them don't map.
const Run = struct {
    lo: u21,
    hi: u21,
    delta: i32,
    stride: u2,
};

const runs: []const Run = build(@embedFile("case_folding"));

/// The CaseFolding.txt mappings of statuses C and S, as runs.
fn build(comptime text: []const u8) []const Run {
    @setEvalBranchQuota(10_000_000);
    comptime var out: [2048]Run = undefined;
    comptime var n: usize = 0;
    comptime var lines = std.mem.splitScalar(u8, text, '\n');
    inline while (comptime lines.next()) |line| {
        comptime {
            if (line.len == 0 or line[0] == '#') continue;
            var fields = std.mem.splitSequence(u8, line, "; ");
            const code = std.fmt.parseInt(u21, fields.next().?, 16) catch unreachable;
            const status = fields.next().?;
            if (!std.mem.eql(u8, status, "C") and !std.mem.eql(u8, status, "S")) continue;
            const to = std.fmt.parseInt(u21, fields.next().?, 16) catch unreachable;
            const delta = @as(i32, to) - @as(i32, code);
            if (n > 0) {
                const r = &out[n - 1];
                if (r.delta == delta) {
                    if (r.lo == r.hi and code - r.hi <= 2) {
                        r.stride = @intCast(code - r.hi);
                        r.hi = code;
                        continue;
                    }
                    if (code == r.hi + r.stride) {
                        r.hi = code;
                        continue;
                    }
                }
            }
            out[n] = .{ .lo = code, .hi = code, .delta = delta, .stride = 1 };
            n += 1;
        }
    }
    const final = out[0..n].*;
    return &final;
}

/// `cp`'s simple case folding.
pub fn fold(cp: u21) u21 {
    if (cp < 0x80) return std.ascii.toLower(@intCast(cp));
    var lo: usize = 0;
    var hi: usize = runs.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        const r = runs[mid];
        if (cp < r.lo) {
            hi = mid;
        } else if (cp > r.hi) {
            lo = mid + 1;
        } else {
            if ((cp - r.lo) % r.stride != 0) return cp;
            return @intCast(@as(i32, cp) + r.delta);
        }
    }
    return cp;
}

/// One unit of a name: a folded code point, or, for a byte that starts
/// no valid UTF-8 sequence, `invalid` plus the byte, so such bytes match
/// only themselves.
pub const Unit = u32;
pub const invalid: Unit = 0x110000;

/// Folded units of a UTF-8 string, one code point (or invalid byte) at a time.
pub const Units = struct {
    s: []const u8,
    i: usize = 0,

    pub fn next(it: *Units) ?Unit {
        if (it.i >= it.s.len) return null;
        const b = it.s[it.i];
        if (b < 0x80) {
            it.i += 1;
            return std.ascii.toLower(b);
        }
        const len = std.unicode.utf8ByteSequenceLength(b) catch return it.bad();
        if (it.i + len > it.s.len) return it.bad();
        const cp = std.unicode.utf8Decode(it.s[it.i..][0..len]) catch return it.bad();
        it.i += len;
        return fold(cp);
    }

    fn bad(it: *Units) Unit {
        const b = it.s[it.i];
        it.i += 1;
        return invalid + b;
    }
};

/// Whether `a` and `b` are equal under simple case folding.
pub fn eql(a: []const u8, b: []const u8) bool {
    var x: Units = .{ .s = a };
    var y: Units = .{ .s = b };
    while (true) {
        const u = x.next();
        const v = y.next();
        if (u == null or v == null) return u == null and v == null;
        if (u.? != v.?) return false;
    }
}

/// When `s` starts with `prefix` under simple case folding, the length
/// in bytes of `s`'s part that matched; else null.
pub fn prefixLen(s: []const u8, prefix: []const u8) ?usize {
    var x: Units = .{ .s = s };
    var y: Units = .{ .s = prefix };
    while (y.next()) |v| {
        const u = x.next() orelse return null;
        if (u != v) return null;
    }
    return x.i;
}

/// Fold `s` into `buf` as units; null when it has more units than fit.
pub fn units(s: []const u8, buf: []Unit) ?[]Unit {
    var it: Units = .{ .s = s };
    var n: usize = 0;
    while (it.next()) |u| {
        if (n == buf.len) return null;
        buf[n] = u;
        n += 1;
    }
    return buf[0..n];
}

const testing = std.testing;

test "simple case folding" {
    try testing.expect(eql("é", "É"));
    try testing.expect(eql("Hal.TXT", "hal.txt"));
    try testing.expect(!eql("hal", "hal9000"));
    // ß folds to "ss" only under full folding: simply, it stays ß.
    try testing.expectEqual(@as(u21, 0xDF), fold(0xDF));
    try testing.expect(!eql("ß", "ss"));
    // ẞ (U+1E9E) folds to ß (status S).
    try testing.expect(eql("\u{1E9E}", "ß"));
    // The Kelvin sign folds to k (status C), its bytes counting three.
    try testing.expect(eql("\u{212A}", "k"));
    try testing.expectEqual(@as(?usize, 3), prefixLen("\u{212A}/x", "K"));
    // Σ and final ς both fold to σ.
    try testing.expect(eql("ΣΑΣ", "σας"));
    try testing.expect(eql("ς", "Σ"));
    // Alternating runs: Ā (U+0100) and ā (U+0101), and ā maps to itself.
    try testing.expectEqual(@as(u21, 0x101), fold(0x100));
    try testing.expectEqual(@as(u21, 0x101), fold(0x101));
    // Beyond the BMP: Deseret 𐐀 and 𐐨.
    try testing.expect(eql("\u{10400}", "\u{10428}"));
    // Turkish dotted İ has only a full (F) and a Turkic (T) folding.
    try testing.expectEqual(@as(u21, 0x130), fold(0x130));
}

test "invalid UTF-8 compares bytewise" {
    try testing.expect(eql("\xff", "\xff"));
    try testing.expect(!eql("\xc3", "\xe3"));
    try testing.expect(eql("a\xffB", "A\xffb"));
    // A truncated sequence matches only itself, not a code point.
    try testing.expect(!eql("\xc3", "\xc3\xa9"));
    try testing.expect(!eql("\xc3\x89", "\xc3"));
}

test "the table covers CaseFolding.txt's C and S lines" {
    @setEvalBranchQuota(10_000_000);
    var mapped = try std.DynamicBitSetUnmanaged.initEmpty(testing.allocator, 0x110000);
    defer mapped.deinit(testing.allocator);
    var lines = std.mem.splitScalar(u8, @embedFile("case_folding"), '\n');
    var count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var fields = std.mem.splitSequence(u8, line, "; ");
        const code = try std.fmt.parseInt(u21, fields.next().?, 16);
        const status = fields.next().?;
        if (!std.mem.eql(u8, status, "C") and !std.mem.eql(u8, status, "S")) continue;
        const to = try std.fmt.parseInt(u21, fields.next().?, 16);
        try testing.expectEqual(to, fold(code));
        mapped.set(code);
        count += 1;
    }
    // And every other code point maps to itself.
    for (0..0x110000) |cp| {
        if (!mapped.isSet(cp)) try testing.expectEqual(@as(u21, @intCast(cp)), fold(@intCast(cp)));
    }
    try testing.expect(count > 1400);
    try testing.expect(runs.len < count / 4);
}

const fuzz = @import("../shared/fuzz.zig");

test "fuzz: folded comparison is an equivalence that prefixes agree with" {
    try fuzz.run({}, struct {
        fn one(_: void, in: []const u8) !void {
            // "a\x00b"
            const z = std.mem.indexOfScalar(u8, in, 0) orelse in.len;
            const a = in[0..z];
            const b = if (z < in.len) in[z + 1 ..] else "";
            try testing.expect(eql(a, a));
            try testing.expectEqual(eql(a, b), eql(b, a));
            if (prefixLen(a, b)) |n| {
                try testing.expect(n <= a.len);
                try testing.expect(eql(a[0..n], b));
            }
            if (eql(a, b)) try testing.expectEqual(@as(?usize, a.len), prefixLen(a, b));
        }
    }.one, &.{ "\u{e9}\x00\u{c9}", "\xff\x00\xff", "\u{212A}/x\x00k", "\xc3\x00\xc3\xa9", "\u{3a3}\u{3c2}\x00\u{3c3}\u{3a3}" });
}
