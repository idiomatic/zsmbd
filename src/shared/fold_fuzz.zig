//! fold.zig's fuzz target, apart from fold.zig because zsmbd's tests and
//! libsmbd's both import fold.zig, and a fuzz target in two test binaries
//! fights over its corpus. Only libsmbd's test root (smbd.zig) imports this.

const std = @import("std");
const testing = std.testing;
const fold = @import("fold.zig");
const eql = fold.eql;
const prefixLen = fold.prefixLen;
const fuzz = @import("fuzz.zig");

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
