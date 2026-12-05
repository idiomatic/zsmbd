//! The fixture `zsmbw seed` makes and `zsmbw run` expects: names,
//! contents, and big.bin's bytes, drawn from a fixed-seed generator so
//! the guest knows its SHA-256 without asking the host.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

/// The numbered small files in the read-write share: f1.txt to f200.txt.
pub const small_count = 200;

/// The large file, in the read-write share's root.
pub const big_name = "big.bin";
pub const big_size = 20_000_000;
/// The generator's seed for big.bin; other seeds make other big files.
pub const big_seed: u64 = 0x7a73_6d62_7700_0001;
/// SHA-256 of big.bin (`big_size` bytes of `Stream.init(big_seed)`).
pub const big_sha256 = "c57a6aa5f8c71a084d25a04dc74518e06cba31ada24113828e90167378689071";

/// The nested file and its content.
pub const deep_path = "sub/deep/x.txt";
pub const deep_content = "deep\n";
/// The directory holding it, also the target of big-move.
pub const sub_dir = "sub";

/// The read-only share's one file and its content.
pub const ro_name = "r.txt";
pub const ro_content = "read only\n";

/// "file N\n", the content of fN.txt.
pub fn smallContent(buf: []u8, n: usize) []const u8 {
    return std.fmt.bufPrint(buf, "file {d}\n", .{n}) catch unreachable;
}

/// "fN.txt".
pub fn smallName(buf: []u8, n: usize) []const u8 {
    return std.fmt.bufPrint(buf, "f{d}.txt", .{n}) catch unreachable;
}

/// Every name the read-write share's root holds once seeded.
pub fn rootNames(gpa: std.mem.Allocator) ![][]const u8 {
    var names: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    for (1..small_count + 1) |n| {
        var buf: [16]u8 = undefined;
        try names.append(gpa, try gpa.dupe(u8, smallName(&buf, n)));
    }
    try names.append(gpa, try gpa.dupe(u8, big_name));
    try names.append(gpa, try gpa.dupe(u8, sub_dir));
    return names.toOwnedSlice(gpa);
}

pub fn freeNames(gpa: std.mem.Allocator, names: [][]const u8) void {
    for (names) |n| gpa.free(n);
    gpa.free(names);
}

/// SplitMix64, written out here rather than taken from std, so big.bin's
/// bytes (each output little-endian) never change with Zig's version.
pub const Stream = struct {
    state: u64,

    pub fn init(seed: u64) Stream {
        return .{ .state = seed };
    }

    fn next(s: *Stream) u64 {
        s.state +%= 0x9e37_79b9_7f4a_7c15;
        var z = s.state;
        z = (z ^ (z >> 30)) *% 0xbf58_476d_1ce4_e5b9;
        z = (z ^ (z >> 27)) *% 0x94d0_49bb_1331_11eb;
        return z ^ (z >> 31);
    }

    /// Fills `buf`, whose length is a multiple of 8, with the next bytes.
    pub fn fill(s: *Stream, buf: []u8) void {
        std.debug.assert(buf.len % 8 == 0);
        var i: usize = 0;
        while (i < buf.len) : (i += 8) std.mem.writeInt(u64, buf[i..][0..8], s.next(), .little);
    }
};

/// The chunk size for writing and hashing large files: a multiple of 8,
/// as is `big_size` less any number of whole chunks.
pub const chunk = 1 << 20;

comptime {
    std.debug.assert((big_size % chunk) % 8 == 0);
}

/// The SHA-256, in lowercase hex, of `size` bytes of `Stream.init(seed)`.
pub fn streamSha256(buf: []u8, seed: u64, size: u64) [64]u8 {
    var s: Stream = .init(seed);
    var h: Sha256 = .init(.{});
    var left = size;
    while (left > 0) {
        const n: usize = @intCast(@min(left, buf.len));
        s.fill(buf[0..n]);
        h.update(buf[0..n]);
        left -= n;
    }
    return std.fmt.bytesToHex(h.finalResult(), .lower);
}

test "big.bin's SHA-256 matches its generator" {
    const buf = try std.testing.allocator.alloc(u8, chunk);
    defer std.testing.allocator.free(buf);
    const got = streamSha256(buf, big_seed, big_size);
    try std.testing.expectEqualStrings(big_sha256, &got);
}

test "the stream's first bytes are SplitMix64's" {
    // SplitMix64 from seed 0 starts 0xe220a8397b1dcdaf (Vigna's reference).
    var s: Stream = .init(0);
    var buf: [8]u8 = undefined;
    s.fill(&buf);
    try std.testing.expectEqual(@as(u64, 0xe220a8397b1dcdaf), std.mem.readInt(u64, &buf, .little));
}

test "the root holds 202 distinct names" {
    const gpa = std.testing.allocator;
    const names = try rootNames(gpa);
    defer freeNames(gpa, names);
    try std.testing.expectEqual(@as(usize, small_count + 2), names.len);
    for (names, 0..) |a, i| for (names[i + 1 ..]) |b| try std.testing.expect(!std.mem.eql(u8, a, b));
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("f200.txt", smallName(&buf, 200));
    try std.testing.expectEqualStrings("file 7\n", smallContent(&buf, 7));
}
