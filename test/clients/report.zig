//! The output of `run` and `client`: one `PASS name[: note]`,
//! `FAIL name: why`, or `SKIP name: why` line per step on stdout, flushed
//! as it goes, and a summary on stderr.

const std = @import("std");
const Io = std.Io;

pub const Report = struct {
    out: *Io.Writer,
    passed: usize = 0,
    failed: usize = 0,
    skipped: usize = 0,

    /// The step running now, for the panic handler's line.
    pub var current: ?[]const u8 = null;

    pub fn pass(r: *Report, name: []const u8, note: []const u8) void {
        r.passed += 1;
        if (note.len == 0) r.line("PASS {s}\n", .{name}) else r.line("PASS {s}: {s}\n", .{ name, note });
    }

    pub fn fail(r: *Report, name: []const u8, comptime fmt: []const u8, args: anytype) void {
        r.failed += 1;
        r.line("FAIL {s}: " ++ fmt ++ "\n", .{name} ++ args);
    }

    pub fn skip(r: *Report, name: []const u8, why: []const u8) void {
        r.skipped += 1;
        r.line("SKIP {s}: {s}\n", .{ name, why });
    }

    fn line(r: *Report, comptime fmt: []const u8, args: anytype) void {
        r.out.print(fmt, args) catch {};
        r.out.flush() catch {};
    }

    pub fn summary(r: *const Report) void {
        std.debug.print("zsmbw: {d} passed, {d} failed, {d} skipped\n", .{ r.passed, r.failed, r.skipped });
    }

    /// The exit status: 1 if any step failed.
    pub fn status(r: *const Report) u8 {
        return if (r.failed == 0) 0 else 1;
    }
};
