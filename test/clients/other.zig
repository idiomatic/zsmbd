//! Other OSes (Linux, for `seed` on a Linux server host): std.Io's copy,
//! and no free-space call; macOS's and Windows's own steps skip.

const std = @import("std");
const steps = @import("steps.zig");
const Ctx = steps.Ctx;
const Error = steps.Error;

pub const deleteOpenFile = steps.deleteOpenFilePosix;

pub fn copy(c: *Ctx, from: [:0]const u8, to: [:0]const u8) Error![]const u8 {
    std.Io.Dir.cwd().copyFile(from, .cwd(), to, c.io, .{ .replace = false }) catch |e| return c.failed("copy to", to, e);
    return "std.Io copyFile";
}

pub fn freeSpace(c: *Ctx) Error!steps.FreeSpace {
    return c.skip("zsmbw reads free space on macOS and Windows only");
}
