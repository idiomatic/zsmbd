//! A host that depends on libsmbd as a Zig package, the way an embedder
//! does (src/smb/README.md). `.github/package.sh` fetches this checkout
//! as a package and builds this against it, so a file libsmbd needs that
//! the package leaves out (build.zig.zon's `.paths`) fails CI.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dep = b.dependency("smbd_agentic", .{
        .target = target,
        .optimize = optimize,
    });
    const mod = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addImport("smbd", dep.module("smbd"));
    b.installArtifact(b.addExecutable(.{ .name = "host", .root_module = mod }));
}
