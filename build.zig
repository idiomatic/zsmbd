const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    // The version has one source, build.zig.zon; the code reads it as
    // @import("build_options").version.
    const options = b.addOptions();
    options.addOption([]const u8, "version", @import("build.zig.zon").version);
    mod.addOptions("build_options", options);

    const exe = b.addExecutable(.{ .name = "zsmbd", .root_module = mod });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run zsmbd");
    run_step.dependOn(&run_cmd.step);

    // libsmbd, the SMB server for embedding: smb/ and shared/ only, so it
    // carries nothing else of zsmbd's.
    const smbd = b.addModule("smbd", .{
        .root_source_file = b.path("src/smbd.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    // libsmbd for C: `zig build lib` installs lib/libsmbd.a, the shared
    // library, and include/smbd.h.
    const c_mod = b.createModule(.{
        .root_source_file = b.path("src/smbd_c.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
    });
    c_mod.addOptions("build_options", options);
    const lib_static = b.addLibrary(.{ .name = "smbd", .linkage = .static, .root_module = c_mod });
    lib_static.bundle_compiler_rt = true;
    lib_static.installHeader(b.path("include/smbd.h"), "smbd.h");
    const lib_shared = b.addLibrary(.{
        .name = "smbd",
        .linkage = .dynamic,
        .root_module = c_mod,
        .version = std.SemanticVersion.parse(@import("build.zig.zon").version) catch unreachable,
    });
    const lib_step = b.step("lib", "Build libsmbd for C (lib/ and include/)");
    lib_step.dependOn(&b.addInstallArtifact(lib_static, .{}).step);
    lib_step.dependOn(&b.addInstallArtifact(lib_shared, .{}).step);

    // The C interface, end to end, from C.
    const c_test = b.addExecutable(.{ .name = "smbd-c-test", .root_module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    }) });
    c_test.root_module.addCSourceFile(.{ .file = b.path("test/c/smoke.c"), .flags = &.{ "-std=c11", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-Werror" } });
    c_test.root_module.addIncludePath(b.path("include"));
    c_test.root_module.linkLibrary(lib_static);

    // zsmbt, the protocol test tool (test/torture). It shares only the
    // protocol constants and the crypto primitives with the server.
    const torture_mod = b.createModule(.{
        .root_source_file = b.path("test/torture/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    torture_mod.addImport("proto", b.createModule(.{ .root_source_file = b.path("src/smb/proto.zig") }));
    torture_mod.addImport("crypto", b.createModule(.{ .root_source_file = b.path("src/shared/crypto.zig") }));
    const zsmbt = b.addExecutable(.{ .name = "zsmbt", .root_module = torture_mod });
    const torture_step = b.step("torture", "Build zsmbt, the protocol test tool");
    torture_step.dependOn(&b.addInstallArtifact(zsmbt, .{}).step);

    // zsmbw, the client workload (test/clients), for the guests it runs
    // in, and for this host, where `zsmbw seed` makes its fixture.
    const clients_step = b.step("clients", "Build zsmbw, the client workload, for macOS and Windows guests");
    const client_targets = [_]std.Target.Query{
        .{ .cpu_arch = .aarch64, .os_tag = .macos },
        .{ .cpu_arch = .x86_64, .os_tag = .macos },
        .{ .cpu_arch = .aarch64, .os_tag = .windows },
        .{ .cpu_arch = .x86_64, .os_tag = .windows },
    };
    var client_exes: [client_targets.len]*std.Build.Step.Compile = undefined;
    for (client_targets, &client_exes) |query, *exe_out| {
        const zsmbw = addZsmbw(b, b.resolveTargetQuery(query), .ReleaseSafe, options);
        exe_out.* = zsmbw;
        const dir = b.fmt("clients/{s}-{s}", .{ @tagName(query.cpu_arch.?), @tagName(query.os_tag.?) });
        clients_step.dependOn(&b.addInstallArtifact(zsmbw, .{
            .dest_dir = .{ .override = .{ .custom = dir } },
            .pdb_dir = .disabled,
        }).step);
    }
    const zsmbw_host = addZsmbw(b, target, optimize, options);
    clients_step.dependOn(&b.addInstallArtifact(zsmbw_host, .{}).step);

    const tests = b.addTest(.{ .root_module = mod });
    const smbd_tests = b.addTest(.{ .root_module = smbd });
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&b.addRunArtifact(tests).step);
    test_step.dependOn(&b.addRunArtifact(smbd_tests).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = torture_mod })).step);
    const zsmbw_tests = b.addTest(.{ .root_module = zsmbw_host.root_module });
    test_step.dependOn(&b.addRunArtifact(zsmbw_tests).step);
    test_step.dependOn(&b.addRunArtifact(c_test).step);
    // The command line, which exits from main: each case's status and
    // what it says (docs/reference.md, CLI, Behavior; serve, --share;
    // bench, Bounds).
    for ([_]Case{
        .{ .args = &.{}, .code = 2, .stderr = "zsmbd: give a command\n" },
        .{ .args = &.{"--bogus"}, .code = 2, .stderr = "zsmbd: unknown option --bogus\n" },
        .{ .args = &.{"--config"}, .code = 2, .stderr = "zsmbd: --config needs FILE or -\n" },
        .{ .args = &.{"--socket"}, .code = 2, .stderr = "zsmbd: --socket needs PATH or none\n" },
        .{ .args = &.{"bogus"}, .code = 2, .stderr = "zsmbd: unknown command bogus\n" },
        .{ .args = &.{ "help", "extra" }, .code = 2, .stderr = "usage: zsmbd" },
        .{ .args = &.{ "share", "--help" }, .code = 0, .stdout = "  share NAME [PATH] [OPTION...]   add it" },
        .{ .args = &.{"share"}, .code = 2, .stderr = "zsmbd: give --config FILE\n" },
        .{ .args = &.{ "--config", "-", "user" }, .code = 2, .stderr = "zsmbd: --config - works only with serve\n" },
        .{ .args = &.{"--version"}, .code = 0, .stdout = b.fmt("zsmbd {s}\n", .{@import("build.zig.zon").version}) },
        .{ .args = &.{ "serve", "--share", "docs", "--smb", "127.0.0.1:0" }, .code = 2, .stderr = "zsmbd: --share: " },
        .{ .args = &.{ "serve", "--share", "docs /tmp bogus", "--smb", "127.0.0.1:0" }, .code = 2, .stderr = "zsmbd: --share: " },
        .{ .args = &.{ "serve", "--share", "docs /nonexistent-zsmbd-test", "--smb", "127.0.0.1:0" }, .code = 1, .stderr = "zsmbd: --share: " },
        .{ .args = &.{ "serve", "--share", "a /tmp", "--share", "A /tmp", "--smb", "127.0.0.1:0" }, .code = 1, .stderr = "zsmbd: --share: " },
        .{ .args = &.{ "bench", "run" }, .code = 2, .stderr = "  bench run ROOT" },
        .{ .args = &.{ "bench", "run", "/mnt", "--mib", "0" }, .code = 2, .stderr = "zsmbd: bench: --mib takes 1 to 65536\n" },
        .{ .args = &.{ "bench", "run", "/nonexistent-zsmbd-test" }, .code = 1, .stderr = "zsmbd: bench: /nonexistent-zsmbd-test: " },
    }) |case| addCase(b, test_step, exe, case);
    // zsmbw bench's, the same way (docs/reference.md, bench, Bounds;
    // test/clients/README.md, zsmbw bench).
    for ([_]Case{
        .{ .args = &.{ "bench", "run" }, .code = 2, .stderr = "zsmbw: bench: run needs ROOT\n" },
        .{ .args = &.{ "bench", "seed", "/srv" }, .code = 2, .stderr = "zsmbw: bench: seed is zsmbd's, on the server\n" },
        .{ .args = &.{ "bench", "run", "/nonexistent-zsmbd-test" }, .code = 1, .stderr = "zsmbw: bench: /nonexistent-zsmbd-test: " },
    }) |case| addCase(b, test_step, zsmbw_host, case);

    // dist.sh's link fixer, run by the release jobs.
    const distlinks_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path(".github/distlinks.zig"),
        .target = b.graph.host,
    }) });
    test_step.dependOn(&b.addRunArtifact(distlinks_tests).step);

    // ARCHITECTURE.md's module dependencies: src/'s imports, read from the build root, and
    // read every run (the files aren't inputs the cache would see).
    // It also loads examples/zsmbd.conf with zsmbd's own parser, built for
    // this machine (`docs_check` in main.zig).
    const host_zsmbd = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = b.graph.host,
        .link_libc = true,
    });
    host_zsmbd.addOptions("build_options", options);
    const layering = b.addRunArtifact(b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("test/layering/layering.zig"),
        .target = b.graph.host,
        .imports = &.{.{ .name = "zsmbd", .module = host_zsmbd }},
    }) }));
    layering.setCwd(b.path("."));
    layering.has_side_effects = true;
    test_step.dependOn(&layering.step);

    // Builds, without running or installing, for another target:
    //   zig build check -Dtarget=x86_64-linux-gnu
    const check_step = b.step("check", "Build without running or installing, for other targets");
    check_step.dependOn(&exe.step);
    check_step.dependOn(&tests.step);
    check_step.dependOn(&smbd_tests.step);
    check_step.dependOn(&zsmbt.step);
    check_step.dependOn(&zsmbw_host.step);
    check_step.dependOn(&zsmbw_tests.step);
    for (client_exes) |e| check_step.dependOn(&e.step);
    check_step.dependOn(&lib_static.step);
}

/// One command line's exit status and what it says, as a test.
const Case = struct { args: []const []const u8, code: u8, stderr: []const u8 = "", stdout: []const u8 = "" };

fn addCase(b: *std.Build, test_step: *std.Build.Step, exe: *std.Build.Step.Compile, case: Case) void {
    const run = b.addRunArtifact(exe);
    run.addArgs(case.args);
    run.expectExitCode(case.code);
    if (case.stderr.len > 0) run.expectStdErrMatch(case.stderr);
    if (case.stdout.len > 0) run.expectStdOutMatch(case.stdout);
    run.skip_foreign_checks = true;
    test_step.dependOn(&run.step);
}

/// zsmbw for one target: std and src/bench/ only (no libc on
/// Windows; macOS's libc for copyfile, statfs, and xattrs), with zsmbd's
/// version.
fn addZsmbw(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, options: *std.Build.Step.Options) *std.Build.Step.Compile {
    const mod = b.createModule(.{
        .root_source_file = b.path("test/clients/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = target.result.os.tag == .macos,
    });
    mod.addOptions("build_options", options);
    // zsmbd bench's code, which needs std only.
    mod.addImport("bench", b.createModule(.{ .root_source_file = b.path("src/bench/root.zig") }));
    return b.addExecutable(.{ .name = "zsmbw", .root_module = mod });
}
