const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const bolt_dep = b.dependency("bolt", .{
        .target = target,
        .optimize = optimize,
    });
    const bolt_mod = bolt_dep.module("bolt");

    const mod = b.addModule("zstreamkit", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "bolt", .module = bolt_mod },
        },
    });

    const exe = b.addExecutable(.{
        .name = "zstreamkit",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zstreamkit", .module = mod },
                .{ .name = "bolt", .module = bolt_mod },
            },
        }),
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    b.step("run", "Run the room relay").dependOn(&run_cmd.step);

    const probe = b.addExecutable(.{
        .name = "zstreamkit-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/probe.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zstreamkit", .module = mod },
                .{ .name = "bolt", .module = bolt_mod },
            },
        }),
    });
    b.installArtifact(probe);
    const probe_cmd = b.addRunArtifact(probe);
    probe_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| probe_cmd.addArgs(args);
    b.step("probe", "Speak HTTP/3 or moqt-23 to a running relay").dependOn(&probe_cmd.step);

    const tests = b.addTest(.{ .root_module = mod });
    const run_tests = b.addRunArtifact(tests);
    b.step("test", "Run tests").dependOn(&run_tests.step);
}
