const std = @import("std");
const zon = @import("build.zig.zon");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const linkage = b.option(std.builtin.LinkMode, "linkage", "Linkage type for the library") orelse .static;
    const test_filters = b.option([]const []const u8, "test-filter", "Skip tests that do not match any filter") orelse &.{};

    const version = std.SemanticVersion.parse(zon.version) catch @panic("invalid version in build.zig.zon");

    const options = b.addOptions();
    options.addOption([:0]const u8, "version_string", zon.version);
    options.addOption(u32, "version_major", @intCast(version.major));
    options.addOption(u32, "version_minor", @intCast(version.minor));
    options.addOption(u32, "version_patch", @intCast(version.patch));

    const mod = b.addModule("libpanto", .{
        .root_source_file = b.path("src/abi.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addOptions("build_options", options);

    const wf = b.addWriteFiles();
    const version_header = wf.add("panto_version.h", b.fmt(
        \\#ifndef PANTO_VERSION_H
        \\#define PANTO_VERSION_H
        \\
        \\#define PANTO_VERSION_MAJOR {d}
        \\#define PANTO_VERSION_MINOR {d}
        \\#define PANTO_VERSION_PATCH {d}
        \\#define PANTO_VERSION_STRING "{s}"
        \\
        \\#endif /* PANTO_VERSION_H */
        \\
    , .{ version.major, version.minor, version.patch, zon.version }));

    const pc_file = wf.add("libpanto.pc", b.fmt(
        \\prefix=${{pcfiledir}}/../..
        \\exec_prefix=${{prefix}}
        \\libdir=${{exec_prefix}}/lib
        \\includedir=${{prefix}}/include
        \\
        \\Name: libpanto
        \\Description: Standalone, zero-dependency, lossless RFC-compliant MIME parsing and editing library
        \\Version: {s}
        \\Libs: -L${{libdir}} -lpanto
        \\Cflags: -I${{includedir}}
        \\
    , .{zon.version}));

    const lib = b.addLibrary(.{
        .name = "panto",
        .linkage = linkage,
        .version = version,
        .root_module = mod,
    });
    lib.installHeader(b.path("include/panto.h"), "panto.h");
    lib.installHeader(version_header, "panto_version.h");
    b.installArtifact(lib);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(pc_file, .lib, "pkgconfig/libpanto.pc").step);

    const mod_tests = b.addTest(.{
        .root_module = mod,
        .filters = test_filters,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const panto_c = b.addTranslateC(.{
        .root_source_file = b.path("include/panto.h"),
        .target = target,
        .optimize = optimize,
    });
    panto_c.addIncludePath(b.path("include"));
    panto_c.addIncludePath(wf.getDirectory());

    const abi_layout_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/abi_layout.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libpanto", .module = mod },
                .{ .name = "panto_c", .module = panto_c.createModule() },
            },
        }),
    });
    abi_layout_tests.root_module.linkLibrary(lib);
    const run_abi_layout_tests = b.addRunArtifact(abi_layout_tests);

    const c_smoke = b.addExecutable(.{
        .name = "c_smoke",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    c_smoke.root_module.addCSourceFile(.{
        .file = b.path("test/c_smoke.c"),
        .flags = &.{ "-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic" },
    });
    c_smoke.root_module.addIncludePath(b.path("include"));
    c_smoke.root_module.addIncludePath(wf.getDirectory());
    c_smoke.root_module.linkLibrary(lib);
    const run_c_smoke = b.addRunArtifact(c_smoke);

    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_abi_layout_tests.step);
    test_step.dependOn(&run_c_smoke.step);
}
