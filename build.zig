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
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addOptions("build_options", options);

    const abi_mod = b.createModule(.{
        .root_source_file = b.path("src/abi.zig"),
        .target = target,
        .optimize = optimize,
        .pic = true,
    });
    abi_mod.addOptions("build_options", options);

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
        .root_module = abi_mod,
    });
    lib.installHeader(b.path("include/panto.h"), "panto.h");
    lib.installHeader(version_header, "panto_version.h");
    b.installArtifact(lib);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(pc_file, .lib, "pkgconfig/libpanto.pc").step);

    const root_tests = b.addTest(.{
        .root_module = mod,
        .filters = test_filters,
    });
    const run_root_tests = b.addRunArtifact(root_tests);

    const abi_tests = b.addTest(.{
        .root_module = abi_mod,
        .filters = test_filters,
    });
    const run_abi_tests = b.addRunArtifact(abi_tests);

    const zig_api_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/zig_api.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libpanto", .module = mod },
            },
        }),
        .filters = test_filters,
    });
    const run_zig_api_tests = b.addRunArtifact(zig_api_tests);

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
                .{ .name = "libpanto", .module = abi_mod },
                .{ .name = "panto_c", .module = panto_c.createModule() },
            },
        }),
    });
    abi_layout_tests.root_module.linkLibrary(lib);
    const run_abi_layout_tests = b.addRunArtifact(abi_layout_tests);

    const c_flags: []const []const u8 = if (linkage == .static)
        &.{ "-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-DPANTO_STATIC" }
    else
        &.{ "-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic" };

    const addCExe = struct {
        fn buildExe(
            builder: *std.Build,
            exe_name: []const u8,
            c_path: []const u8,
            flags: []const []const u8,
            resolved_target: std.Build.ResolvedTarget,
            opt: std.builtin.OptimizeMode,
            gen_dir: std.Build.LazyPath,
            panto_lib: *std.Build.Step.Compile,
        ) *std.Build.Step.Compile {
            const exe = builder.addExecutable(.{
                .name = exe_name,
                .root_module = builder.createModule(.{
                    .target = resolved_target,
                    .optimize = opt,
                    .link_libc = true,
                }),
            });
            exe.root_module.addCSourceFile(.{
                .file = builder.path(c_path),
                .flags = flags,
            });
            exe.root_module.addIncludePath(builder.path("include"));
            exe.root_module.addIncludePath(gen_dir);
            exe.root_module.linkLibrary(panto_lib);
            return exe;
        }
    }.buildExe;

    const c_smoke = addCExe(b, "c_smoke", "test/c_smoke.c", c_flags, target, optimize, wf.getDirectory(), lib);
    const run_c_smoke = b.addRunArtifact(c_smoke);

    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_root_tests.step);
    test_step.dependOn(&run_abi_tests.step);
    test_step.dependOn(&run_zig_api_tests.step);
    test_step.dependOn(&run_abi_layout_tests.step);
    test_step.dependOn(&run_c_smoke.step);

    const compose_example = addCExe(b, "example-compose_with_attachments", "examples/compose_with_attachments.c", c_flags, target, optimize, wf.getDirectory(), lib);
    const smime_c_example = addCExe(b, "example-smime_workflow_c", "examples/smime_workflow.c", c_flags, target, optimize, wf.getDirectory(), lib);

    const smime_zig_example = b.addExecutable(.{
        .name = "example-smime_workflow_zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/smime_workflow.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libpanto", .module = mod },
            },
        }),
    });

    const install_compose_example = b.addInstallArtifact(compose_example, .{});
    const install_smime_c_example = b.addInstallArtifact(smime_c_example, .{});
    const install_smime_zig_example = b.addInstallArtifact(smime_zig_example, .{});

    // Ensure every example continues to compile under `zig build test` without noisy stdout.
    test_step.dependOn(&compose_example.step);
    test_step.dependOn(&smime_c_example.step);
    test_step.dependOn(&smime_zig_example.step);

    const examples_step = b.step("examples", "Build example binaries into zig-out/bin");
    examples_step.dependOn(&install_compose_example.step);
    examples_step.dependOn(&install_smime_c_example.step);
    examples_step.dependOn(&install_smime_zig_example.step);

    addReleaseStep(b, version, options, version_header, pc_file);
}

const ReleaseTarget = struct {
    name: []const u8,
    triple: []const u8,
    static_name: []const u8,
    shared_name: []const u8,
    implib_name: ?[]const u8 = null,
    is_windows: bool = false,
};

const release_targets = [_]ReleaseTarget{
    .{
        .name = "linux-x86_64-gnu",
        .triple = "x86_64-linux-gnu",
        .static_name = "libpanto.a",
        .shared_name = "libpanto.so",
    },
    .{
        .name = "linux-x86_64-musl",
        .triple = "x86_64-linux-musl",
        .static_name = "libpanto.a",
        .shared_name = "libpanto.so",
    },
    .{
        .name = "linux-aarch64-gnu",
        .triple = "aarch64-linux-gnu",
        .static_name = "libpanto.a",
        .shared_name = "libpanto.so",
    },
    .{
        .name = "linux-aarch64-musl",
        .triple = "aarch64-linux-musl",
        .static_name = "libpanto.a",
        .shared_name = "libpanto.so",
    },
    .{
        .name = "macos-aarch64",
        .triple = "aarch64-macos",
        .static_name = "libpanto.a",
        .shared_name = "libpanto.dylib",
    },
    .{
        .name = "macos-x86_64",
        .triple = "x86_64-macos",
        .static_name = "libpanto.a",
        .shared_name = "libpanto.dylib",
    },
    .{
        .name = "windows-x86_64",
        .triple = "x86_64-windows-gnu",
        .static_name = "libpanto.a",
        .shared_name = "panto.dll",
        .implib_name = "libpanto.dll.a",
        .is_windows = true,
    },
};

fn addReleaseStep(
    b: *std.Build,
    version: std.SemanticVersion,
    options: *std.Build.Step.Options,
    version_header: std.Build.LazyPath,
    pc_file: std.Build.LazyPath,
) void {
    const release_target = b.option(
        []const u8,
        "release-target",
        "Build release archive for one target (e.g. macos-aarch64, linux-x86_64-gnu); omit for all targets",
    );
    const release_step = b.step(
        "release",
        "Build ReleaseFast archives in zig-out/release/ (all targets, or -Drelease-target=<name>)",
    );

    var matched: usize = 0;
    for (release_targets) |rt| {
        if (release_target) |wanted| {
            if (!std.mem.eql(u8, rt.name, wanted) and !std.mem.eql(u8, rt.triple, wanted)) {
                continue;
            }
        }
        matched += 1;

        const query = std.Target.Query.parse(.{ .arch_os_abi = rt.triple }) catch unreachable;
        const resolved = b.resolveTargetQuery(query);

        const static_mod = b.createModule(.{
            .root_source_file = b.path("src/abi.zig"),
            .target = resolved,
            .optimize = .ReleaseFast,
            .pic = true,
        });
        static_mod.addOptions("build_options", options);
        const static_lib = b.addLibrary(.{
            .name = "panto",
            .linkage = .static,
            .version = version,
            .root_module = static_mod,
        });

        const shared_mod = b.createModule(.{
            .root_source_file = b.path("src/abi.zig"),
            .target = resolved,
            .optimize = .ReleaseFast,
        });
        shared_mod.addOptions("build_options", options);
        const shared_lib = b.addLibrary(.{
            .name = "panto",
            .linkage = .dynamic,
            .version = version,
            .root_module = shared_mod,
        });

        const root_dir = b.fmt("libpanto-{s}-{s}", .{ zon.version, rt.name });
        const stage = b.addWriteFiles();
        _ = stage.addCopyFile(b.path("LICENSE"), b.fmt("{s}/LICENSE", .{root_dir}));
        _ = stage.addCopyFile(b.path("README.md"), b.fmt("{s}/README.md", .{root_dir}));
        _ = stage.addCopyFile(b.path("include/panto.h"), b.fmt("{s}/include/panto.h", .{root_dir}));
        _ = stage.addCopyFile(version_header, b.fmt("{s}/include/panto_version.h", .{root_dir}));
        _ = stage.addCopyFile(pc_file, b.fmt("{s}/lib/pkgconfig/libpanto.pc", .{root_dir}));
        _ = stage.addCopyFile(static_lib.getEmittedBin(), b.fmt("{s}/lib/{s}", .{ root_dir, rt.static_name }));
        if (rt.is_windows) {
            _ = stage.addCopyFile(shared_lib.getEmittedBin(), b.fmt("{s}/bin/{s}", .{ root_dir, rt.shared_name }));
            if (rt.implib_name) |implib| {
                _ = stage.addCopyFile(shared_lib.getEmittedImplib(), b.fmt("{s}/lib/{s}", .{ root_dir, implib }));
            }
        } else {
            _ = stage.addCopyFile(shared_lib.getEmittedBin(), b.fmt("{s}/lib/{s}", .{ root_dir, rt.shared_name }));
        }

        const archive_name = b.fmt("{s}.{s}", .{ root_dir, if (rt.is_windows) "zip" else "tar.gz" });
        const archive = if (rt.is_windows) blk: {
            const zip_cmd = b.addSystemCommand(&.{ "zip", "-qr" });
            const out = zip_cmd.addOutputFileArg(archive_name);
            zip_cmd.setCwd(stage.getDirectory());
            zip_cmd.addArg(root_dir);
            break :blk out;
        } else blk: {
            const tar_cmd = b.addSystemCommand(&.{ "tar", "-czf" });
            const out = tar_cmd.addOutputFileArg(archive_name);
            tar_cmd.addArg("-C");
            tar_cmd.addDirectoryArg(stage.getDirectory());
            tar_cmd.addArg(root_dir);
            break :blk out;
        };

        const install_archive = b.addInstallFileWithDir(archive, .{ .custom = "release" }, archive_name);
        release_step.dependOn(&install_archive.step);
    }

    const include_src = if (release_target) |wanted|
        std.mem.eql(u8, wanted, "src") or std.mem.eql(u8, wanted, "source")
    else
        true;
    if (include_src) {
        matched += 1;
        const src_root = b.fmt("libpanto-{s}-src", .{zon.version});
        const src_stage = b.addWriteFiles();
        _ = src_stage.addCopyFile(b.path("build.zig"), b.fmt("{s}/build.zig", .{src_root}));
        _ = src_stage.addCopyFile(b.path("build.zig.zon"), b.fmt("{s}/build.zig.zon", .{src_root}));
        _ = src_stage.addCopyFile(b.path("LICENSE"), b.fmt("{s}/LICENSE", .{src_root}));
        _ = src_stage.addCopyFile(b.path("README.md"), b.fmt("{s}/README.md", .{src_root}));
        _ = src_stage.addCopyDirectory(b.path("include"), b.fmt("{s}/include", .{src_root}), .{});
        _ = src_stage.addCopyDirectory(b.path("src"), b.fmt("{s}/src", .{src_root}), .{});
        _ = src_stage.addCopyDirectory(b.path("test"), b.fmt("{s}/test", .{src_root}), .{});
        _ = src_stage.addCopyDirectory(b.path("examples"), b.fmt("{s}/examples", .{src_root}), .{});

        const src_archive_name = b.fmt("{s}.tar.gz", .{src_root});
        const src_tar = b.addSystemCommand(&.{ "tar", "-czf" });
        const src_archive = src_tar.addOutputFileArg(src_archive_name);
        src_tar.addArg("-C");
        src_tar.addDirectoryArg(src_stage.getDirectory());
        src_tar.addArg(src_root);

        const install_src = b.addInstallFileWithDir(src_archive, .{ .custom = "release" }, src_archive_name);
        release_step.dependOn(&install_src.step);
    }

    if (release_target) |wanted| {
        if (matched == 0) {
            const fail = b.addFail(b.fmt("Unknown -Drelease-target '{s}'. Valid targets: src, linux-x86_64-gnu, linux-x86_64-musl, linux-aarch64-gnu, linux-aarch64-musl, macos-aarch64, macos-x86_64, windows-x86_64", .{wanted}));
            release_step.dependOn(&fail.step);
        }
    }
}
