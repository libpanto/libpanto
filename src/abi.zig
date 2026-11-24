//! This module contains C ABI exported functions and types. Everything in here must match include/panto.h
const std = @import("std");
const build_options = @import("build_options");

export fn panto_version() [*:0]const u8 {
    return build_options.version_string.ptr;
}

export fn panto_version_numbers(major: ?*u32, minor: ?*u32, patch: ?*u32) void {
    if (major) |m| m.* = build_options.version_major;
    if (minor) |m| m.* = build_options.version_minor;
    if (patch) |p| p.* = build_options.version_patch;
}

test "panto_version" {
    try std.testing.expectEqualStrings(build_options.version_string, std.mem.span(panto_version()));

    var major: u32 = 99;
    var minor: u32 = 99;
    var patch: u32 = 99;
    panto_version_numbers(&major, &minor, &patch);
    try std.testing.expectEqual(build_options.version_major, major);
    try std.testing.expectEqual(build_options.version_minor, minor);
    try std.testing.expectEqual(build_options.version_patch, patch);

    panto_version_numbers(null, null, null);
}
