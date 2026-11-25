//! This module contains C ABI exported functions and types. Everything in here must match include/panto.h
const std = @import("std");
const build_options = @import("build_options");

pub const PantoStatus = enum(u32) {
    ok = 0,
    err_invalid_arg = 1,
    err_abi_mismatch = 2,
    err_oom = 3,
    err_syntax = 4,
    err_limit_exceeded = 5,
    err_unsupported_encoding = 6,
    err_invalid_header = 7,
    err_invalid_state = 8,
    err_not_found = 9,
    err_out_of_range = 10,
    err_boundary_collision = 11,
    err_encoding_violation = 12,
    err_io = 13,
    _,
};

pub const PantoSlice = extern struct {
    ptr: ?[*]const u8,
    len: usize,
};

pub const PantoBytes = extern struct {
    ptr: ?[*]u8,
    len: usize,
};

pub const PantoSpan = extern struct {
    offset: usize,
    len: usize,
    valid: bool,
};

pub const PantoError = extern struct {
    struct_size: u32,
    code: PantoStatus,
    byte_offset: usize,
    line: u32,
    column: u32,
    message: [256]u8,
};

pub const PantoAllocator = extern struct {
    struct_size: u32,
    ctx: ?*anyopaque,
    alloc: ?*const fn (ctx: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque,
    realloc: ?*const fn (ctx: ?*anyopaque, ptr: ?*anyopaque, new_size: usize) callconv(.c) ?*anyopaque,
    free: ?*const fn (ctx: ?*anyopaque, ptr: ?*anyopaque) callconv(.c) void,
};

pub const PantoWriter = extern struct {
    struct_size: u32,
    ctx: ?*anyopaque,
    write: ?*const fn (ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) PantoStatus,
};

export fn panto_version() [*:0]const u8 {
    return build_options.version_string.ptr;
}

export fn panto_version_numbers(major: ?*u32, minor: ?*u32, patch: ?*u32) void {
    if (major) |m| m.* = build_options.version_major;
    if (minor) |m| m.* = build_options.version_minor;
    if (patch) |p| p.* = build_options.version_patch;
}

export fn panto_error_init(err: ?*PantoError) void {
    const e = err orelse return;

    e.* = PantoError{
        .struct_size = @sizeOf(PantoError),
        .code = .ok,
        // no offset, usize is unsigned and 0 technically is a valid offset.
        .byte_offset = std.math.maxInt(usize),
        .column = 0,
        .line = 0,
        .message = @splat(0),
    };
}

export fn panto_status_string(code: PantoStatus) [*:0]const u8 {
    return switch (code) {
        .ok => "ok",
        .err_invalid_arg => "invalid argument",
        .err_abi_mismatch => "ABI mismatch: invalid or unsupported struct_size",
        .err_oom => "out of memory",
        .err_syntax => "MIME syntax error",
        .err_limit_exceeded => "configured parse limit exceeded",
        .err_unsupported_encoding => "unsupported Content-Transfer-Encoding",
        .err_invalid_header => "invalid header name or value",
        .err_invalid_state => "invalid entity or tree state",
        .err_not_found => "not found",
        .err_out_of_range => "index out of range",
        .err_boundary_collision => "multipart boundary collision",
        .err_encoding_violation => "Content-Transfer-Encoding violation",
        .err_io => "I/O callback error",
        _ => "unknown status",
    };
}

export fn panto_bytes_free(allocator: ?*const PantoAllocator, bytes: PantoBytes) void {
    const ptr = bytes.ptr orelse return;

    if (allocator) |a| {
        if (a.struct_size != @sizeOf(PantoAllocator)) {
            // ABI mismatch, don't call free.
            return;
        }

        if (a.free) |free_fn| {
            free_fn(a.ctx, ptr);
        }
    } else {
        std.heap.smp_allocator.free(ptr[0..bytes.len]);
    }
}

test "PantoStatus layout and values" {
    try std.testing.expectEqual(@sizeOf(u32), @sizeOf(PantoStatus));
    try std.testing.expectEqual(@alignOf(u32), @alignOf(PantoStatus));

    try std.testing.expectEqual(@as(u32, 0), @backingInt(PantoStatus.ok));
    try std.testing.expectEqual(@as(u32, 1), @backingInt(PantoStatus.err_invalid_arg));
    try std.testing.expectEqual(@as(u32, 2), @backingInt(PantoStatus.err_abi_mismatch));
    try std.testing.expectEqual(@as(u32, 3), @backingInt(PantoStatus.err_oom));
    try std.testing.expectEqual(@as(u32, 4), @backingInt(PantoStatus.err_syntax));
    try std.testing.expectEqual(@as(u32, 5), @backingInt(PantoStatus.err_limit_exceeded));
    try std.testing.expectEqual(@as(u32, 6), @backingInt(PantoStatus.err_unsupported_encoding));
    try std.testing.expectEqual(@as(u32, 7), @backingInt(PantoStatus.err_invalid_header));
    try std.testing.expectEqual(@as(u32, 8), @backingInt(PantoStatus.err_invalid_state));
    try std.testing.expectEqual(@as(u32, 9), @backingInt(PantoStatus.err_not_found));
    try std.testing.expectEqual(@as(u32, 10), @backingInt(PantoStatus.err_out_of_range));
    try std.testing.expectEqual(@as(u32, 11), @backingInt(PantoStatus.err_boundary_collision));
    try std.testing.expectEqual(@as(u32, 12), @backingInt(PantoStatus.err_encoding_violation));
    try std.testing.expectEqual(@as(u32, 13), @backingInt(PantoStatus.err_io));

    // Non-exhaustive: unknown integer values from C callers round-trip safely.
    const unknown: PantoStatus = @fromBackingInt(@intCast(999));
    try std.testing.expectEqual(@as(u32, 999), @backingInt(unknown));
    const is_unknown = switch (unknown) {
        .ok,
        .err_invalid_arg,
        .err_abi_mismatch,
        .err_oom,
        .err_syntax,
        .err_limit_exceeded,
        .err_unsupported_encoding,
        .err_invalid_header,
        .err_invalid_state,
        .err_not_found,
        .err_out_of_range,
        .err_boundary_collision,
        .err_encoding_violation,
        .err_io,
        => false,
        _ => true,
    };
    try std.testing.expect(is_unknown);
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

test "panto_error_init" {
    panto_error_init(null);

    var err: PantoError = .{
        .struct_size = 0,
        .code = .err_syntax,
        .byte_offset = 42,
        .line = 7,
        .column = 12,
        .message = @splat('x'),
    };
    panto_error_init(&err);

    try std.testing.expectEqual(@as(u32, @sizeOf(PantoError)), err.struct_size);
    try std.testing.expectEqual(PantoStatus.ok, err.code);
    try std.testing.expectEqual(std.math.maxInt(usize), err.byte_offset);
    try std.testing.expectEqual(@as(u32, 0), err.line);
    try std.testing.expectEqual(@as(u32, 0), err.column);
    try std.testing.expectEqualSlices(u8, &@as([256]u8, @splat(0)), &err.message);
}

test "panto_status_string" {
    try std.testing.expectEqualStrings("ok", std.mem.span(panto_status_string(.ok)));
    try std.testing.expectEqualStrings("invalid argument", std.mem.span(panto_status_string(.err_invalid_arg)));
    try std.testing.expectEqualStrings("ABI mismatch: invalid or unsupported struct_size", std.mem.span(panto_status_string(.err_abi_mismatch)));
    try std.testing.expectEqualStrings("out of memory", std.mem.span(panto_status_string(.err_oom)));
    try std.testing.expectEqualStrings("MIME syntax error", std.mem.span(panto_status_string(.err_syntax)));
    try std.testing.expectEqualStrings("configured parse limit exceeded", std.mem.span(panto_status_string(.err_limit_exceeded)));
    try std.testing.expectEqualStrings("unsupported Content-Transfer-Encoding", std.mem.span(panto_status_string(.err_unsupported_encoding)));
    try std.testing.expectEqualStrings("invalid header name or value", std.mem.span(panto_status_string(.err_invalid_header)));
    try std.testing.expectEqualStrings("invalid entity or tree state", std.mem.span(panto_status_string(.err_invalid_state)));
    try std.testing.expectEqualStrings("not found", std.mem.span(panto_status_string(.err_not_found)));
    try std.testing.expectEqualStrings("index out of range", std.mem.span(panto_status_string(.err_out_of_range)));
    try std.testing.expectEqualStrings("multipart boundary collision", std.mem.span(panto_status_string(.err_boundary_collision)));
    try std.testing.expectEqualStrings("Content-Transfer-Encoding violation", std.mem.span(panto_status_string(.err_encoding_violation)));
    try std.testing.expectEqualStrings("I/O callback error", std.mem.span(panto_status_string(.err_io)));

    const unknown: PantoStatus = @fromBackingInt(@intCast(999));
    try std.testing.expectEqualStrings("unknown status", std.mem.span(panto_status_string(unknown)));
}

test "panto_bytes_free" {
    // NULL ptr is a safe no-op for both default and custom allocators.
    panto_bytes_free(null, .{ .ptr = null, .len = 0 });
    panto_bytes_free(null, .{ .ptr = null, .len = 16 });

    // Default allocator path (allocator == null).
    const default_buf = try std.heap.smp_allocator.alloc(u8, 32);
    panto_bytes_free(null, .{ .ptr = default_buf.ptr, .len = default_buf.len });

    // Custom allocator path.
    const MockCtx = struct {
        freed_ptr: ?*anyopaque = null,
        call_count: usize = 0,

        fn freeCb(ctx: ?*anyopaque, ptr: ?*anyopaque) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.freed_ptr = ptr;
            self.call_count += 1;
        }
    };

    var dummy: [8]u8 = @splat(0);
    var mock = MockCtx{};

    // Valid custom allocator invokes free(ctx, ptr).
    const custom_alloc: PantoAllocator = .{
        .struct_size = @sizeOf(PantoAllocator),
        .ctx = &mock,
        .alloc = null,
        .realloc = null,
        .free = &MockCtx.freeCb,
    };
    panto_bytes_free(&custom_alloc, .{ .ptr = &dummy, .len = dummy.len });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);
    try std.testing.expectEqual(@as(?*anyopaque, @ptrCast(&dummy)), mock.freed_ptr);

    // NULL ptr does not invoke custom free.
    panto_bytes_free(&custom_alloc, .{ .ptr = null, .len = 0 });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);

    // Bad struct_size does not invoke custom free.
    var bad_alloc = custom_alloc;
    bad_alloc.struct_size = 0;
    panto_bytes_free(&bad_alloc, .{ .ptr = &dummy, .len = dummy.len });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);

    // Custom allocator with null free callback is a safe no-op.
    var no_free_alloc = custom_alloc;
    no_free_alloc.free = null;
    panto_bytes_free(&no_free_alloc, .{ .ptr = &dummy, .len = dummy.len });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);
}

test {
    _ = @import("writer.zig");
}
