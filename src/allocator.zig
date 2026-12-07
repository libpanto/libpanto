//! Allocator bridge adapting the C ABI `panto_allocator_t` vtable into Zig's
//! `std.mem.Allocator` (falling back to `std.heap.smp_allocator` when `NULL`).
//! All custom C allocators must go through this module so `struct_size` checks,
//! alignment padding, and pointer-overflow guards live in one place.

const std = @import("std");
const abi_types = @import("abi_types.zig");

pub const InitError = error{
    AbiMismatch,
    InvalidArgument,
    OutOfMemory,
};

/// Wraps an optional C `panto_allocator_t` or defaults to `std.heap.smp_allocator`.
/// When a custom C allocator is provided, `init()` copies its vtable onto the heap
/// (allocated via the C allocator itself) so `BackingAllocator` and any
/// `std.mem.Allocator` returned by `allocator()` remain valid across moves and
/// stack frames until `deinit()`. `ctx` must outlive all allocations made through it.
pub const BackingAllocator = struct {
    custom_allocator: ?*abi_types.PantoAllocator,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .free = free,
        .remap = remap,
        .resize = resize,
    };

    /// Validates `raw` and copies its vtable onto the heap via `raw` itself.
    /// When `raw` is null, returns a zero-allocation handle backed by `smp_allocator`.
    /// Callers must pair a successful `init()` with `deinit()`.
    pub fn init(raw: ?*const abi_types.PantoAllocator) InitError!BackingAllocator {
        if (raw) |a| {
            if (a.struct_size != @sizeOf(abi_types.PantoAllocator)) {
                return InitError.AbiMismatch;
            }

            if (a.alloc == null) {
                return InitError.InvalidArgument;
            }

            if (a.free == null) {
                return InitError.InvalidArgument;
            }

            // `realloc` is optional because `remap()` always returns null (see below).
            var stack_copy = a.*;
            const bootstrap: std.mem.Allocator = .{
                .ptr = &stack_copy,
                .vtable = &vtable,
            };
            const heap_custom = try bootstrap.create(abi_types.PantoAllocator);
            heap_custom.* = stack_copy;

            return .{
                .custom_allocator = heap_custom,
            };
        }

        return .{
            .custom_allocator = null,
        };
    }

    /// Releases the heap-allocated `PantoAllocator` copy if one was created by `init()`.
    /// Safe no-op for the default `smp_allocator` handle.
    pub fn deinit(self: BackingAllocator) void {
        if (self.custom_allocator) |heap_custom| {
            var stack_copy = heap_custom.*;
            const bootstrap: std.mem.Allocator = .{
                .ptr = &stack_copy,
                .vtable = &vtable,
            };
            bootstrap.destroy(heap_custom);
        }
    }

    /// Recovers a `BackingAllocator` handle from a `std.mem.Allocator` previously
    /// returned by `allocator()`. For non-C allocators (including `smp_allocator`),
    /// returns a handle whose `deinit()` is a safe no-op.
    pub fn fromAllocator(alloc_iface: std.mem.Allocator) BackingAllocator {
        if (alloc_iface.vtable == &vtable) {
            return .{
                .custom_allocator = @ptrCast(@alignCast(alloc_iface.ptr)),
            };
        }
        return .{ .custom_allocator = null };
    }

    /// Returns a `std.mem.Allocator` backed by the custom C allocator or `smp_allocator`
    /// (thread-safe, zero-libc default).
    pub fn allocator(self: BackingAllocator) std.mem.Allocator {
        if (self.custom_allocator) |custom| {
            return .{
                .ptr = custom,
                .vtable = &vtable,
            };
        }

        return std.heap.smp_allocator;
    }

    // C's PantoAllocator.alloc(ctx, size) has no alignment parameter, whereas Zig's
    // std.mem.Allocator can request any power-of-2 alignment (1, 8, 16, 32, 64...).
    //
    // To guarantee alignment for any address C returns, we over-allocate by:
    //   overhead = (align_bytes - 1) + @sizeOf(usize)
    // - (align_bytes - 1): worst-case distance to round up to the next multiple of align_bytes.
    // - @sizeOf(usize):    an 8-byte header tucked immediately before the aligned pointer
    //                      that stores the original raw_addr so free() can hand the exact
    //                      original pointer back to C's free(ctx, raw_ptr).
    //
    // Memory layout:
    //   [ 0..(align-1) pad | raw_addr (usize) | aligned_ptr (returned to Zig) ... ]
    //   ^                    ^                  ^
    //   raw_ptr              aligned_addr - 8   aligned to max(alignment, @alignOf(usize))
    fn alloc(this: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        _ = ret_addr;
        const a: *const abi_types.PantoAllocator = @ptrCast(@alignCast(this));
        const align_bytes = @max(alignment.toByteUnits(), @alignOf(usize));
        const overhead = (align_bytes - 1) + @sizeOf(usize);
        const total = std.math.add(usize, len, overhead) catch {
            return null;
        };

        const raw_ptr = a.alloc.?(a.ctx, total) orelse {
            return null;
        };

        // Guard against a buggy C allocator returning a wrapping/sentinel address
        // (such as (void*)-1 / MAP_FAILED) instead of NULL.
        const raw_addr = @intFromPtr(raw_ptr);
        const end_addr = std.math.add(usize, raw_addr, total) catch {
            a.free.?(a.ctx, raw_ptr);
            return null;
        };
        const min_aligned = std.math.add(usize, raw_addr, @sizeOf(usize)) catch {
            a.free.?(a.ctx, raw_ptr);
            return null;
        };
        const mask = align_bytes - 1;
        const aligned_addr = (std.math.add(usize, min_aligned, mask) catch {
            a.free.?(a.ctx, raw_ptr);
            return null;
        }) & ~mask;
        const payload_end = std.math.add(usize, aligned_addr, len) catch {
            a.free.?(a.ctx, raw_ptr);
            return null;
        };
        if (payload_end > end_addr) {
            a.free.?(a.ctx, raw_ptr);
            return null;
        }
        const header_ptr: *usize = @ptrFromInt(aligned_addr - @sizeOf(usize));
        header_ptr.* = raw_addr;
        return @ptrFromInt(aligned_addr);
    }

    fn resize(this: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        // C alloc/free has no in-place resize API.
        _ = this;
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        return false;
    }

    fn remap(this: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        // Because `alloc()` inserts variable alignment padding before the payload, C's
        // `realloc(raw_ptr, ...)` could relocate the buffer to a different alignment offset
        // and shift payload bytes. Returning null forces Zig's safe alloc+memcpy+free path.
        _ = this;
        _ = memory;
        _ = alignment;
        _ = new_len;
        _ = ret_addr;
        return null;
    }

    fn free(this: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        _ = alignment;
        _ = ret_addr;
        const a: *const abi_types.PantoAllocator = @ptrCast(@alignCast(this));
        const aligned_addr = @intFromPtr(memory.ptr);
        const header_ptr: *const usize = @ptrFromInt(aligned_addr - @sizeOf(usize));
        const raw_ptr: *anyopaque = @ptrFromInt(header_ptr.*);
        a.free.?(a.ctx, raw_ptr);
    }
};

test "BackingAllocator.init validation and default allocator" {
    const noop_alloc = struct {
        fn cb(_: ?*anyopaque, _: usize) callconv(.c) ?*anyopaque {
            return null;
        }
    }.cb;
    const noop_free = struct {
        fn cb(_: ?*anyopaque, _: ?*anyopaque) callconv(.c) void {}
    }.cb;

    // NULL -> built-in smp_allocator
    const default_backing = try BackingAllocator.init(null);
    defer default_backing.deinit();
    const default_alloc = default_backing.allocator();
    const buf = try default_alloc.alloc(u8, 64);
    defer default_alloc.free(buf);
    @memset(buf, 0xAB);

    // Bad struct_size -> AbiMismatch
    try std.testing.expectError(InitError.AbiMismatch, BackingAllocator.init(&.{
        .struct_size = 0,
        .ctx = null,
        .alloc = &noop_alloc,
        .realloc = null,
        .free = &noop_free,
    }));

    // Missing alloc or free -> InvalidArgument
    try std.testing.expectError(InitError.InvalidArgument, BackingAllocator.init(&.{
        .struct_size = @sizeOf(abi_types.PantoAllocator),
        .ctx = null,
        .alloc = null,
        .realloc = null,
        .free = &noop_free,
    }));
    try std.testing.expectError(InitError.InvalidArgument, BackingAllocator.init(&.{
        .struct_size = @sizeOf(abi_types.PantoAllocator),
        .ctx = null,
        .alloc = &noop_alloc,
        .realloc = null,
        .free = null,
    }));

    // OOM when C alloc callback returns null
    try std.testing.expectError(InitError.OutOfMemory, BackingAllocator.init(&.{
        .struct_size = @sizeOf(abi_types.PantoAllocator),
        .ctx = null,
        .alloc = &noop_alloc,
        .realloc = null,
        .free = &noop_free,
    }));
}

test "BackingAllocator custom C allocator handles arbitrary alignments, growth, arena, and OOM" {
    // Mock C allocator backed by std.testing.allocator that intentionally returns
    // 1-byte-aligned (unaligned!) pointers by offsetting +1 byte inside each block,
    // proving BackingAllocator's alignment header works in the worst case.
    const MockCAlloc = struct {
        backing: std.mem.Allocator,
        alloc_count: usize = 0,
        free_count: usize = 0,
        fail_next: bool = false,

        const Meta = struct {
            total_len: usize,
        };

        fn allocCb(ctx: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.fail_next) {
                return null;
            }
            // Store total_len in an aligned prefix, then return an intentionally odd (+1) pointer.
            const total = @sizeOf(Meta) + 1 + size;
            const mem = self.backing.alignedAlloc(u8, .fromByteUnits(@alignOf(Meta)), total) catch {
                return null;
            };
            const meta: *Meta = @ptrCast(@alignCast(mem.ptr));
            meta.total_len = total;
            self.alloc_count += 1;
            return @ptrCast(mem.ptr + @sizeOf(Meta) + 1);
        }

        fn freeCb(ctx: ?*anyopaque, ptr: ?*anyopaque) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const p: [*]u8 = @ptrCast(ptr orelse return);
            const base: [*]align(@alignOf(Meta)) u8 = @alignCast(p - @sizeOf(Meta) - 1);
            const meta: *const Meta = @ptrCast(base);
            self.backing.free(base[0..meta.total_len]);
            self.free_count += 1;
        }
    };

    var mock: MockCAlloc = .{ .backing = std.testing.allocator };
    const raw: abi_types.PantoAllocator = .{
        .struct_size = @sizeOf(abi_types.PantoAllocator),
        .ctx = &mock,
        .alloc = &MockCAlloc.allocCb,
        .realloc = null,
        .free = &MockCAlloc.freeCb,
    };

    const backing = try BackingAllocator.init(&raw);
    defer backing.deinit();
    const a = backing.allocator();

    // 1-byte, 8-byte, 16-byte, and 64-byte alignments all return properly aligned pointers
    const s1 = try a.alloc(u8, 13);
    defer a.free(s1);
    const s8 = try a.alloc(u64, 4);
    defer a.free(s8);
    const s16 = try a.alloc(u128, 2);
    defer a.free(s16);
    const s64 = try a.alignedAlloc(u8, .fromByteUnits(64), 32);
    defer a.free(s64);

    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(s8.ptr) % 8);
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(s16.ptr) % 16);
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(s64.ptr) % 64);

    // ArrayList growth (exercises resize->false, remap->null, alloc+memcpy+free fallback)
    var list: std.ArrayList(u32) = .empty;
    defer list.deinit(a);
    for (0..200) |i| {
        try list.append(a, @intCast(i));
    }
    for (list.items, 0..) |val, i| {
        try std.testing.expectEqual(@as(u32, @intCast(i)), val);
    }

    // ArenaAllocator backed by BackingAllocator
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const msg = try aa.dupe(u8, "hello from custom arena");
    try std.testing.expectEqualStrings("hello from custom arena", msg);

    // OOM propagation
    mock.fail_next = true;
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 16));
    mock.fail_next = false;

    try std.testing.expect(mock.alloc_count > 0);
}

test "BackingAllocator.init, fromAllocator, and deinit lifecycle" {
    // Null -> smp_allocator, fromAllocator + deinit is a safe no-op
    const default_backing = try BackingAllocator.init(null);
    const default_alloc = default_backing.allocator();
    defer BackingAllocator.fromAllocator(default_alloc).deinit();
    const default_buf = try default_alloc.alloc(u8, 32);
    default_alloc.free(default_buf);

    const MockCAlloc = struct {
        backing: std.mem.Allocator,
        allocs: usize = 0,
        frees: usize = 0,
        fail_next: bool = false,

        const Meta = struct { total_len: usize };

        fn allocCb(ctx: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.fail_next) return null;
            const total = @sizeOf(Meta) + size;
            const mem = self.backing.alignedAlloc(u8, .fromByteUnits(@alignOf(Meta)), total) catch return null;
            const meta: *Meta = @ptrCast(@alignCast(mem.ptr));
            meta.total_len = total;
            self.allocs += 1;
            return @ptrCast(mem.ptr + @sizeOf(Meta));
        }

        fn freeCb(ctx: ?*anyopaque, ptr: ?*anyopaque) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const p: [*]u8 = @ptrCast(ptr orelse return);
            const base: [*]align(@alignOf(Meta)) u8 = @alignCast(p - @sizeOf(Meta));
            const meta: *const Meta = @ptrCast(base);
            self.backing.free(base[0..meta.total_len]);
            self.frees += 1;
        }
    };

    var mock: MockCAlloc = .{ .backing = std.testing.allocator };
    var raw: abi_types.PantoAllocator = .{
        .struct_size = @sizeOf(abi_types.PantoAllocator),
        .ctx = &mock,
        .alloc = &MockCAlloc.allocCb,
        .realloc = null,
        .free = &MockCAlloc.freeCb,
    };

    // OOM while heap-allocating the PantoAllocator copy
    mock.fail_next = true;
    try std.testing.expectError(error.OutOfMemory, BackingAllocator.init(&raw));
    mock.fail_next = false;

    const custom_backing = try BackingAllocator.init(&raw);
    // Clobber stack-local vtable to verify init() copied it to the heap.
    raw.struct_size = 0;
    raw.alloc = null;
    raw.free = null;

    const custom_alloc = custom_backing.allocator();
    const buf = try custom_alloc.alloc(u8, 64);
    custom_alloc.free(buf);

    // Round-trip through fromAllocator() and deinit().
    BackingAllocator.fromAllocator(custom_alloc).deinit();
    try std.testing.expect(mock.allocs > 0);
    try std.testing.expectEqual(mock.allocs, mock.frees);
}
