//! Streaming writer adapter bridging C ABI `panto_writer_t` into `std.Io.Writer`.
//! Only `abi.zig` should import this module; core Zig code writes directly to
//! `*std.Io.Writer`.

const std = @import("std");
const types = @import("abi_types.zig");

const InitError = error{
    AbiMismatch,
    InvalidArgument,
};

/// Non-owning `std.Io.Writer` adapter backed by a C `panto_writer_t` callback.
/// Callers must ensure `ctx` outlives the `Writer` and must not move `Writer`
/// in memory while `&w.interface` is in use (due to `@fieldParentPtr`).
pub const Writer = struct {
    ctx: ?*anyopaque,
    write_fn: *const fn (ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) types.PantoStatus,
    /// Exact status returned by the most recent `write_fn` call
    last_status: types.PantoStatus,
    interface: std.Io.Writer,

    pub fn init(writer: types.PantoWriter) InitError!Writer {
        if (writer.struct_size != @sizeOf(types.PantoWriter)) {
            return InitError.AbiMismatch;
        }

        const write_fn = writer.write orelse return InitError.InvalidArgument;

        return .{
            .ctx = writer.ctx,
            .write_fn = write_fn,
            .last_status = .ok,
            .interface = .{
                .vtable = &.{ .drain = drain },
                .buffer = &.{},
            },
        };
    }

    fn writeSlice(self: *Writer, bytes: []const u8) std.Io.Writer.Error!void {
        // Never call C write_fn with len == 0 (empty Zig slice .ptr can be an unmapped sentinel).
        if (bytes.len == 0) {
            return;
        }

        const status = self.write_fn(self.ctx, bytes.ptr, bytes.len);
        self.last_status = status;
        if (status != .ok) {
            return error.WriteFailed;
        }
    }

    fn drain(io_w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Writer = @fieldParentPtr("interface", io_w);
        var total: usize = 0;

        for (data[0 .. data.len - 1]) |slice| {
            try self.writeSlice(slice);
            total += slice.len;
        }

        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            try self.writeSlice(pattern);
            total += pattern.len;
        }

        return total;
    }
};

test "Writer.init validation" {
    const noop = struct {
        fn cb(_: ?*anyopaque, _: ?[*]const u8, _: usize) callconv(.c) types.PantoStatus {
            return .ok;
        }
    }.cb;

    // Bad struct_size -> AbiMismatch
    try std.testing.expectError(InitError.AbiMismatch, Writer.init(.{
        .struct_size = 0,
        .ctx = null,
        .write = &noop,
    }));

    // Null write callback -> InvalidArgument
    try std.testing.expectError(InitError.InvalidArgument, Writer.init(.{
        .struct_size = @sizeOf(types.PantoWriter),
        .ctx = null,
        .write = null,
    }));

    // Null ctx with valid write callback is allowed
    var w = try Writer.init(.{
        .struct_size = @sizeOf(types.PantoWriter),
        .ctx = null,
        .write = &noop,
    });
    try w.interface.writeAll("hello");
}

test "Writer.interface forwards bytes and handles errors" {
    const MockSink = struct {
        buf: [32]u8 = @splat(0),
        len: usize = 0,
        calls: usize = 0,
        next_status: types.PantoStatus = .ok,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            if (self.next_status != .ok) return self.next_status;
            const slice = data.?[0..len];
            @memcpy(self.buf[self.len..][0..len], slice);
            self.len += len;
            return .ok;
        }
    };

    var sink = MockSink{};
    var w = try Writer.init(.{
        .struct_size = @sizeOf(types.PantoWriter),
        .ctx = &sink,
        .write = &MockSink.writeCb,
    });

    // Empty slice is a no-op and does not invoke callback
    try w.interface.writeAll("");
    try std.testing.expectEqual(@as(usize, 0), sink.calls);

    // Non-empty writes are forwarded in order
    try w.interface.writeAll("hello ");
    try w.interface.writeAll("panto");
    try std.testing.expectEqual(@as(usize, 2), sink.calls);
    try std.testing.expectEqualStrings("hello panto", sink.buf[0..sink.len]);

    // Callback error maps to WriteFailed and preserves last_status
    try std.testing.expectEqual(types.PantoStatus.ok, w.last_status);
    sink.next_status = .err_io;
    try std.testing.expectError(error.WriteFailed, w.interface.writeAll("!"));
    try std.testing.expectEqual(@as(usize, 3), sink.calls);
    try std.testing.expectEqual(types.PantoStatus.err_io, w.last_status);
}
