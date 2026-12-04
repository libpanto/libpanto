const std = @import("std");
const types = @import("abi_types.zig");

const InitError = error{
    AbiMismatch,
    InvalidArgument,
};

const WriteError = error{
    WriteFailed,
};

// For null writer only
fn noopWriteCallback(_: ?*anyopaque, _: ?[*]const u8, _: usize) callconv(.c) types.PantoStatus {
    return .ok;
}

pub const Writer = struct {
    ctx: ?*anyopaque,
    write_fn: *const fn (ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) types.PantoStatus,
    last_status: types.PantoStatus,

    pub fn init(writer: types.PantoWriter) InitError!Writer {
        if (writer.struct_size != @sizeOf(types.PantoWriter)) {
            return InitError.AbiMismatch;
        }

        const write_fn = writer.write orelse return InitError.InvalidArgument;

        return Writer{
            .ctx = writer.ctx,
            .write_fn = write_fn,
            .last_status = .ok,
        };
    }

    pub fn writeAll(self: *Writer, bytes: []const u8) WriteError!void {
        if (bytes.len == 0) {
            return;
        }

        const status = self.write_fn(self.ctx, bytes.ptr, bytes.len);
        self.last_status = status;
        if (status != .ok) {
            return WriteError.WriteFailed;
        }
    }

    pub fn nullWriter() Writer {
        return .{
            .ctx = null,
            .last_status = .ok,
            .write_fn = &noopWriteCallback,
        };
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
    try w.writeAll("hello");
}

test "Writer.writeAll forwards bytes and handles errors" {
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
    try w.writeAll("");
    try std.testing.expectEqual(@as(usize, 0), sink.calls);

    // Non-empty writes are forwarded in order
    try w.writeAll("hello ");
    try w.writeAll("panto");
    try std.testing.expectEqual(@as(usize, 2), sink.calls);
    try std.testing.expectEqualStrings("hello panto", sink.buf[0..sink.len]);

    // Callback error maps to WriteFailed and preserves last_status
    try std.testing.expectEqual(types.PantoStatus.ok, w.last_status);
    sink.next_status = .err_io;
    try std.testing.expectError(WriteError.WriteFailed, w.writeAll("!"));
    try std.testing.expectEqual(@as(usize, 3), sink.calls);
    try std.testing.expectEqual(types.PantoStatus.err_io, w.last_status);
}
