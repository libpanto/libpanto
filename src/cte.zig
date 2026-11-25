const std = @import("std");
const types = @import("abi_types.zig");
const writer = @import("writer.zig");

const Error = error{
    UnsupportedEncoding,
    WriteFailed,
};

pub fn encode(cte: types.PantoCTE, input: []const u8, w: *writer.Writer) Error!void {
    switch (cte) {
        .cte_binary => try w.writeAll(input),
        else => return Error.UnsupportedEncoding,
    }
}

pub fn decode(cte: types.PantoCTE, input: []const u8, w: *writer.Writer) Error!void {
    switch (cte) {
        .cte_binary => try w.writeAll(input),
        else => return Error.UnsupportedEncoding,
    }
}

const TestSink = struct {
    buf: [64]u8 = @splat(0),
    len: usize = 0,
    next_status: types.PantoStatus = .ok,

    fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) types.PantoStatus {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        if (self.next_status != .ok) return self.next_status;
        @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
        self.len += len;
        return .ok;
    }

    fn pantoWriter(self: *@This()) types.PantoWriter {
        return .{
            .struct_size = @sizeOf(types.PantoWriter),
            .ctx = self,
            .write = &writeCb,
        };
    }

    fn written(self: *const @This()) []const u8 {
        return self.buf[0..self.len];
    }
};

test "cte binary encode and decode pass through arbitrary bytes" {
    const payload = [_]u8{ 0x00, 'h', 'e', 'l', 'l', 'o', 0xFF, 0x80, '\r', '\n' };

    var enc_sink = TestSink{};
    var enc_w = try writer.Writer.init(enc_sink.pantoWriter());
    try encode(.cte_binary, &payload, &enc_w);
    try std.testing.expectEqualSlices(u8, &payload, enc_sink.written());

    var dec_sink = TestSink{};
    var dec_w = try writer.Writer.init(dec_sink.pantoWriter());
    try decode(.cte_binary, enc_sink.written(), &dec_w);
    try std.testing.expectEqualSlices(u8, &payload, dec_sink.written());
}

test "cte binary handles empty input, writer errors, and unknown CTE" {
    var sink = TestSink{};
    var w = try writer.Writer.init(sink.pantoWriter());

    // Empty input succeeds with 0 bytes written
    try encode(.cte_binary, "", &w);
    try decode(.cte_binary, "", &w);
    try std.testing.expectEqual(@as(usize, 0), sink.len);

    // Unknown / unsupported CTE returns UnsupportedEncoding
    const unknown: types.PantoCTE = @fromBackingInt(@intCast(99));
    try std.testing.expectError(Error.UnsupportedEncoding, encode(.cte_unknown, "abc", &w));
    try std.testing.expectError(Error.UnsupportedEncoding, decode(unknown, "abc", &w));

    // Writer callback failure propagates WriteFailed
    sink.next_status = .err_io;
    try std.testing.expectError(Error.WriteFailed, encode(.cte_binary, "abc", &w));
    try std.testing.expectEqual(types.PantoStatus.err_io, w.last_status);
}
