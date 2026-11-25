const std = @import("std");
const types = @import("abi_types.zig");
const writer = @import("writer.zig");

const Error = error{
    UnsupportedEncoding,
    EncodingViolation,
    WriteFailed,
};

pub fn encode(cte: types.PantoCTE, input: []const u8, w: *writer.Writer) Error!void {
    switch (cte) {
        .cte_binary => try w.writeAll(input),
        .cte_7bit => {
            try validate_7bit_or_8bit_input(input, 0x7f);
            try w.writeAll(input);
        },
        .cte_8bit => {
            // when decoding the input my not be 100% RFC complient, that's we hy set lenine linefeed
            try validate_7bit_or_8bit_input(input, 0xff);
            try w.writeAll(input);
        },
        else => return Error.UnsupportedEncoding,
    }
}

pub fn decode(cte: types.PantoCTE, input: []const u8, w: *writer.Writer) Error!void {
    switch (cte) {
        .cte_binary => try w.writeAll(input),
        .cte_7bit => {
            // when decoding 7bit it's contents are passthrough even if they may not be RFC compliant.
            try w.writeAll(input);
        },
        .cte_8bit => {
            // when decoding 8bit it's contents are passthrough even if they may not be RFC compliant.
            try w.writeAll(input);
        },
        else => return Error.UnsupportedEncoding,
    }
}

fn validate_7bit_or_8bit_input(input: []const u8, max_byte: u8) Error!void {
    // Assumes that we're sending full buffer to the writer, not a chunk
    // If chunk is sent, we need to track previous chunk to see if it exeeds
    // 998 char line limit per RFC.
    var line_len: usize = 0;
    var i: usize = 0;
    while (i < input.len) {
        const b = input[i];
        if (b == 0 or b > max_byte) {
            return Error.EncodingViolation;
        }

        if (b == '\r') {
            if (i + 1 >= input.len or input[i + 1] != '\n') {
                return Error.EncodingViolation;
            }

            line_len = 0;
            i += 2;
            continue;
        }
        if (b == '\n') {
            return Error.EncodingViolation; // bare LF
        }

        line_len += 1;

        if (line_len > 998) {
            return Error.EncodingViolation;
        }

        i += 1;
    }
}

const TestSink = struct {
    buf: [2048]u8 = @splat(0),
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

test "cte 7bit encode validates bytes, CRLF, and 998-octet line limit" {
    var sink = TestSink{};
    var w = try writer.Writer.init(sink.pantoWriter());

    // Valid 7bit ASCII with CRLF
    try encode(.cte_7bit, "Hello, world!\r\nSecond line\r\n", &w);
    try std.testing.expectEqualStrings("Hello, world!\r\nSecond line\r\n", sink.written());

    // Exact 998-octet line succeeds
    var ok_line: [998 + 2 + 3]u8 = undefined;
    @memset(ok_line[0..998], 'a');
    ok_line[998] = '\r';
    ok_line[999] = '\n';
    @memcpy(ok_line[1000..1003], "end");
    sink.len = 0;
    try encode(.cte_7bit, &ok_line, &w);
    try std.testing.expectEqualSlices(u8, &ok_line, sink.written());

    // 999-octet line fails before writing any bytes
    var long_line: [999]u8 = @splat('a');
    sink.len = 0;
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, &long_line, &w));
    try std.testing.expectEqual(@as(usize, 0), sink.len);

    // Rejects NUL, high bytes (> 0x7F), bare CR, trailing CR, and bare LF
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "a\x00b", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "caf\xc3\xa9", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "a\rb", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "abc\r", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "a\nb", &w));
}

test "cte 8bit encode allows high bytes but rejects NUL, bare CR/LF, and >998 lines" {
    var sink = TestSink{};
    var w = try writer.Writer.init(sink.pantoWriter());

    // Valid UTF-8 / 8bit with CRLF
    const utf8_msg = "caf\xc3\xa9\r\n\xff\x80\r\n";
    try encode(.cte_8bit, utf8_msg, &w);
    try std.testing.expectEqualSlices(u8, utf8_msg, sink.written());

    // Still rejects NUL, bare CR, bare LF, and >998-octet lines
    var long_line: [999]u8 = @splat(0x80);
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, "a\x00b", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, "a\rb", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, "a\nb", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, &long_line, &w));
}

test "cte 7bit and 8bit decode pass through verbatim" {
    const non_rfc = "raw\n\x00\xffdata";

    var sink7 = TestSink{};
    var w7 = try writer.Writer.init(sink7.pantoWriter());
    try decode(.cte_7bit, non_rfc, &w7);
    try std.testing.expectEqualSlices(u8, non_rfc, sink7.written());

    var sink8 = TestSink{};
    var w8 = try writer.Writer.init(sink8.pantoWriter());
    try decode(.cte_8bit, non_rfc, &w8);
    try std.testing.expectEqualSlices(u8, non_rfc, sink8.written());
}
