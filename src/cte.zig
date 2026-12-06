//! RFC 2045 Section 6 Content-Transfer-Encoding (CTE) encoders, decoders, and
//! `7bit`/`8bit` validation.
//! All functions expect the complete body in one slice (not streamed across
//! calls) and write output through `Writer` using fixed stack buffers with no
//! heap allocations.

const std = @import("std");
const types = @import("abi_types.zig");
const writer = @import("writer.zig");

const Error = error{
    UnsupportedEncoding,
    EncodingViolation,
    InvalidSyntax,
    WriteFailed,
};

pub const TextCteViolation = enum {
    nul_byte,
    non_ascii,
    bare_cr,
    bare_lf,
    line_too_long,
};

/// Encodes `input` using `cte` with canonical CRLF line endings and streams the result to `w`.
/// For `7bit` and `8bit`, `input` is validated up front so `EncodingViolation`
/// fails before any bytes are written. For `base64` and `quoted-printable`,
/// output is streamed incrementally, so partial bytes may already be written
/// if `w` fails mid-stream.
pub fn encode(cte: types.PantoCTE, input: []const u8, w: *writer.Writer) Error!void {
    return encodeWithEol(cte, input, "\r\n", w);
}

/// Same as `encode()`, but uses `eol` (`"\r\n"` or `"\n"`) for transport line
/// wrapping in `base64` and `quoted-printable`. When `eol` is `"\n"`, hard CRLF
/// bytes inside `quoted-printable` input are hex-escaped (`=0D=0A`) so the
/// encoded output stays LF-only without altering the decoded payload.
pub fn encodeWithEol(cte: types.PantoCTE, input: []const u8, eol: []const u8, w: *writer.Writer) Error!void {
    switch (cte) {
        .cte_auto => try encodeWithEol(selectAuto(input), input, eol, w),
        .cte_binary => try w.writeAll(input),
        .cte_7bit => {
            if (findTextCteViolation(input, 0x7f) != null) {
                return Error.EncodingViolation;
            }
            try w.writeAll(input);
        },
        .cte_8bit => {
            if (findTextCteViolation(input, 0xff) != null) {
                return Error.EncodingViolation;
            }
            try w.writeAll(input);
        },
        .cte_base64 => {
            try encodeBase64(input, eol, w);
        },
        .cte_quoted_printable => {
            try encodeQuotedPrintable(input, eol, w);
        },
        else => return Error.UnsupportedEncoding,
    }
}

/// Decodes `input` from `cte` and streams the result to `w`.
/// `7bit` and `8bit` pass through verbatim without RFC validation, and
/// `.cte_auto` is rejected with `UnsupportedEncoding`. For `base64` and
/// `quoted-printable`, partial bytes may already be written to `w` if
/// `InvalidSyntax` or `WriteFailed` occurs mid-stream.
pub fn decode(cte: types.PantoCTE, input: []const u8, w: *writer.Writer) Error!void {
    switch (cte) {
        .cte_binary => try w.writeAll(input),
        .cte_7bit => {
            // When decoding 7bit, contents pass through verbatim even if not strictly RFC-compliant.
            try w.writeAll(input);
        },
        .cte_8bit => {
            // When decoding 8bit, contents pass through verbatim even if not strictly RFC-compliant.
            try w.writeAll(input);
        },
        .cte_base64 => {
            try decodeBase64(input, w);
        },
        .cte_quoted_printable => {
            try decodeQuotedPrintable(input, w);
        },
        else => return Error.UnsupportedEncoding,
    }
}

/// Selects an RFC-compliant encoding automatically among 7bit, quoted-printable, and base64.
/// 8bit and binary are never selected automatically due to 7-bit SMTP gateway limitations;
/// callers that want 8bit or binary must pass those encodings explicitly.
///
/// Heuristics:
/// - NUL byte present: use base64.
/// - Valid 7bit (no NUL, no bytes > 0x7F, no bare CR/LF, and lines <= 998): use 7bit.
/// - Otherwise compare estimated encoded sizes of quoted-printable and base64; prefer the smaller one.
pub fn selectAuto(input: []const u8) types.PantoCTE {
    var valid_7bit = true;
    var line_len: usize = 0;
    var escaped: usize = 0;

    var i: usize = 0;
    while (i < input.len) {
        const b = input[i];

        if (b == 0) {
            return .cte_base64;
        }

        if (b == '\r') {
            if (i + 1 < input.len and input[i + 1] == '\n') {
                line_len = 0;
                i += 2;
                continue;
            }
            valid_7bit = false;
            escaped += 1;
            i += 1;
            continue;
        }

        if (b == '\n') {
            valid_7bit = false;
            escaped += 1;
            i += 1;
            continue;
        }

        if (b > 0x7f) {
            valid_7bit = false;
        }

        line_len += 1;
        if (line_len > 998) {
            valid_7bit = false;
        }

        const is_qp_literal = (b >= 33 and b <= 126 and b != '=') or b == ' ' or b == '\t';
        if (!is_qp_literal) {
            escaped += 1;
        }

        i += 1;
    }

    if (valid_7bit) {
        return .cte_7bit;
    }

    // QP size ~= len + 2*escaped; Base64 size ~= 4/3 * len.
    // len + 2*escaped <= 4/3 * len  <=>  6 * escaped <= len.
    if (escaped <= input.len / 6) {
        return .cte_quoted_printable;
    }

    return .cte_base64;
}

fn encodeQuotedPrintable(input: []const u8, eol: []const u8, w: *writer.Writer) Error!void {
    const hex = "0123456789ABCDEF";
    const crlf_mode = std.mem.eql(u8, eol, "\r\n");
    // Batch small 1-3 byte writes in a stack buffer to avoid crossing the C
    // writer callback boundary on every character.
    const Buf = struct {
        data: [4096]u8 = undefined,
        len: usize = 0,
        w: *writer.Writer,

        fn append(self: *@This(), bytes: []const u8) Error!void {
            if (self.len + bytes.len > self.data.len) {
                try self.flush();
            }
            @memcpy(self.data[self.len..][0..bytes.len], bytes);
            self.len += bytes.len;
        }

        fn flush(self: *@This()) Error!void {
            if (self.len > 0) {
                try self.w.writeAll(self.data[0..self.len]);
                self.len = 0;
            }
        }
    };

    var out: Buf = .{ .w = w };
    var line_len: usize = 0;
    var i: usize = 0;

    while (i < input.len) {
        // Hard CRLF line break passes through verbatim in CRLF mode; in LF mode,
        // it falls through to =0D=0A so output stays LF-only without altering payload.
        if (crlf_mode and input[i] == '\r' and i + 1 < input.len and input[i + 1] == '\n') {
            try out.append("\r\n");
            line_len = 0;
            i += 2;
            continue;
        }

        const next = i + 1;
        const is_eol = (next == input.len) or (crlf_mode and input[next] == '\r' and next + 1 < input.len and input[next + 1] == '\n');
        // RFC 2045 Section 6.7 caps lines at 76 chars. If more bytes follow on
        // this logical line, reserve column 76 for a soft-break '='.
        const max_col: usize = if (is_eol) 76 else 75;

        const b = input[i];
        const is_ws = (b == ' ' or b == '\t');
        // Trailing SPACE/TAB before CRLF or EOF must be escaped (=20/=09) because
        // RFC 2045 Section 6.7 strips unencoded trailing whitespace on decode.
        const is_literal = (b >= 33 and b <= 126 and b != '=') or (is_ws and !is_eol);

        if (is_literal) {
            if (line_len + 1 > max_col) {
                try out.append("=");
                try out.append(eol);
                line_len = 0;
            }
            try out.append(&.{b});
            line_len += 1;
        } else {
            if (line_len + 3 > max_col) {
                try out.append("=");
                try out.append(eol);
                line_len = 0;
            }
            const esc = [3]u8{ '=', hex[b >> 4], hex[b & 0x0F] };
            try out.append(&esc);
            line_len += 3;
        }

        i += 1;
    }

    try out.flush();
}

fn decodeQuotedPrintable(input: []const u8, w: *writer.Writer) Error!void {
    var offset: usize = 0;
    var start: usize = 0;

    while (offset < input.len) {
        // these are all valid characters we can emit as is, not decoding etc.
        if (input[offset] != '=') {
            // the only part we need to handle differently is trailing space before \r\n per RFC.
            // It needs to be ignored.
            if (input[offset] == '\r' or input[offset] == '\n') {
                var trim = offset;
                while (trim > start and (input[trim - 1] == ' ' or input[trim - 1] == '\t')) {
                    trim -= 1;
                }
                if (trim < offset) {
                    try w.writeAll(input[start..trim]);
                    start = offset;
                }
            }
            offset += 1;
            continue;
        }

        if (input[offset] == '=') {
            // soft line break: "=" *LWSP ("\r\n" / "\n") per RFC 2045 6.7 BNF
            var ws = offset + 1;
            while (ws < input.len and (input[ws] == ' ' or input[ws] == '\t')) {
                ws += 1;
            }
            if (ws + 1 < input.len and input[ws] == '\r' and input[ws + 1] == '\n') {
                try w.writeAll(input[start..offset]);
                offset = ws + 2;
                start = offset;
                continue;
            }
            if (ws < input.len and input[ws] == '\n') {
                try w.writeAll(input[start..offset]);
                offset = ws + 1;
                start = offset;
                continue;
            }

            // =XX
            if (offset + 2 < input.len) {
                const hi = hexVal(input[offset + 1]) orelse return Error.InvalidSyntax;
                const lo = hexVal(input[offset + 2]) orelse return Error.InvalidSyntax;
                const c = hi << 4 | lo;

                try w.writeAll(input[start..offset]);
                try w.writeAll(&.{c});
                offset = offset + 3;
                start = offset;
                continue;
            }

            return Error.InvalidSyntax;
        }

        return Error.InvalidSyntax;
    }

    // Flush the tail, stripping trailing transport-padding (SPACE/TAB) at EOF per RFC 2045 §6.7
    var tail_end = offset;
    while (tail_end > start and (input[tail_end - 1] == ' ' or input[tail_end - 1] == '\t')) {
        tail_end -= 1;
    }
    try w.writeAll(input[start..tail_end]);
}

// RFC 2045 Section 6.7 specifies uppercase hex digits, but lowercase is
// accepted on decode for interoperability; the encoder always emits uppercase.
fn hexVal(b: u8) ?u8 {
    if (b >= '0' and b <= '9') {
        return b - '0';
    }
    if (b >= 'A' and b <= 'F') {
        return b - 'A' + 10;
    }
    if (b >= 'a' and b <= 'f') {
        return b - 'a' + 10;
    }
    return null;
}

fn encodeBase64(input: []const u8, eol: []const u8, w: *writer.Writer) Error!void {
    // base64 takes 3 bytes (24 bits) and splits them into 4 6-bit indices.
    // We need to stay under <= 78 per line including \r\n per RFC.
    // Thus, 57 bytes / 3 = 19 groups * 4 = 76. Which leaves 2 bytes for \r\n.
    const chunk_len = 57;
    var line_buf: [78]u8 = undefined;

    var offset: usize = 0;
    while (offset < input.len) {
        const end = @min(offset + chunk_len, input.len);
        const chunk = input[offset..end];
        const encoded = std.base64.standard.Encoder.encode(&line_buf, chunk);

        if (end < input.len) {
            @memcpy(line_buf[encoded.len..][0..eol.len], eol);
            try w.writeAll(line_buf[0 .. encoded.len + eol.len]);
        } else {
            try w.writeAll(encoded);
        }

        offset = end;
    }
}

fn decodeCleanChunk(chunk: []const u8, w: *writer.Writer) Error!void {
    // TODO: 4096 here must match the clean buffer size in decodeBase64.
    var out: [4096 / 4 * 3]u8 = undefined;
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(chunk) catch {
        return Error.InvalidSyntax;
    };

    std.base64.standard.Decoder.decode(out[0..dec_len], chunk) catch {
        return Error.InvalidSyntax;
    };
    try w.writeAll(out[0..dec_len]);
}

fn decodeBase64(input: []const u8, w: *writer.Writer) Error!void {
    // Strip whitespace (\r, \n, \t, and ' ') because std.base64 rejects it,
    // while MIME Base64 wraps lines with CRLF and real-world messages include
    // spaces/tabs. Buffer size must be a multiple of 4 so chunked decoding
    // aligns with 4-char Base64 groups.
    var clean: [4096]u8 = undefined;
    var p: usize = 0;
    // Track '=' padding across chunks: std.base64 only validates padding within
    // a single chunk, so without this flag a chunk ending in '=' followed by
    // more data in the next chunk would silently succeed.
    var saw_padding = false;

    for (input) |b| {
        if (b == '\r' or b == '\n' or b == '\t' or b == ' ') {
            continue;
        }

        if (saw_padding) {
            return Error.InvalidSyntax;
        }

        clean[p] = b;
        p = p + 1;

        if (p == clean.len) {
            if (clean[p - 1] == '=') {
                saw_padding = true;
            }
            try decodeCleanChunk(clean[0..p], w);
            p = 0;
        }
    }

    if (p > 0) {
        try decodeCleanChunk(clean[0..p], w);
    }
}

/// Scans `input` for the first RFC 2045/5322 `7bit` (`max_byte = 0x7f`) or
/// `8bit` (`max_byte = 0xff`) violation. Shared with `validate.zig` so encoding
/// and validation enforce identical rules.
/// Assumes the full body is passed in one slice; streaming in chunks would
/// require carrying `line_len` across calls for the 998-octet line limit.
pub fn findTextCteViolation(input: []const u8, max_byte: u8) ?TextCteViolation {
    var line_len: usize = 0;
    var i: usize = 0;
    while (i < input.len) {
        const b = input[i];
        if (b == 0) {
            return .nul_byte;
        }
        if (b > max_byte) {
            return .non_ascii;
        }

        if (b == '\r') {
            if (i + 1 >= input.len or input[i + 1] != '\n') {
                return .bare_cr;
            }

            line_len = 0;
            i += 2;
            continue;
        }
        if (b == '\n') {
            return .bare_lf;
        }

        line_len += 1;

        if (line_len > 998) {
            return .line_too_long;
        }

        i += 1;
    }
    return null;
}

test "cte binary encode and decode pass through arbitrary bytes" {
    const payload = [_]u8{ 0x00, 'h', 'e', 'l', 'l', 'o', 0xFF, 0x80, '\r', '\n' };

    var enc_sink = writer.ByteCollector.init(std.testing.allocator);
    defer enc_sink.deinit();
    var enc_w = enc_sink.writer();
    try encode(.cte_binary, &payload, &enc_w);
    try std.testing.expectEqualSlices(u8, &payload, enc_sink.items());

    var dec_sink = writer.ByteCollector.init(std.testing.allocator);
    defer dec_sink.deinit();
    var dec_w = dec_sink.writer();
    try decode(.cte_binary, enc_sink.items(), &dec_w);
    try std.testing.expectEqualSlices(u8, &payload, dec_sink.items());
}

test "cte binary handles empty input, writer errors, and unknown CTE" {
    var sink = writer.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();

    // Empty input succeeds with 0 bytes written
    try encode(.cte_binary, "", &w);
    try decode(.cte_binary, "", &w);
    try std.testing.expectEqual(@as(usize, 0), sink.items().len);

    // Unknown / unsupported CTE returns UnsupportedEncoding
    const unknown: types.PantoCTE = @fromBackingInt(@intCast(99));
    try std.testing.expectError(Error.UnsupportedEncoding, encode(.cte_unknown, "abc", &w));
    try std.testing.expectError(Error.UnsupportedEncoding, decode(unknown, "abc", &w));

    // Writer callback failure propagates WriteFailed
    const failCb = struct {
        fn cb(_: ?*anyopaque, _: ?[*]const u8, _: usize) callconv(.c) types.PantoStatus {
            return .err_io;
        }
    }.cb;
    var fail_w = try writer.Writer.init(.{
        .struct_size = @sizeOf(types.PantoWriter),
        .ctx = null,
        .write = &failCb,
    });
    try std.testing.expectError(Error.WriteFailed, encode(.cte_binary, "abc", &fail_w));
    try std.testing.expectEqual(types.PantoStatus.err_io, fail_w.last_status);
}

test "cte 7bit encode validates bytes, CRLF, and 998-octet line limit" {
    var sink = writer.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();

    // Valid 7bit ASCII with CRLF
    try encode(.cte_7bit, "Hello, world!\r\nSecond line\r\n", &w);
    try std.testing.expectEqualStrings("Hello, world!\r\nSecond line\r\n", sink.items());

    // Exact 998-octet line succeeds
    var ok_line: [998 + 2 + 3]u8 = undefined;
    @memset(ok_line[0..998], 'a');
    ok_line[998] = '\r';
    ok_line[999] = '\n';
    @memcpy(ok_line[1000..1003], "end");
    sink.list.clearRetainingCapacity();
    try encode(.cte_7bit, &ok_line, &w);
    try std.testing.expectEqualSlices(u8, &ok_line, sink.items());

    // 999-octet line fails before writing any bytes
    var long_line: [999]u8 = @splat('a');
    sink.list.clearRetainingCapacity();
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, &long_line, &w));
    try std.testing.expectEqual(@as(usize, 0), sink.items().len);

    // Rejects NUL, high bytes (> 0x7F), bare CR, trailing CR, and bare LF
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "a\x00b", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "caf\xc3\xa9", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "a\rb", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "abc\r", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_7bit, "a\nb", &w));
}

test "cte 8bit encode allows high bytes but rejects NUL, bare CR/LF, and >998 lines" {
    var sink = writer.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();

    // Valid UTF-8 / 8bit with CRLF
    const utf8_msg = "caf\xc3\xa9\r\n\xff\x80\r\n";
    try encode(.cte_8bit, utf8_msg, &w);
    try std.testing.expectEqualSlices(u8, utf8_msg, sink.items());

    // Still rejects NUL, bare CR, bare LF, and >998-octet lines
    var long_line: [999]u8 = @splat(0x80);
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, "a\x00b", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, "a\rb", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, "a\nb", &w));
    try std.testing.expectError(Error.EncodingViolation, encode(.cte_8bit, &long_line, &w));
}

test "cte 7bit and 8bit decode pass through verbatim" {
    const non_rfc = "raw\n\x00\xffdata";

    var sink7 = writer.ByteCollector.init(std.testing.allocator);
    defer sink7.deinit();
    var w7 = sink7.writer();
    try decode(.cte_7bit, non_rfc, &w7);
    try std.testing.expectEqualSlices(u8, non_rfc, sink7.items());

    var sink8 = writer.ByteCollector.init(std.testing.allocator);
    defer sink8.deinit();
    var w8 = sink8.writer();
    try decode(.cte_8bit, non_rfc, &w8);
    try std.testing.expectEqualSlices(u8, non_rfc, sink8.items());
}

test "cte base64 encode RFC vectors and 76-column CRLF wrapping" {
    const cases = .{
        .{ "", "" },
        .{ "f", "Zg==" },
        .{ "fo", "Zm8=" },
        .{ "foo", "Zm9v" },
        .{ "foob", "Zm9vYg==" },
        .{ "fooba", "Zm9vYmE=" },
        .{ "foobar", "Zm9vYmFy" },
    };

    inline for (cases) |tc| {
        var sink = writer.ByteCollector.init(std.testing.allocator);
        defer sink.deinit();
        var w = sink.writer();
        try encode(.cte_base64, tc[0], &w);
        try std.testing.expectEqualStrings(tc[1], sink.items());
    }

    // 57 raw bytes -> exact 76 base64 chars with no CRLF
    const exact57: [57]u8 = @splat('A');
    var sink57 = writer.ByteCollector.init(std.testing.allocator);
    defer sink57.deinit();
    var w57 = sink57.writer();
    try encode(.cte_base64, &exact57, &w57);
    try std.testing.expectEqual(@as(usize, 76), sink57.items().len);
    try std.testing.expect(std.mem.indexOf(u8, sink57.items(), "\r\n") == null);

    // 58 raw bytes -> 76 chars + "\r\n" + 4 chars ("QQ==")
    const over57: [58]u8 = @splat('A');
    var sink58 = writer.ByteCollector.init(std.testing.allocator);
    defer sink58.deinit();
    var w58 = sink58.writer();
    try encode(.cte_base64, &over57, &w58);
    try std.testing.expectEqual(@as(usize, 76 + 2 + 4), sink58.items().len);
    try std.testing.expectEqualStrings("\r\n", sink58.items()[76..78]);
    try std.testing.expectEqualStrings("QQ==", sink58.items()[78..82]);
}

test "cte base64 decode strips whitespace, handles multi-chunk round-trip, and rejects invalid syntax" {
    // Whitespace-laden MIME base64 decodes cleanly
    var ws_sink = writer.ByteCollector.init(std.testing.allocator);
    defer ws_sink.deinit();
    var ws_w = ws_sink.writer();
    try decode(.cte_base64, "  Zm9v\r\n\tYmFy \n", &ws_w);
    try std.testing.expectEqualStrings("foobar", ws_sink.items());

    // Whitespace-only input decodes to empty
    var empty_sink = writer.ByteCollector.init(std.testing.allocator);
    defer empty_sink.deinit();
    var empty_w = empty_sink.writer();
    try decode(.cte_base64, " \r\n\t ", &empty_w);
    try std.testing.expectEqual(@as(usize, 0), empty_sink.items().len);

    // Multi-chunk round-trip (>4096 base64 chars, covering all 256 byte values)
    var payload: [4000]u8 = undefined;
    for (&payload, 0..) |*slot, i| {
        slot.* = @intCast(i & 0xFF);
    }

    var enc_sink = writer.ByteCollector.init(std.testing.allocator);
    defer enc_sink.deinit();
    var enc_w = enc_sink.writer();
    try encode(.cte_base64, &payload, &enc_w);
    try std.testing.expect(enc_sink.items().len > 4096);

    var dec_sink = writer.ByteCollector.init(std.testing.allocator);
    defer dec_sink.deinit();
    var dec_w = dec_sink.writer();
    try decode(.cte_base64, enc_sink.items(), &dec_w);
    try std.testing.expectEqualSlices(u8, &payload, dec_sink.items());

    // Invalid base64 inputs -> Error.InvalidSyntax
    const bad_inputs = [_][]const u8{
        "!",
        "Zg=", // bad length
        "Z===", // too many '='
        "Zm9v=YmFy", // '=' in middle
        "Zg==Zm9v", // data after padding
        "Zg==\r\nZm9v", // data on next line after padding
    };
    for (bad_inputs) |bad| {
        var nw = writer.Writer.nullWriter();
        try std.testing.expectError(Error.InvalidSyntax, decode(.cte_base64, bad, &nw));
    }
}

test "cte quoted-printable decode handles hex, soft line breaks, trailing whitespace, and invalid syntax" {
    const cases = .{
        .{ "", "" },
        .{ "hello world", "hello world" },
        .{ "=3D", "=" },
        .{ "caf=C3=A9 =3D ok", "caf\xc3\xa9 = ok" },
        .{ "lower=c3=a9=00=ff", "lower\xc3\xa9\x00\xff" },
        .{ "soft=\r\nbreak", "softbreak" },
        .{ "unix=\nbreak", "unixbreak" },
        .{ "strip trailing   \t \r\nnext", "strip trailing\r\nnext" },
        .{ "strip lf \t\nnext", "strip lf\nnext" },
        .{ "keep=20\r\n", "keep \r\n" },
        .{ "\r\nleading newline\r\n", "\r\nleading newline\r\n" },
    };

    inline for (cases) |tc| {
        var sink = writer.ByteCollector.init(std.testing.allocator);
        defer sink.deinit();
        var w = sink.writer();
        try decode(.cte_quoted_printable, tc[0], &w);
        try std.testing.expectEqualSlices(u8, tc[1], sink.items());
    }

    const bad_inputs = [_][]const u8{
        "=",
        "=A",
        "=ZZ",
        "abc=1Gdef",
        "abc=",
    };
    for (bad_inputs) |bad| {
        var nw = writer.Writer.nullWriter();
        try std.testing.expectError(Error.InvalidSyntax, decode(.cte_quoted_printable, bad, &nw));
    }
}

test "cte quoted-printable encode follows RFC 2045 and round-trips arbitrary binary" {
    const cases = .{
        .{ "", "" },
        .{ "hello world", "hello world" },
        .{ "a=b", "a=3Db" },
        .{ "caf\xc3\xa9", "caf=C3=A9" },
        .{ "trailing ", "trailing=20" },
        .{ "trailing\t\r\nnext", "trailing=09\r\nnext" },
        .{ "bare\nlf\rcr", "bare=0Alf=0Dcr" },
        .{ "line1\r\nline2\r\n", "line1\r\nline2\r\n" },
    };

    inline for (cases) |tc| {
        var sink = writer.ByteCollector.init(std.testing.allocator);
        defer sink.deinit();
        var w = sink.writer();
        try encode(.cte_quoted_printable, tc[0], &w);
        try std.testing.expectEqualStrings(tc[1], sink.items());
    }

    // Exact 76-char line does not wrap
    const exact76: [76]u8 = @splat('a');
    var sink76 = writer.ByteCollector.init(std.testing.allocator);
    defer sink76.deinit();
    var w76 = sink76.writer();
    try encode(.cte_quoted_printable, &exact76, &w76);
    try std.testing.expectEqual(@as(usize, 76), sink76.items().len);
    try std.testing.expect(std.mem.indexOf(u8, sink76.items(), "=\r\n") == null);

    // 77-char line wraps at 75 chars + "=\r\n" + remaining 2 chars
    const over76: [77]u8 = @splat('a');
    var sink77 = writer.ByteCollector.init(std.testing.allocator);
    defer sink77.deinit();
    var w77 = sink77.writer();
    try encode(.cte_quoted_printable, &over76, &w77);
    try std.testing.expectEqual(@as(usize, 75 + 3 + 2), sink77.items().len);
    try std.testing.expectEqualStrings("=\r\n", sink77.items()[75..78]);

    // Never splits a =XX escape across a soft line break (74 'a's + '=' at col 75 -> wraps before =3D)
    var split_in: [75]u8 = @splat('a');
    split_in[74] = '=';
    var split_sink = writer.ByteCollector.init(std.testing.allocator);
    defer split_sink.deinit();
    var split_w = split_sink.writer();
    try encode(.cte_quoted_printable, &split_in, &split_w);
    try std.testing.expectEqualStrings("=\r\n=3D", split_sink.items()[74..]);

    // Full 256-byte binary payload round-trips byte-for-byte with every line <= 76 chars
    var all_bytes: [256]u8 = undefined;
    for (&all_bytes, 0..) |*slot, idx| {
        slot.* = @intCast(idx);
    }

    var enc_sink = writer.ByteCollector.init(std.testing.allocator);
    defer enc_sink.deinit();
    var enc_w = enc_sink.writer();
    try encode(.cte_quoted_printable, &all_bytes, &enc_w);

    var lines = std.mem.splitSequence(u8, enc_sink.items(), "\r\n");
    while (lines.next()) |line| {
        try std.testing.expect(line.len <= 76);
    }

    var dec_sink = writer.ByteCollector.init(std.testing.allocator);
    defer dec_sink.deinit();
    var dec_w = dec_sink.writer();
    try decode(.cte_quoted_printable, enc_sink.items(), &dec_w);
    try std.testing.expectEqualSlices(u8, &all_bytes, dec_sink.items());
}

test "cte quoted-printable RFC 2045 section 6.7 examples and edge cases" {
    // Official RFC 2045 §6.7 soft line break example (lines 1134-1140),
    // including space immediately before '=' and leading space on next line.
    const rfc_encoded =
        "Now's the time =\r\n" ++
        "for all folk to come=\r\n" ++
        " to the aid of their country.";
    const rfc_expected = "Now's the time for all folk to come to the aid of their country.";

    var rfc_sink = writer.ByteCollector.init(std.testing.allocator);
    defer rfc_sink.deinit();
    var rfc_w = rfc_sink.writer();
    try decode(.cte_quoted_printable, rfc_encoded, &rfc_w);
    try std.testing.expectEqualStrings(rfc_expected, rfc_sink.items());

    // RFC 2045 §6.7 Rule #1 (form feed =0C, equals =3D) & Rule #4 (=0D, =0A, =0A=0D, =0D=0A)
    const rule_decode_cases = .{
        .{ "=0C=3D", "\x0C=" },
        .{ "=0D=0A=0A=0D", "\r\n\n\r" },
        // BNF transport-padding after soft line break "=" *LWSP CRLF
        .{ "hello=   \t\r\nworld", "helloworld" },
        .{ "hello= \t \nworld", "helloworld" },
        // BNF transport-padding at EOF (without CRLF)
        .{ "hello   \t ", "hello" },
        // Encoded trailing space preserved even with MTA transport-padding appended
        .{ "keep=20   \t\r\nnext", "keep \r\nnext" },
        .{ "keep=09  ", "keep\t" },
    };
    inline for (rule_decode_cases) |tc| {
        var sink = writer.ByteCollector.init(std.testing.allocator);
        defer sink.deinit();
        var w = sink.writer();
        try decode(.cte_quoted_printable, tc[0], &w);
        try std.testing.expectEqualSlices(u8, tc[1], sink.items());
    }

    // RFC 2045 §6.7 Rule #2 boundary octets: 32(' '), 33('!'), 60('<'), 61('='), 62('>'), 126('~'), 127(DEL)
    var b_sink = writer.ByteCollector.init(std.testing.allocator);
    defer b_sink.deinit();
    var b_w = b_sink.writer();
    try encode(.cte_quoted_printable, "\x0C !<= >~\x7F", &b_w);
    try std.testing.expectEqualStrings("=0C !<=3D >~=7F", b_sink.items());

    // Large payload (>4096 encoded bytes) exercising encoder's 4 KiB stack buffer flush
    var large_in: [3000]u8 = undefined;
    for (&large_in, 0..) |*slot, idx| {
        // Mix of printable ASCII, spaces, '=', CRLF, and non-ASCII bytes
        slot.* = switch (idx % 10) {
            0 => '=',
            1 => 0xC3,
            2 => ' ',
            3 => '\t',
            else => @intCast('a' + (idx % 26)),
        };
    }

    var large_enc_sink = writer.ByteCollector.init(std.testing.allocator);
    defer large_enc_sink.deinit();
    var large_enc_w = large_enc_sink.writer();
    try encode(.cte_quoted_printable, &large_in, &large_enc_w);
    try std.testing.expect(large_enc_sink.items().len > 4096);

    var enc_lines = std.mem.splitSequence(u8, large_enc_sink.items(), "\r\n");
    while (enc_lines.next()) |line| {
        try std.testing.expect(line.len <= 76);
    }

    var large_dec_sink = writer.ByteCollector.init(std.testing.allocator);
    defer large_dec_sink.deinit();
    var large_dec_w = large_dec_sink.writer();
    try decode(.cte_quoted_printable, large_enc_sink.items(), &large_dec_w);
    try std.testing.expectEqualSlices(u8, &large_in, large_dec_sink.items());
}

test "cte selectAuto picks 7bit, quoted-printable, or base64" {
    // Empty and valid 7bit ASCII with CRLF -> cte_7bit
    try std.testing.expectEqual(types.PantoCTE.cte_7bit, selectAuto(""));
    try std.testing.expectEqual(types.PantoCTE.cte_7bit, selectAuto("Hello, world!\r\nSecond line.\r\n"));

    // Unix LF text, mostly-ASCII UTF-8, and >998-char ASCII lines -> cte_quoted_printable
    try std.testing.expectEqual(types.PantoCTE.cte_quoted_printable, selectAuto("Hello, world!\nSecond line.\n"));
    try std.testing.expectEqual(types.PantoCTE.cte_quoted_printable, selectAuto("<html><body>Caf\xc3\xa9 menu</body></html>\r\n"));
    const long_ascii: [1000]u8 = @splat('a');
    try std.testing.expectEqual(types.PantoCTE.cte_quoted_printable, selectAuto(&long_ascii));

    // Binary with NUL or dense non-ASCII bytes -> cte_base64
    try std.testing.expectEqual(types.PantoCTE.cte_base64, selectAuto("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"));
    const dense_binary: [64]u8 = @splat(0xFF);
    try std.testing.expectEqual(types.PantoCTE.cte_base64, selectAuto(&dense_binary));

    // encode(.cte_auto, ...) round-trips with decode(selectAuto(...), ...)
    const samples = [_][]const u8{
        "Plain 7bit\r\n",
        "Mostly ASCII with caf\xc3\xa9 and unix\nnewline",
        "\x00\x01\x02\xFE\xFFbinary",
    };
    for (samples) |sample| {
        const chosen = selectAuto(sample);
        var enc_sink = writer.ByteCollector.init(std.testing.allocator);
        defer enc_sink.deinit();
        var enc_w = enc_sink.writer();
        try encode(.cte_auto, sample, &enc_w);

        var dec_sink = writer.ByteCollector.init(std.testing.allocator);
        defer dec_sink.deinit();
        var dec_w = dec_sink.writer();
        try decode(chosen, enc_sink.items(), &dec_w);
        try std.testing.expectEqualSlices(u8, sample, dec_sink.items());
    }
}

test "fuzz cte base64, quoted-printable, and auto encode/decode round-trip" {
    const Context = struct {
        fn testOne(_: @This(), smith: *std.testing.Smith) anyerror!void {
            var buf: [4096]u8 = undefined;
            const input = buf[0..smith.slice(&buf)];

            // Arbitrary decode must never panic
            var nw = writer.Writer.nullWriter();
            decode(.cte_base64, input, &nw) catch {};
            decode(.cte_quoted_printable, input, &nw) catch {};

            var enc = writer.ByteCollector.init(std.testing.allocator);
            defer enc.deinit();
            var dec = writer.ByteCollector.init(std.testing.allocator);
            defer dec.deinit();
            var enc_w = enc.writer();
            var dec_w = dec.writer();

            // Base64 encode -> decode must round-trip identically
            try encode(.cte_base64, input, &enc_w);
            try decode(.cte_base64, enc.items(), &dec_w);
            try std.testing.expectEqualSlices(u8, input, dec.items());

            // Quoted-printable encode -> decode must round-trip identically
            enc.list.clearRetainingCapacity();
            dec.list.clearRetainingCapacity();
            try encode(.cte_quoted_printable, input, &enc_w);
            try decode(.cte_quoted_printable, enc.items(), &dec_w);
            try std.testing.expectEqualSlices(u8, input, dec.items());

            // Auto encode -> decode must round-trip identically
            enc.list.clearRetainingCapacity();
            dec.list.clearRetainingCapacity();
            const chosen = selectAuto(input);
            try encode(.cte_auto, input, &enc_w);
            try decode(chosen, enc.items(), &dec_w);
            try std.testing.expectEqualSlices(u8, input, dec.items());
        }
    };

    try std.testing.fuzz(Context{}, Context.testOne, .{
        .corpus = &.{
            "",
            "hello world\r\n",
            "caf\xc3\xa9 = \t \r\n",
            "trailing space ",
            "=\r\n=3D=00=FF",
            "\x00\x01\x02\xFE\xFF\r\n\n\r",
        },
    });
}
