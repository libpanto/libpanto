const std = @import("std");
const abi_types = @import("abi_types.zig");

pub const Error = error{
    InvalidHeader,
};

pub const Header = struct {
    name: []const u8,
    raw_value: []const u8,
    value: []const u8,
    span: abi_types.PantoSpan = .{ .offset = 0, .len = 0, .valid = false },
    is_dirty: bool = true,

    pub fn validateName(name: []const u8) Error!void {
        if (name.len == 0) {
            return Error.InvalidHeader;
        }

        for (name) |c| {
            if (c < 33 or c > 126 or c == ':') {
                return Error.InvalidHeader;
            }
        }
    }

    pub fn validateValue(value: []const u8) Error!void {
        var i: usize = 0;
        while (i < value.len) {
            const c = value[i];
            // \r\n must be folllowed by whitespace (folding long values)
            if (c == '\r' and i + 1 < value.len and value[i + 1] == '\n') {
                if (i + 2 >= value.len or (value[i + 2] != ' ' and value[i + 2] != '\t')) {
                    return Error.InvalidHeader;
                }
                i += 2;
                continue;
            }

            // otherwise no bare \r\n are allowed.
            if (c == '\r' or c == '\n' or c == 0) {
                return Error.InvalidHeader;
            }

            i += 1;
        }
    }

    // for long values, unfold by removing \r\n before whitespace so that value becomes single line value.
    pub fn unfold(allocator: std.mem.Allocator, raw: []const u8) std.mem.Allocator.Error![]const u8 {
        var lf_count: usize = 0;
        var i: usize = 0;

        while (i < raw.len) {
            const c = raw[i];
            if (i + 2 < raw.len and c == '\r' and raw[i + 1] == '\n' and (raw[i + 2] == ' ' or raw[i + 2] == '\t')) {
                lf_count += 1;
                i = i + 2;
                continue;
            }
            i += 1;
        }

        if (lf_count == 0) {
            return raw;
        }

        const buf = try allocator.alloc(u8, raw.len - (lf_count * 2));

        i = 0;
        var p: usize = 0;
        while (i < raw.len) {
            // skip over \r\n when followed by whitespace, otherwise copy to buf.
            if (i + 2 < raw.len and raw[i] == '\r' and raw[i + 1] == '\n' and (raw[i + 2] == ' ' or raw[i + 2] == '\t')) {
                i = i + 2;
                continue;
            }

            buf[p] = raw[i];
            i += 1;
            p += 1;
        }

        return buf;
    }

    pub fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
        return std.ascii.eqlIgnoreCase(a, b);
    }
};

test "Header.validateName enforces RFC 5322 ftext" {
    try Header.validateName("Content-Type");
    try Header.validateName("X-Custom-123");
    try Header.validateName("!~"); // boundary chars 33 and 126
    try Header.validateName("9;"); // boundary chars 57 and 59

    try std.testing.expectError(Error.InvalidHeader, Header.validateName(""));
    try std.testing.expectError(Error.InvalidHeader, Header.validateName("Bad:Name")); // 58 (':')
    try std.testing.expectError(Error.InvalidHeader, Header.validateName("Bad Name")); // 32 (' ')
    try std.testing.expectError(Error.InvalidHeader, Header.validateName("Bad\tName")); // 9 ('\t')
    try std.testing.expectError(Error.InvalidHeader, Header.validateName("Bad\x7fName")); // 127 (DEL)
    try std.testing.expectError(Error.InvalidHeader, Header.validateName("Bad\x80Name")); // > 126
}

test "Header.validateValue allows valid folding and blocks header injection" {
    try Header.validateValue("");
    try Header.validateValue("text/plain; charset=utf-8");
    try Header.validateValue("text/html;\r\n charset=\"utf-8\"\r\n\tboundary=\"abc\"");
    try Header.validateValue("caf\xc3\xa9"); // RFC 6532 UTF-8 bytes allowed

    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("null\x00byte"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("bare\rcr"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("bare\nlf"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("trailing\r\n"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("text/plain\r\nBcc: attacker@evil.com"));
}

test "Header.unfold and eqlIgnoreCase" {
    const a = std.testing.allocator;

    // No folding -> returns original slice without allocating
    const plain = "text/plain; charset=utf-8";
    const same = try Header.unfold(a, plain);
    try std.testing.expectEqual(plain.ptr, same.ptr);
    try std.testing.expectEqualStrings(plain, same);

    // Folded value -> removes CRLF before SPACE/TAB, keeps the whitespace
    const folded = "multipart/mixed;\r\n boundary=\"abc\";\r\n\tcharset=\"utf-8\"";
    const unfolded = try Header.unfold(a, folded);
    defer a.free(unfolded);
    try std.testing.expectEqualStrings("multipart/mixed; boundary=\"abc\";\tcharset=\"utf-8\"", unfolded);

    // Case-insensitive header name matching
    try std.testing.expect(Header.eqlIgnoreCase("Content-Type", "content-type"));
    try std.testing.expect(Header.eqlIgnoreCase("MIME-Version", "mime-version"));
    try std.testing.expect(!Header.eqlIgnoreCase("Content-Type", "Content-ID"));
}
