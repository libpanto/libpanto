//! RFC 5322 / RFC 2045 / RFC 6532 header representation, validation, unfolding,
//! and structured parameter scanning.
//! `Header` slices are non-owning views into either the original parsed buffer
//! or the document arena; `unfold()` and `unescapeQuoted()` return the input
//! slice unchanged when no transformation is needed.

const std = @import("std");
const types = @import("types.zig");

pub const Error = error{
    InvalidHeader,
};

/// A single MIME/RFC 5322 header field.
/// Stores both `raw_value` (preserving original wire folding for lossless
/// serialization) and `value` (unfolded for inspection and structured parsing).
/// Defaults (`is_dirty = true`, `span.valid = false`) assume a newly created or
/// mutated header with no original wire bytes; the parser clears `is_dirty` and
/// sets `span` for untouched parsed headers.
pub const Header = struct {
    name: []const u8,
    raw_value: []const u8,
    value: []const u8,
    span: types.Span = .invalid,
    is_dirty: bool = true,

    /// Validates a header field name against RFC 5322 Section 3.6.8 `ftext`
    /// (non-empty printable ASCII 33..126 excluding ':').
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

    /// Validates a header field body (excluding the trailing CRLF terminator).
    /// Blocks header injection by allowing `\r\n` only before `SP`/`HTAB`
    /// folding, rejects ASCII control chars and DEL, and permits non-ASCII
    /// bytes only when the slice is valid UTF-8 (RFC 6532 Section 3.1).
    pub fn validateValue(value: []const u8) Error!void {
        return validateValueImpl(value, false);
    }

    /// Like `validateValue()`, but also permits bare `\n` before `SP`/`HTAB`
    /// folding (used by the serializer when rewriting explicit line endings on
    /// leniently parsed messages).
    pub fn validateValueAllowLfFolding(value: []const u8) Error!void {
        return validateValueImpl(value, true);
    }

    fn validateValueImpl(value: []const u8, allow_lf_folding: bool) Error!void {
        var i: usize = 0;
        var has_non_ascii = false;
        while (i < value.len) {
            const c = value[i];
            // \r\n must be followed by whitespace (RFC 5322 Section 2.2.3 folding)
            if (c == '\r' and i + 1 < value.len and value[i + 1] == '\n') {
                if (i + 2 >= value.len or (value[i + 2] != ' ' and value[i + 2] != '\t')) {
                    return Error.InvalidHeader;
                }
                i += 2;
                continue;
            }

            if (allow_lf_folding and c == '\n') {
                if (i + 1 >= value.len or (value[i + 1] != ' ' and value[i + 1] != '\t')) {
                    return Error.InvalidHeader;
                }
                i += 1;
                continue;
            }

            if (c >= 0x80) {
                has_non_ascii = true;
                i += 1;
                continue;
            }

            // RFC 5322 Section 2.2: only HTAB (9) and SP..~ (32..126) are valid ASCII field-body bytes.
            if (c != '\t' and (c < 32 or c == 127)) {
                return Error.InvalidHeader;
            }

            i += 1;
        }

        // RFC 6532 Section 3.1: non-ASCII header octets must form valid UTF-8.
        if (has_non_ascii and !std.unicode.utf8ValidateSlice(value)) {
            return Error.InvalidHeader;
        }
    }

    /// Unfolds header values by removing CRLF (or bare LF from lenient parsing)
    /// before SP/HTAB, keeping the whitespace itself per RFC 5322 Section 2.2.3.
    /// Zero-allocation fast path: returns `raw` itself (same pointer) when no
    /// folding is present; otherwise allocates a new slice from `allocator`.
    pub fn unfold(allocator: std.mem.Allocator, raw: []const u8) std.mem.Allocator.Error![]const u8 {
        var strip_bytes: usize = 0;
        var i: usize = 0;

        while (i < raw.len) {
            const c = raw[i];
            if (i + 2 < raw.len and c == '\r' and raw[i + 1] == '\n' and (raw[i + 2] == ' ' or raw[i + 2] == '\t')) {
                strip_bytes += 2;
                i += 2;
                continue;
            }
            if (i + 1 < raw.len and c == '\n' and (raw[i + 1] == ' ' or raw[i + 1] == '\t')) {
                strip_bytes += 1;
                i += 1;
                continue;
            }
            i += 1;
        }

        if (strip_bytes == 0) {
            return raw;
        }

        const buf = try allocator.alloc(u8, raw.len - strip_bytes);

        i = 0;
        var p: usize = 0;
        while (i < raw.len) {
            if (i + 2 < raw.len and raw[i] == '\r' and raw[i + 1] == '\n' and (raw[i + 2] == ' ' or raw[i + 2] == '\t')) {
                i += 2;
                continue;
            }
            if (i + 1 < raw.len and raw[i] == '\n' and (raw[i + 1] == ' ' or raw[i + 1] == '\t')) {
                i += 1;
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

    pub const MediaType = struct {
        typ: []const u8,
        sub: []const u8,
    };

    /// Result of `findParam()` locating a `; name=value` parameter inside `raw_value`.
    pub const ParamMatch = struct {
        /// Byte range of the full `name=value` (including quotes) in `raw_value`,
        /// used by the serializer to rewrite `boundary=...` in place.
        start: usize,
        end: usize,
        /// Slice inside surrounding quotes (if quoted). Still contains raw
        /// `quoted-pair` escapes when `has_escaped_chars` is true; use
        /// `unescapeQuoted()` or `eqlUnescaped()` to interpret it.
        value: []const u8,
        quoted: bool,
        /// Reported as a flag rather than failing so callers (parser/validator)
        /// can decide whether to error or warn.
        unterminated_quote: bool,
        has_escaped_chars: bool,
    };

    fn isWs(c: u8) bool {
        return c == ' ' or c == '\t' or c == '\r' or c == '\n';
    }

    // Less strict than RFC 2045 `tspecials`: intentionally allows `/`, `:`, `?`,
    // and `@` in unquoted values (common in real-world mail like `type=text/html`
    // or `boundary=foo/bar:1`), while stopping on whitespace and structural/quoting
    // delimiters.
    fn isUnquotedParamStop(c: u8) bool {
        return isWs(c) or switch (c) {
            ';', '(', ')', '"', '<', '>', ',', '\\', '[', ']', '=' => true,
            else => false,
        };
    }

    fn isTSpecial(c: u8) bool {
        return switch (c) {
            '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=' => true,
            else => false,
        };
    }

    fn isTokenChar(c: u8) bool {
        return c >= 33 and c <= 126 and !isTSpecial(c);
    }

    // Skip whitespace and RFC 5322 Section 3.2.2 nested `(...)` comments (CFWS).
    fn skipCfws(s: []const u8, start: usize) usize {
        var i = start;
        while (i < s.len) {
            if (isWs(s[i])) {
                i += 1;
                continue;
            }
            if (s[i] == '(') {
                var depth: usize = 1;
                i += 1;
                while (i < s.len and depth > 0) {
                    if (s[i] == '\\' and i + 1 < s.len) {
                        i += 2;
                        continue;
                    }
                    if (s[i] == '(') {
                        depth += 1;
                    } else if (s[i] == ')') {
                        depth -= 1;
                    }
                    i += 1;
                }
                continue;
            }
            break;
        }
        return i;
    }

    /// Extract a single RFC 2045 token surrounded only by CFWS/comments (e.g. CTE mechanism).
    /// Returns `""` for empty/comment-only input, and `null` for invalid syntax or
    /// trailing non-comment tokens (e.g. `"base64 extra"`).
    pub fn singleToken(value: []const u8) ?[]const u8 {
        const start = skipCfws(value, 0);
        if (start >= value.len) {
            return "";
        }
        var end = start;
        while (end < value.len and isTokenChar(value[end])) {
            end += 1;
        }
        if (end == start) {
            return null;
        }
        if (skipCfws(value, end) != value.len) {
            return null;
        }
        return value[start..end];
    }

    /// Parse `type "/" subtype` from a Content-Type header value, skipping RFC 5322 comments/CFWS.
    pub fn parseMediaType(value: []const u8) ?MediaType {
        const type_start = skipCfws(value, 0);
        var i = type_start;
        while (i < value.len and isTokenChar(value[i])) {
            i += 1;
        }
        if (i == type_start) {
            return null;
        }
        const typ = value[type_start..i];

        i = skipCfws(value, i);
        if (i >= value.len or value[i] != '/') {
            return null;
        }
        i = skipCfws(value, i + 1);

        const sub_start = i;
        while (i < value.len and isTokenChar(value[i])) {
            i += 1;
        }
        if (i == sub_start) {
            return null;
        }
        return .{
            .typ = typ,
            .sub = value[sub_start..i],
        };
    }

    /// Parse an exact `type "/" subtype` value with no trailing parameters or junk (RFC 1847 protocol).
    pub fn parseExactMediaType(value: []const u8) ?MediaType {
        const trimmed = std.mem.trim(u8, value, " \t");
        const mt = parseMediaType(trimmed) orelse return null;
        if (mt.typ.len + 1 + mt.sub.len != trimmed.len or trimmed[mt.typ.len] != '/') {
            return null;
        }
        return mt;
    }

    /// Validate an RFC 1847 Section 2.1 `micalg` value: a non-empty comma-separated list of MIME tokens.
    pub fn isValidMicalgList(value: []const u8) bool {
        if (value.len == 0) {
            return false;
        }
        var it = std.mem.splitScalar(u8, value, ',');
        while (it.next()) |raw_part| {
            const tok = singleToken(raw_part) orelse return false;
            if (tok.len == 0) {
                return false;
            }
        }
        return true;
    }

    pub fn hasMediaType(value: []const u8, expected_typ: []const u8, expected_sub: []const u8) bool {
        const mt = parseMediaType(value) orelse return false;
        return std.ascii.eqlIgnoreCase(mt.typ, expected_typ) and std.ascii.eqlIgnoreCase(mt.sub, expected_sub);
    }

    pub fn isMultipart(value: []const u8) bool {
        const mt = parseMediaType(value) orelse return false;
        return std.ascii.eqlIgnoreCase(mt.typ, "multipart");
    }

    pub fn isMultipartRelated(value: []const u8) bool {
        return hasMediaType(value, "multipart", "related");
    }

    pub fn isMultipartDigest(value: []const u8) bool {
        return hasMediaType(value, "multipart", "digest");
    }

    pub fn isMessageRfc822(value: []const u8) bool {
        return hasMediaType(value, "message", "rfc822");
    }

    pub fn isMultipartSigned(value: []const u8) bool {
        return hasMediaType(value, "multipart", "signed");
    }

    pub fn isMultipartEncrypted(value: []const u8) bool {
        return hasMediaType(value, "multipart", "encrypted");
    }

    pub fn isMessageGlobal(value: []const u8) bool {
        return hasMediaType(value, "message", "global");
    }

    pub fn isPkcs7Mime(value: []const u8) bool {
        return hasMediaType(value, "application", "pkcs7-mime");
    }

    pub fn isPkcs7Signature(value: []const u8) bool {
        return hasMediaType(value, "application", "pkcs7-signature");
    }

    pub fn isLegacyPkcs7Mime(value: []const u8) bool {
        return hasMediaType(value, "application", "x-pkcs7-mime");
    }

    pub fn isLegacyPkcs7Signature(value: []const u8) bool {
        return hasMediaType(value, "application", "x-pkcs7-signature");
    }

    pub fn isAnyPkcs7Mime(value: []const u8) bool {
        const mt = parseMediaType(value) orelse return false;
        return std.ascii.eqlIgnoreCase(mt.typ, "application") and
            (std.ascii.eqlIgnoreCase(mt.sub, "pkcs7-mime") or std.ascii.eqlIgnoreCase(mt.sub, "x-pkcs7-mime"));
    }

    pub fn isAnyPkcs7Signature(value: []const u8) bool {
        const mt = parseMediaType(value) orelse return false;
        return std.ascii.eqlIgnoreCase(mt.typ, "application") and
            (std.ascii.eqlIgnoreCase(mt.sub, "pkcs7-signature") or std.ascii.eqlIgnoreCase(mt.sub, "x-pkcs7-signature"));
    }

    pub fn isTextPlain(value: []const u8) bool {
        return hasMediaType(value, "text", "plain");
    }

    pub fn isTextHtml(value: []const u8) bool {
        return hasMediaType(value, "text", "html");
    }

    pub fn isTextMediaType(value: []const u8) bool {
        const mt = parseMediaType(value) orelse return false;
        return std.ascii.eqlIgnoreCase(mt.typ, "text");
    }

    /// Parse the disposition-type token from a Content-Disposition header value
    /// (RFC 2183), skipping CFWS/comments and returning `null` if empty or
    /// followed by non-semicolon trailing tokens.
    pub fn parseDispositionType(value: []const u8) ?[]const u8 {
        const start = skipCfws(value, 0);
        var end = start;
        while (end < value.len and isTokenChar(value[end])) {
            end += 1;
        }
        if (end == start) {
            return null;
        }
        const after = skipCfws(value, end);
        if (after < value.len and value[after] != ';') {
            return null;
        }
        return value[start..end];
    }

    /// Extract a parameter value by name, unescaping RFC 5322 quoted-pair
    /// sequences when present or falling back to RFC 2231 extended/continued
    /// parameter decoding. Returns a zero-copy slice into `raw_value` when no
    /// transformation is required.
    pub fn extractParamValue(
        allocator: std.mem.Allocator,
        raw_value: []const u8,
        param_name: []const u8,
    ) std.mem.Allocator.Error!?[]const u8 {
        if (findParam(raw_value, param_name)) |param| {
            if (param.quoted and param.has_escaped_chars) {
                return try unescapeQuoted(allocator, param.value);
            }
            return param.value;
        }
        if (try decodeRfc2231Param(allocator, raw_value, param_name)) |ext| {
            return ext.value;
        }
        return null;
    }

    /// Case-insensitive suffix check requiring a non-empty stem before `ext_with_dot`.
    pub fn hasFileExtensionIgnoreCase(filename: []const u8, ext_with_dot: []const u8) bool {
        if (ext_with_dot.len == 0 or filename.len <= ext_with_dot.len) {
            return false;
        }
        return std.ascii.eqlIgnoreCase(filename[filename.len - ext_with_dot.len ..], ext_with_dot);
    }

    /// Find a Content-Type parameter (`; name=value`) by case-insensitive name,
    /// properly skipping RFC 5322 nested `(...)` comments and quoted strings.
    pub fn findParam(raw_value: []const u8, target_name: []const u8) ?ParamMatch {
        var i: usize = 0;
        var in_quotes = false;

        while (i < raw_value.len) {
            if (in_quotes) {
                if (raw_value[i] == '\\' and i + 1 < raw_value.len) {
                    i += 2;
                    continue;
                }
                if (raw_value[i] == '"') {
                    in_quotes = false;
                }
                i += 1;
                continue;
            }

            if (raw_value[i] == '(') {
                i = skipCfws(raw_value, i);
                continue;
            }

            if (raw_value[i] == '"') {
                in_quotes = true;
                i += 1;
                continue;
            }

            if (raw_value[i] != ';') {
                i += 1;
                continue;
            }

            // Advance past ';' and any CFWS/comments
            i = skipCfws(raw_value, i + 1);
            const param_start = i;
            while (i < raw_value.len and isTokenChar(raw_value[i])) {
                i += 1;
            }
            const param_name = raw_value[param_start..i];

            i = skipCfws(raw_value, i);
            if (i >= raw_value.len or raw_value[i] != '=') {
                continue;
            }
            i = skipCfws(raw_value, i + 1);

            var val_start = i;
            var val_end = i;
            var quoted = false;
            var unterminated_quote = false;
            var has_escaped_chars = false;
            if (i < raw_value.len and raw_value[i] == '"') {
                quoted = true;
                i += 1;
                val_start = i;
                while (i < raw_value.len and raw_value[i] != '"') {
                    if (raw_value[i] == '\\' and i + 1 < raw_value.len) {
                        has_escaped_chars = true;
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
                val_end = i;
                if (i < raw_value.len and raw_value[i] == '"') {
                    i += 1;
                } else {
                    unterminated_quote = true;
                }
            } else {
                val_start = i;
                while (i < raw_value.len and !isUnquotedParamStop(raw_value[i])) {
                    i += 1;
                }
                val_end = i;
            }
            const param_end = i;

            if (param_name.len > 0 and std.ascii.eqlIgnoreCase(param_name, target_name)) {
                return .{
                    .start = param_start,
                    .end = param_end,
                    .value = raw_value[val_start..val_end],
                    .quoted = quoted,
                    .unterminated_quote = unterminated_quote,
                    .has_escaped_chars = has_escaped_chars,
                };
            }
        }
        return null;
    }

    /// Unescape RFC 5322 Section 3.2.1 `quoted-pair` (`\X` -> `X`) inside a quoted parameter value.
    /// Zero-allocation when no escape sequences are present.
    pub fn unescapeQuoted(allocator: std.mem.Allocator, raw: []const u8) std.mem.Allocator.Error![]const u8 {
        var escapes: usize = 0;
        var i: usize = 0;
        while (i < raw.len) {
            if (raw[i] == '\\' and i + 1 < raw.len) {
                escapes += 1;
                i += 2;
                continue;
            }
            i += 1;
        }
        if (escapes == 0) {
            return raw;
        }

        const buf = try allocator.alloc(u8, raw.len - escapes);
        i = 0;
        var out_idx: usize = 0;
        while (i < raw.len) {
            if (raw[i] == '\\' and i + 1 < raw.len) {
                buf[out_idx] = raw[i + 1];
                out_idx += 1;
                i += 2;
                continue;
            }
            buf[out_idx] = raw[i];
            out_idx += 1;
            i += 1;
        }
        return buf;
    }

    /// Compare a raw quoted parameter value (after RFC 5322 `quoted-pair` unescaping)
    /// against `plain` without allocating.
    pub fn eqlUnescaped(raw_quoted: []const u8, plain: []const u8) bool {
        var i: usize = 0;
        var j: usize = 0;
        while (i < raw_quoted.len) {
            const c = if (raw_quoted[i] == '\\' and i + 1 < raw_quoted.len) blk: {
                const next = raw_quoted[i + 1];
                i += 2;
                break :blk next;
            } else blk: {
                const cur = raw_quoted[i];
                i += 1;
                break :blk cur;
            };
            if (j >= plain.len or plain[j] != c) {
                return false;
            }
            j += 1;
        }
        return j == plain.len;
    }

    pub const Rfc2231Param = struct {
        value: []const u8,
        unterminated_quote: bool,
    };

    fn hexDigit(c: u8) ?u8 {
        if (c >= '0' and c <= '9') {
            return c - '0';
        }
        if (c >= 'A' and c <= 'F') {
            return c - 'A' + 10;
        }
        if (c >= 'a' and c <= 'f') {
            return c - 'a' + 10;
        }
        return null;
    }

    // Strips RFC 2231 Section 4 `[charset] "'" [language] "'"` prefix (both
    // single quotes are required) and returns the remaining encoded value slice.
    fn stripRfc2231Prefix(raw: []const u8) ?[]const u8 {
        const q1 = std.mem.indexOfScalar(u8, raw, '\'') orelse return null;
        const rest = raw[q1 + 1 ..];
        const q2 = std.mem.indexOfScalar(u8, rest, '\'') orelse return null;
        return rest[q2 + 1 ..];
    }

    // Appends percent-decoded bytes of `src` to `out`. Returns false on invalid `%XX`.
    fn appendPercentDecoded(allocator: std.mem.Allocator, out: *std.ArrayList(u8), src: []const u8) std.mem.Allocator.Error!bool {
        var i: usize = 0;
        while (i < src.len) {
            if (src[i] == '%') {
                if (i + 2 >= src.len) {
                    return false;
                }
                const hi = hexDigit(src[i + 1]) orelse return false;
                const lo = hexDigit(src[i + 2]) orelse return false;
                try out.append(allocator, (hi << 4) | lo);
                i += 3;
            } else {
                try out.append(allocator, src[i]);
                i += 1;
            }
        }
        return true;
    }

    /// Decodes an RFC 2231 extended parameter (`name*=charset'lang'value`,
    /// Section 4) or continuation sequence (`name*0` / `name*0*`, `name*1`...,
    /// Sections 3 & 4.1). Returns `null` if no matching RFC 2231 parameter exists
    /// or if the extended syntax (missing `'` delimiters or invalid `%XX`) is malformed.
    pub fn decodeRfc2231Param(
        allocator: std.mem.Allocator,
        raw_value: []const u8,
        target_name: []const u8,
    ) std.mem.Allocator.Error!?Rfc2231Param {
        var key_buf: [128]u8 = undefined;
        if (target_name.len + 8 > key_buf.len) {
            return null;
        }

        // 1. Single extended parameter: `<name>*=<charset>'<lang>'<encoded>`
        const ext_key = std.fmt.bufPrint(&key_buf, "{s}*", .{target_name}) catch return null;
        if (findParam(raw_value, ext_key)) |param| {
            const unescaped = if (param.quoted and param.has_escaped_chars)
                try unescapeQuoted(allocator, param.value)
            else
                param.value;
            const body = stripRfc2231Prefix(unescaped) orelse return null;
            var out: std.ArrayList(u8) = .empty;
            if (!(try appendPercentDecoded(allocator, &out, body))) {
                return null;
            }
            return .{
                .value = out.items,
                .unterminated_quote = param.unterminated_quote,
            };
        }

        // 2. Parameter continuations: `<name>*0` / `<name>*0*`, `<name>*1` / `<name>*1*`, ...
        var out: std.ArrayList(u8) = .empty;
        var unterminated = false;
        var sec: usize = 0;
        while (sec < 64) : (sec += 1) {
            const sec_ext_key = std.fmt.bufPrint(&key_buf, "{s}*{d}*", .{ target_name, sec }) catch break;
            if (findParam(raw_value, sec_ext_key)) |param| {
                unterminated = unterminated or param.unterminated_quote;
                const unescaped = if (param.quoted and param.has_escaped_chars)
                    try unescapeQuoted(allocator, param.value)
                else
                    param.value;
                const body = if (sec == 0)
                    (stripRfc2231Prefix(unescaped) orelse return null)
                else
                    unescaped;
                if (!(try appendPercentDecoded(allocator, &out, body))) {
                    return null;
                }
                continue;
            }

            const sec_reg_key = std.fmt.bufPrint(&key_buf, "{s}*{d}", .{ target_name, sec }) catch break;
            if (findParam(raw_value, sec_reg_key)) |param| {
                unterminated = unterminated or param.unterminated_quote;
                const unescaped = if (param.quoted and param.has_escaped_chars)
                    try unescapeQuoted(allocator, param.value)
                else
                    param.value;
                try out.appendSlice(allocator, unescaped);
                continue;
            }

            break;
        }

        if (sec == 0) {
            return null;
        }
        return .{
            .value = out.items,
            .unterminated_quote = unterminated,
        };
    }

    /// Unescapes RFC 5322 Section 3.2.1 `quoted-pair` (`\X` -> `X`) from `param`
    /// into caller-provided `buf` without heap allocation. Returns `param.value`
    /// directly when unescaping is not needed, or `null` if `buf` is too small.
    pub fn unescapeParamBuf(param: ParamMatch, buf: []u8) ?[]const u8 {
        if (!(param.quoted and param.has_escaped_chars)) {
            return param.value;
        }
        var len: usize = 0;
        var i: usize = 0;
        while (i < param.value.len) {
            if (len >= buf.len) {
                return null;
            }
            if (param.value[i] == '\\' and i + 1 < param.value.len) {
                buf[len] = param.value[i + 1];
                i += 2;
            } else {
                buf[len] = param.value[i];
                i += 1;
            }
            len += 1;
        }
        return buf[0..len];
    }

    /// Compares a single RFC 2231 `name*=charset'lang'value` match against `plain`
    /// without allocating.
    pub fn eqlRfc2231Extended(param: ParamMatch, plain: []const u8) bool {
        var tmp: [256]u8 = undefined;
        const raw = unescapeParamBuf(param, &tmp) orelse return false;
        return eqlRfc2231Body(raw, plain);
    }

    fn eqlRfc2231Body(raw: []const u8, plain: []const u8) bool {
        const body = stripRfc2231Prefix(raw) orelse return false;
        var i: usize = 0;
        var j: usize = 0;
        while (i < body.len) {
            var c: u8 = undefined;
            if (body[i] == '%') {
                if (i + 2 >= body.len) {
                    return false;
                }
                const hi = hexDigit(body[i + 1]) orelse return false;
                const lo = hexDigit(body[i + 2]) orelse return false;
                c = (hi << 4) | lo;
                i += 3;
            } else {
                c = body[i];
                i += 1;
            }
            if (j >= plain.len or plain[j] != c) {
                return false;
            }
            j += 1;
        }
        return j == plain.len;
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
    try Header.validateValue("caf\xc3\xa9 \xf0\x9f\x93\xa7"); // RFC 6532 valid UTF-8 allowed

    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("null\x00byte"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("ctrl\x07bell"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("esc\x1bseq"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("del\x7fchar"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("bad\xffutf8"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("overlong\xc0\xaf"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("truncated\xe2\x82"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("bare\rcr"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("bare\nlf"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("trailing\r\n"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValue("text/plain\r\nBcc: attacker@evil.com"));

    try Header.validateValueAllowLfFolding("text/plain;\n charset=\"utf-8\"\n\t; a=1");
    try std.testing.expectError(Error.InvalidHeader, Header.validateValueAllowLfFolding("bare\nlf"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValueAllowLfFolding("trailing\n"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValueAllowLfFolding("ok\nEvil: 1"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValueAllowLfFolding("bare\rcr"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValueAllowLfFolding("null\x00byte"));
    try std.testing.expectError(Error.InvalidHeader, Header.validateValueAllowLfFolding("bad\xffutf8"));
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

    // Bare-LF folded value (from lenient / Unix parsing) unfolds cleanly too
    const lf_folded = "hello\n world\n\t!";
    const lf_unfolded = try Header.unfold(a, lf_folded);
    defer a.free(lf_unfolded);
    try std.testing.expectEqualStrings("hello world\t!", lf_unfolded);

    // Case-insensitive header name matching
    try std.testing.expect(Header.eqlIgnoreCase("Content-Type", "content-type"));
    try std.testing.expect(Header.eqlIgnoreCase("MIME-Version", "mime-version"));
    try std.testing.expect(!Header.eqlIgnoreCase("Content-Type", "Content-ID"));
}

test "Header structured CFWS/comment parsing (RFC 2045 §5.1 / §6.1 / RFC 5322 §3.2.2)" {
    // singleToken with comments vs trailing garbage
    try std.testing.expectEqualStrings("base64", Header.singleToken("base64 (RFC 2045)").?);
    try std.testing.expectEqualStrings("7bit", Header.singleToken("(outer (nested)) 7bit").?);
    try std.testing.expectEqualStrings("", Header.singleToken("  (only comment)  ").?);
    try std.testing.expect(Header.singleToken("base64 extra") == null);

    // parseMediaType with CFWS and comments
    try std.testing.expect(Header.isMultipart("(lead) multipart / mixed (tail); boundary=b1"));
    try std.testing.expect(Header.isMultipartRelated("multipart/related (RFC 2387); type=\"text/html\""));
    try std.testing.expect(Header.isMessageRfc822("message/rfc822 (embedded)"));
    try std.testing.expect(Header.isMessageGlobal("message / global (UTF-8)"));

    // findParam ignores comments containing '; boundary=fake' and stops unquoted token before '('
    const p1 = Header.findParam("multipart/mixed (c; boundary=fake); (a; boundary=fake2) boundary=real(trailing)", "boundary").?;
    try std.testing.expectEqualStrings("real", p1.value);
    try std.testing.expect(!p1.quoted);
    try std.testing.expect(!p1.unterminated_quote);

    const p2 = Header.findParam("multipart/mixed; boundary=\"unterminated", "boundary").?;
    try std.testing.expect(p2.unterminated_quote);
}

test "fuzz Header structured scanners, validateValue, and unfold" {
    const Context = struct {
        fn testOne(_: @This(), smith: *std.testing.Smith) anyerror!void {
            var buf: [4096]u8 = undefined;
            const input = buf[0..smith.slice(&buf)];
            Header.validateName(input) catch {};
            Header.validateValue(input) catch {};
            _ = Header.singleToken(input);
            _ = Header.parseMediaType(input);
            _ = Header.parseDispositionType(input);
            _ = Header.isAnyPkcs7Mime(input);
            _ = Header.isAnyPkcs7Signature(input);
            _ = Header.hasFileExtensionIgnoreCase(input, ".p7m");
            _ = Header.findParam(input, "boundary");
            _ = Header.findParam(input, "type");

            const unfolded = try Header.unfold(std.testing.allocator, input);
            if (unfolded.ptr != input.ptr) {
                std.testing.allocator.free(unfolded);
            }
        }
    };

    try std.testing.fuzz(Context{}, Context.testOne, .{
        .corpus = &.{
            "",
            "multipart/mixed; boundary=\"abc\"",
            "multipart/mixed (nested (comment \\))); (a; boundary=fake) boundary=real(tail)",
            "text/plain;\r\n charset=\"utf-8\"\n\t; extra=1",
            "(((((((\\",
            "\"unterminated\\",
        },
    });
}

test "Header.decodeRfc2231Param handles extended values and continuations (RFC 2231)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Single extended parameter (quoted and unquoted, with percent-encoding)
    const p1 = (try Header.decodeRfc2231Param(
        a,
        "multipart/signed; boundary*=\"ansi-x3.4-1968''EeQfGwPcQSOJBaQU\"",
        "boundary",
    )).?;
    try std.testing.expectEqualStrings("EeQfGwPcQSOJBaQU", p1.value);
    try std.testing.expect(!p1.unterminated_quote);

    const p2 = (try Header.decodeRfc2231Param(
        a,
        "multipart/mixed; boundary*=utf-8'en'part%20one%2Btwo",
        "boundary",
    )).?;
    try std.testing.expectEqualStrings("part one+two", p2.value);

    // Parameter continuations (Section 3 & 4.1: mixed encoded and unencoded sections)
    const p3 = (try Header.decodeRfc2231Param(
        a,
        "multipart/mixed; boundary*0*=us-ascii''part%5F; boundary*1=\"middle-\"; boundary*2*=%30%31",
        "boundary",
    )).?;
    try std.testing.expectEqualStrings("part_middle-01", p3.value);

    // Malformed RFC 2231 (missing single quotes or bad %XX) returns null
    try std.testing.expect((try Header.decodeRfc2231Param(a, "multipart/mixed; boundary*=no-quotes", "boundary")) == null);
    try std.testing.expect((try Header.decodeRfc2231Param(a, "multipart/mixed; boundary*=utf-8''bad%ZZhex", "boundary")) == null);
}

test "Header S/MIME media types, Content-Disposition, extractParamValue, and extensions" {
    // S/MIME and text media type predicates
    try std.testing.expect(Header.isPkcs7Mime("APPLICATION/PKCS7-MIME; smime-type=enveloped-data"));
    try std.testing.expect(!Header.isPkcs7Mime("application/x-pkcs7-mime"));
    try std.testing.expect(Header.isLegacyPkcs7Mime("application/x-pkcs7-mime; name=\"smime.p7m\""));
    try std.testing.expect(Header.isAnyPkcs7Mime("application/pkcs7-mime"));
    try std.testing.expect(Header.isAnyPkcs7Mime("application/x-pkcs7-mime"));
    try std.testing.expect(!Header.isAnyPkcs7Mime("application/octet-stream"));

    try std.testing.expect(Header.isPkcs7Signature("application/pkcs7-signature; name=smime.p7s"));
    try std.testing.expect(!Header.isPkcs7Signature("application/x-pkcs7-signature"));
    try std.testing.expect(Header.isLegacyPkcs7Signature("Application/X-PKCS7-Signature"));
    try std.testing.expect(Header.isAnyPkcs7Signature("application/pkcs7-signature"));
    try std.testing.expect(Header.isAnyPkcs7Signature("application/x-pkcs7-signature"));
    try std.testing.expect(!Header.isAnyPkcs7Signature("text/plain"));

    try std.testing.expect(Header.isTextPlain("(c) text / plain ; charset=utf-8"));
    try std.testing.expect(!Header.isTextPlain("text/html"));
    try std.testing.expect(Header.isTextHtml("TEXT/HTML; charset=utf-8"));
    try std.testing.expect(!Header.isTextHtml("text/plain"));
    try std.testing.expect(Header.isTextMediaType("text/plain"));
    try std.testing.expect(Header.isTextMediaType("text/html"));
    try std.testing.expect(Header.isTextMediaType("text/calendar"));
    try std.testing.expect(!Header.isTextMediaType("application/pkcs7-mime"));

    // Content-Disposition type parsing (RFC 2183)
    try std.testing.expectEqualStrings("attachment", Header.parseDispositionType("attachment; filename=\"smime.p7s\"").?);
    try std.testing.expectEqualStrings("inline", Header.parseDispositionType("(comment) inline ; filename=a.txt").?);
    try std.testing.expectEqualStrings("INLINE", Header.parseDispositionType("  INLINE  ").?);
    try std.testing.expect(Header.parseDispositionType("; filename=x") == null);
    try std.testing.expect(Header.parseDispositionType("") == null);
    try std.testing.expect(Header.parseDispositionType("attachment extra") == null);

    // extractParamValue: zero-copy fast path, quoted-pair unescaping, and RFC 2231 fallback
    const plain_hdr = "Content-Disposition: attachment; filename=\"smime.p7m\"";
    const plain_val = (try Header.extractParamValue(std.testing.allocator, plain_hdr, "filename")).?;
    try std.testing.expectEqualStrings("smime.p7m", plain_val);
    const plain_start = @intFromPtr(plain_hdr.ptr);
    const plain_end = plain_start + plain_hdr.len;
    try std.testing.expect(@intFromPtr(plain_val.ptr) >= plain_start and @intFromPtr(plain_val.ptr) < plain_end);

    const escaped_val = (try Header.extractParamValue(
        std.testing.allocator,
        "attachment; filename=\"s\\\"mime.p7m\"",
        "filename",
    )).?;
    defer std.testing.allocator.free(escaped_val);
    try std.testing.expectEqualStrings("s\"mime.p7m", escaped_val);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ext_val = (try Header.extractParamValue(
        arena.allocator(),
        "attachment; filename*=utf-8''smime.p7m",
        "filename",
    )).?;
    try std.testing.expectEqualStrings("smime.p7m", ext_val);

    const cont_val = (try Header.extractParamValue(
        arena.allocator(),
        "attachment; filename*0=\"smime.\"; filename*1=\"p7m\"",
        "filename",
    )).?;
    try std.testing.expectEqualStrings("smime.p7m", cont_val);

    try std.testing.expect((try Header.extractParamValue(std.testing.allocator, "attachment; size=10", "filename")) == null);

    // unescapeParamBuf: zero-copy fast path, stack-buffer unescaping, and overflow check
    const plain_param = Header.findParam("attachment; filename=\"smime.p7m\"", "filename").?;
    var stack_buf: [16]u8 = undefined;
    const unescaped_fast = Header.unescapeParamBuf(plain_param, &stack_buf).?;
    try std.testing.expectEqual(plain_param.value.ptr, unescaped_fast.ptr);
    try std.testing.expectEqualStrings("smime.p7m", unescaped_fast);

    const esc_param = Header.findParam("attachment; filename=\"s\\\"mime.p7m\"", "filename").?;
    try std.testing.expectEqualStrings("s\"mime.p7m", Header.unescapeParamBuf(esc_param, &stack_buf).?);
    var tiny_buf: [4]u8 = undefined;
    try std.testing.expect(Header.unescapeParamBuf(esc_param, &tiny_buf) == null);

    // Case-insensitive extension check
    try std.testing.expect(Header.hasFileExtensionIgnoreCase("smime.P7M", ".p7m"));
    try std.testing.expect(Header.hasFileExtensionIgnoreCase("a.p7s", ".p7s"));
    try std.testing.expect(!Header.hasFileExtensionIgnoreCase(".p7m", ".p7m"));
    try std.testing.expect(!Header.hasFileExtensionIgnoreCase("", ".p7m"));
    try std.testing.expect(!Header.hasFileExtensionIgnoreCase("smime.p7m", ""));
    try std.testing.expect(!Header.hasFileExtensionIgnoreCase("smime.txt", ".p7m"));
}

test "Header.hasMediaType, parseExactMediaType, and isValidMicalgList" {
    try std.testing.expect(Header.hasMediaType("TEXT/PLAIN; charset=utf-8", "text", "plain"));
    try std.testing.expect(!Header.hasMediaType("text/html", "text", "plain"));
    try std.testing.expect(!Header.hasMediaType("invalid", "text", "plain"));

    const exact = Header.parseExactMediaType("application/pkcs7-signature").?;
    try std.testing.expectEqualStrings("application", exact.typ);
    try std.testing.expectEqualStrings("pkcs7-signature", exact.sub);

    const padded = Header.parseExactMediaType("  application/pkcs7-signature \t ").?;
    try std.testing.expectEqualStrings("application", padded.typ);
    try std.testing.expectEqualStrings("pkcs7-signature", padded.sub);

    try std.testing.expect(Header.parseExactMediaType("application/pkcs7-signature; foo=bar") == null);
    try std.testing.expect(Header.parseExactMediaType("") == null);
    try std.testing.expect(Header.parseExactMediaType("application/") == null);
    try std.testing.expect(Header.parseExactMediaType("application/pkcs7-signature extra") == null);

    try std.testing.expect(Header.isValidMicalgList("sha-256"));
    try std.testing.expect(Header.isValidMicalgList("sha-256, sha-512"));
    try std.testing.expect(!Header.isValidMicalgList(""));
    try std.testing.expect(!Header.isValidMicalgList("sha-256, "));
    try std.testing.expect(!Header.isValidMicalgList(", sha-256"));
    try std.testing.expect(!Header.isValidMicalgList("sha 256"));
}
