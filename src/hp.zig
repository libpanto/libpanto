//! RFC 9788 / RFC 9787 Header Protection inspection, `HP-Outer` parsing,
//! per-header protection-state evaluation, legacy display detection/stripping,
//! RFC8551HP read-only fallback, and RFC 9788 MIME payload composition.

const std = @import("std");
const types = @import("types.zig");
const doclib = @import("doc.zig");
const headerlib = @import("headers.zig");

pub const Error = error{
    InvalidArgument,
    InvalidHeader,
    InvalidState,
    UnsupportedEncoding,
    EncodingViolation,
    InvalidSyntax,
    OutOfMemory,
    WriteFailed,
};

pub const HpOuterField = struct {
    name: []const u8,
    value: []const u8,
};

pub const CryptoContext = struct {
    is_encrypted: bool = false,
    is_sig_valid: bool = false,
};

pub const HpInfo = struct {
    mode: types.HpMode = .none,
    protected_headers_part: ?*const doclib.Part = null,
    body_part: ?*const doclib.Part = null,
    has_hp_outer: bool = false,
};

pub const HeaderPair = struct {
    name: []const u8,
    value: []const u8,
};

pub const ComposeOptions = struct {
    is_encrypted: bool,
    orig_headers: []const HeaderPair,
    outer_headers: []const HeaderPair = &.{},
    add_plain_legacy_display: bool = false,
};

/// Returns true if `name` is an RFC 9787 Section 1.1.1 Structural Header Field
/// (`MIME-Version` or any header beginning with `Content-`, case-insensitive).
pub fn isStructuralHeader(name: []const u8) bool {
    if (headerlib.Header.eqlIgnoreCase(name, "MIME-Version")) {
        return true;
    }
    const content_prefix = "Content-";
    return name.len >= content_prefix.len and
        headerlib.Header.eqlIgnoreCase(name[0..content_prefix.len], content_prefix);
}

/// Returns true if `name` is an RFC 9787 Section 1.1.2 User-Facing Header Field.
pub fn isUserFacingHeader(name: []const u8) bool {
    const user_facing = [_][]const u8{
        "Subject",
        "From",
        "To",
        "Cc",
        "Date",
        "Reply-To",
        "Followup-To",
        "Sender",
        "Resent-From",
        "Resent-Sender",
        "Resent-To",
        "Resent-Cc",
        "Resent-Date",
    };
    for (user_facing) |field| {
        if (headerlib.Header.eqlIgnoreCase(name, field)) {
            return true;
        }
    }
    return false;
}

/// Returns true if `part` is a Main Body Part under `payload_root` per
/// RFC 9787 Section 7.1 and RFC 9788 Section 5.2.4.
pub fn isMainBodyPart(part: *const doclib.Part, payload_root: *const doclib.Part) bool {
    if (part.destroyed or payload_root.destroyed or part.kind != .leaf) {
        return false;
    }

    var cur: *const doclib.Part = part;
    while (true) {
        if (hasAttachmentDisposition(cur)) {
            return false;
        }
        if (cur == payload_root) {
            return true;
        }
        const parent = cur.parent orelse return false;
        if (parent.destroyed) {
            return false;
        }
        if (parent.kind == .multipart and !parent.matchesMediaType("multipart", "alternative")) {
            if (parent.children.items.len == 0 or parent.children.items[0] != cur) {
                return false;
            }
        }
        cur = parent;
    }
}

/// Parses an `HP-Outer` header value per RFC 9788 Section 4.2.1
/// (`HeaderSetsFromMessage`): trims leading whitespace, splits on the first `:`,
/// validates the field name, and skips any following horizontal whitespace.
pub fn parseHpOuter(raw_value: []const u8) ?HpOuterField {
    const trimmed = std.mem.trimStart(u8, raw_value, " \t");
    const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse return null;
    const name = trimmed[0..colon];
    headerlib.Header.validateName(name) catch return null;
    const value = std.mem.trimStart(u8, trimmed[colon + 1 ..], " \t");
    return .{
        .name = name,
        .value = value,
    };
}

/// Validates RFC 9788 Section 2.2.1 `hp-outer` body ABNF:
/// `[FWS] field-name ": " hp-outer-value`.
pub fn isValidHpOuterAbnf(raw_value: []const u8) bool {
    const trimmed = std.mem.trimStart(u8, raw_value, " \t");
    const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse return false;
    if (colon == 0 or colon + 1 >= trimmed.len or trimmed[colon + 1] != ' ') {
        return false;
    }
    headerlib.Header.validateName(trimmed[0..colon]) catch return false;
    headerlib.Header.validateValue(trimmed[colon + 2 ..]) catch return false;
    return true;
}

/// Inspects `payload_root` for RFC 9788 Header Protection (`hp="clear"` / `"cipher"`
/// at the Cryptographic Payload root only) or RFC 9788 Section 4.10.1 read-only
/// RFC8551HP fallback (`message/rfc822` wrapper without `hp` parameters).
pub fn inspectPayload(payload_root: *const doclib.Part, crypto: CryptoContext) HpInfo {
    _ = crypto;
    if (payload_root.destroyed) {
        return .{};
    }

    if (payload_root.findHeader("Content-Type", 0)) |ct_idx| {
        const ct_val = payload_root.headers.items[ct_idx].value;
        if (headerlib.Header.findParam(ct_val, "hp")) |hp_param| {
            if (hp_param.unterminated_quote) {
                return .{};
            }
            var buf: [32]u8 = undefined;
            const hp_val = headerlib.Header.unescapeParamBuf(hp_param, &buf) orelse return .{};
            if (std.mem.eql(u8, hp_val, "clear")) {
                return .{
                    .mode = .clear,
                    .protected_headers_part = payload_root,
                    .body_part = payload_root,
                    .has_hp_outer = false,
                };
            }
            if (std.mem.eql(u8, hp_val, "cipher")) {
                return .{
                    .mode = .cipher,
                    .protected_headers_part = payload_root,
                    .body_part = payload_root,
                    .has_hp_outer = payload_root.findHeader("HP-Outer", 0) != null,
                };
            }
            return .{};
        }
    }

    // RFC 9788 Section 4.10.1: read-only RFC8551HP fallback when no `hp` param
    // exists on `payload_root` or its immediate non-cryptographic child.
    if ((payload_root.kind == .message or payload_root.isMessageRfc822()) and
        payload_root.children.items.len == 1)
    {
        const child = payload_root.children.items[0];
        if (!child.destroyed and
            !child.isMultipartSigned() and
            !child.isMultipartEncrypted() and
            !hasPkcs7Mime(child) and
            !hasHpParam(child))
        {
            return .{
                .mode = .legacy_rfc8551,
                .protected_headers_part = child,
                .body_part = child,
                .has_hp_outer = false,
            };
        }
    }

    return .{};
}

/// Evaluates the RFC 9788 Section 4.3.1 & Section 10.2 protection state of
/// `(header_name, header_value)` against the inspected Cryptographic Payload.
pub fn headerProtectionState(
    payload_root: *const doclib.Part,
    outer_part: ?*const doclib.Part,
    header_name: []const u8,
    header_value: []const u8,
    crypto: CryptoContext,
) types.HpState {
    if (payload_root.destroyed) {
        return .unprotected;
    }

    const info = inspectPayload(payload_root, crypto);
    if (info.mode == .none) {
        return .unprotected;
    }

    const protected_part = info.protected_headers_part orelse return .unprotected;
    if (protected_part.destroyed) {
        return .unprotected;
    }

    var in_protected = false;
    for (protected_part.headers.items) |h| {
        if (headerlib.Header.eqlIgnoreCase(h.name, "HP-Outer")) {
            continue;
        }
        if (headerlib.Header.eqlIgnoreCase(h.name, header_name) and
            eqlNormalizedHeaderValue(h.value, header_value))
        {
            in_protected = true;
            break;
        }
    }
    if (!in_protected) {
        return .unprotected;
    }

    var is_confidential = crypto.is_encrypted and (info.mode == .cipher or info.mode == .legacy_rfc8551);
    if (is_confidential) {
        switch (info.mode) {
            .cipher => {
                for (payload_root.headers.items) |h| {
                    if (!headerlib.Header.eqlIgnoreCase(h.name, "HP-Outer")) {
                        continue;
                    }
                    const outer = parseHpOuter(h.value) orelse continue;
                    if (headerlib.Header.eqlIgnoreCase(outer.name, header_name) and
                        eqlNormalizedHeaderValue(outer.value, header_value))
                    {
                        is_confidential = false;
                        break;
                    }
                }
            },
            .legacy_rfc8551 => {
                if (outer_part) |outer| {
                    if (!outer.destroyed) {
                        for (outer.headers.items) |h| {
                            if (headerlib.Header.eqlIgnoreCase(h.name, header_name) and
                                eqlNormalizedHeaderValue(h.value, header_value))
                            {
                                is_confidential = false;
                                break;
                            }
                        }
                    }
                }
            },
            .none, .clear => unreachable,
        }
    }

    if (is_confidential) {
        return if (crypto.is_sig_valid) .signed_and_encrypted else .encrypted_only;
    }
    return if (crypto.is_sig_valid) .signed_only else .unprotected;
}

/// Returns true if `part` is a `text/plain` or `text/html` leaf within an
/// encrypted message annotated with `hp-legacy-display="1"` (RFC 9788 §4.5.3.1).
pub fn hasLegacyDisplay(part: *const doclib.Part, is_encrypted: bool) bool {
    if (part.destroyed or !is_encrypted or part.kind != .leaf) {
        return false;
    }
    const ct_idx = part.findHeader("Content-Type", 0) orelse return false;
    const ct_val = part.headers.items[ct_idx].value;
    if (!headerlib.Header.isTextPlain(ct_val) and !headerlib.Header.isTextHtml(ct_val)) {
        return false;
    }
    const ld_param = headerlib.Header.findParam(ct_val, "hp-legacy-display") orelse return false;
    if (ld_param.unterminated_quote) {
        return false;
    }
    var buf: [16]u8 = undefined;
    const ld_val = headerlib.Header.unescapeParamBuf(ld_param, &buf) orelse return false;
    return std.mem.eql(u8, ld_val, "1");
}

/// Strips a Legacy Display Element from decoded `text/plain` content per
/// RFC 9788 Section 4.5.3.2 by discarding leading lines up to and including
/// the first entirely blank line. Returns `""` if no blank line exists.
pub fn stripPlainLegacyDisplay(decoded_text: []const u8) []const u8 {
    var i: usize = 0;
    while (i < decoded_text.len) {
        const line_start = i;
        while (i < decoded_text.len and decoded_text[i] != '\n' and decoded_text[i] != '\r') {
            i += 1;
        }
        const line_len = i - line_start;
        if (i < decoded_text.len) {
            if (decoded_text[i] == '\r' and i + 1 < decoded_text.len and decoded_text[i + 1] == '\n') {
                i += 2;
            } else {
                i += 1;
            }
            if (line_len == 0) {
                return decoded_text[i..];
            }
        }
    }
    return "";
}

/// Composes an RFC 9788 Cryptographic Payload in place on `payload_root` by
/// adding `orig_headers`, setting `Content-Type` `hp="clear"` or `hp="cipher"`,
/// emitting `HP-Outer` records for exposed headers when encrypted, and
/// optionally injecting `text/plain` Legacy Display Elements on Main Body Parts.
pub fn composePayload(payload_root: *doclib.Part, opts: ComposeOptions) Error!void {
    if (payload_root.destroyed) {
        return Error.InvalidState;
    }

    try validateComposeHeaders(opts.orig_headers);
    try validateComposeHeaders(opts.outer_headers);

    const alloc = payload_root.doc.backing;
    const ld_prefix = try buildLegacyDisplayBlock(alloc, opts);
    defer if (ld_prefix) |p| alloc.free(p);

    if (ld_prefix) |prefix| {
        try applyPlainLegacyDisplayTree(payload_root, payload_root, prefix);
    }

    for (opts.orig_headers) |h| {
        payload_root.addHeader(h.name, h.value) catch |err| return mapDocError(err);
    }

    const hp_quoted = if (opts.is_encrypted) "\"cipher\"" else "\"clear\"";
    try setContentTypeParam(payload_root, "hp", hp_quoted);

    if (opts.is_encrypted) {
        for (opts.outer_headers) |h| {
            try addHpOuterHeader(payload_root, h);
        }
    }
}

fn validateComposeHeaders(list: []const HeaderPair) Error!void {
    for (list) |h| {
        try headerlib.Header.validateName(h.name);
        if (isStructuralHeader(h.name)) {
            return Error.InvalidArgument;
        }
        try headerlib.Header.validateValue(h.value);
    }
}

fn buildLegacyDisplayBlock(allocator: std.mem.Allocator, opts: ComposeOptions) Error!?[]u8 {
    if (!opts.is_encrypted or !opts.add_plain_legacy_display) {
        return null;
    }

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    for (opts.orig_headers) |h| {
        if (!isUserFacingHeader(h.name)) {
            continue;
        }
        var exposed_verbatim = false;
        for (opts.outer_headers) |outer| {
            if (headerlib.Header.eqlIgnoreCase(outer.name, h.name) and
                std.mem.eql(u8, outer.value, h.value))
            {
                exposed_verbatim = true;
                break;
            }
        }
        if (exposed_verbatim) {
            continue;
        }

        try buf.appendSlice(allocator, h.name);
        try buf.appendSlice(allocator, ": ");
        try appendSanitizedSingleLineValue(allocator, &buf, h.value);
        try buf.appendSlice(allocator, "\r\n");
    }

    if (buf.items.len == 0) {
        buf.deinit(allocator);
        return null;
    }

    try buf.appendSlice(allocator, "\r\n");
    return try buf.toOwnedSlice(allocator);
}

fn appendSanitizedSingleLineValue(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: []const u8,
) std.mem.Allocator.Error!void {
    var i: usize = 0;
    while (i < value.len) {
        if (value[i] == '\r' and i + 1 < value.len and value[i + 1] == '\n') {
            i += 2;
            if (i < value.len and (value[i] == ' ' or value[i] == '\t')) {
                try out.append(allocator, ' ');
                while (i < value.len and (value[i] == ' ' or value[i] == '\t')) {
                    i += 1;
                }
            }
            continue;
        }
        if (value[i] == '\n') {
            i += 1;
            if (i < value.len and (value[i] == ' ' or value[i] == '\t')) {
                try out.append(allocator, ' ');
                while (i < value.len and (value[i] == ' ' or value[i] == '\t')) {
                    i += 1;
                }
            }
            continue;
        }
        if (value[i] == '\r' or (value[i] < 32 and value[i] != '\t') or value[i] == 127) {
            i += 1;
            continue;
        }
        try out.append(allocator, value[i]);
        i += 1;
    }
}

fn applyPlainLegacyDisplayTree(
    part: *doclib.Part,
    payload_root: *const doclib.Part,
    ld_prefix: []const u8,
) Error!void {
    if (part.destroyed) {
        return;
    }
    if (part.kind == .leaf) {
        if (isMainBodyPart(part, payload_root) and isPlainTextLeaf(part)) {
            const alloc = part.doc.backing;
            const decoded = part.decodeBodyAlloc(alloc) catch |err| return mapDocError(err);
            defer alloc.free(decoded);

            const combined = try alloc.alloc(u8, ld_prefix.len + decoded.len);
            defer alloc.free(combined);
            @memcpy(combined[0..ld_prefix.len], ld_prefix);
            @memcpy(combined[ld_prefix.len..], decoded);

            part.setBodyDecoded(combined, .auto) catch |err| return mapDocError(err);
            try setContentTypeParam(part, "hp-legacy-display", "\"1\"");
        }
        return;
    }
    for (part.children.items) |child| {
        try applyPlainLegacyDisplayTree(child, payload_root, ld_prefix);
    }
}

fn setContentTypeParam(
    part: *doclib.Part,
    param_name: []const u8,
    quoted_value: []const u8,
) Error!void {
    const alloc = part.doc.backing;

    const ct_idx = part.findHeader("Content-Type", 0) orelse {
        const val = try std.fmt.allocPrint(alloc, "text/plain; {s}={s}", .{ param_name, quoted_value });
        defer alloc.free(val);
        part.setHeader("Content-Type", val) catch |err| return mapDocError(err);
        return;
    };

    const ct_val = part.headers.items[ct_idx].value;
    if (headerlib.Header.findParam(ct_val, param_name)) |match| {
        const val = try std.fmt.allocPrint(
            alloc,
            "{s}{s}={s}{s}",
            .{ ct_val[0..match.start], param_name, quoted_value, ct_val[match.end..] },
        );
        defer alloc.free(val);
        part.setHeader("Content-Type", val) catch |err| return mapDocError(err);
        return;
    }

    const trimmed = std.mem.trimEnd(u8, ct_val, " \t\r\n");
    const val = if (trimmed.len == 0)
        try std.fmt.allocPrint(alloc, "text/plain; {s}={s}", .{ param_name, quoted_value })
    else if (trimmed[trimmed.len - 1] == ';')
        try std.fmt.allocPrint(alloc, "{s} {s}={s}", .{ trimmed, param_name, quoted_value })
    else
        try std.fmt.allocPrint(alloc, "{s}; {s}={s}", .{ trimmed, param_name, quoted_value });
    defer alloc.free(val);

    part.setHeader("Content-Type", val) catch |err| return mapDocError(err);
}

fn addHpOuterHeader(part: *doclib.Part, h: HeaderPair) Error!void {
    const alloc = part.doc.backing;
    const unfolded = try headerlib.Header.unfold(alloc, h.value);
    defer if (unfolded.ptr != h.value.ptr) alloc.free(unfolded);

    const buf = try alloc.alloc(u8, h.name.len + 2 + unfolded.len);
    defer alloc.free(buf);
    @memcpy(buf[0..h.name.len], h.name);
    buf[h.name.len] = ':';
    buf[h.name.len + 1] = ' ';
    @memcpy(buf[h.name.len + 2 ..], unfolded);

    part.addHeader("HP-Outer", buf) catch |err| return mapDocError(err);
}

fn isPlainTextLeaf(part: *const doclib.Part) bool {
    if (part.kind != .leaf) {
        return false;
    }
    if (part.findHeader("Content-Type", 0)) |ct_idx| {
        return headerlib.Header.isTextPlain(part.headers.items[ct_idx].value);
    }
    return part.isEffectiveTextLeaf();
}

fn hasAttachmentDisposition(part: *const doclib.Part) bool {
    const idx = part.findHeader("Content-Disposition", 0) orelse return false;
    const disp = headerlib.Header.parseDispositionType(part.headers.items[idx].value) orelse return false;
    return headerlib.Header.eqlIgnoreCase(disp, "attachment");
}

fn hasPkcs7Mime(part: *const doclib.Part) bool {
    const idx = part.findHeader("Content-Type", 0) orelse return false;
    return headerlib.Header.isAnyPkcs7Mime(part.headers.items[idx].value);
}

fn hasHpParam(part: *const doclib.Part) bool {
    const idx = part.findHeader("Content-Type", 0) orelse return false;
    return headerlib.Header.findParam(part.headers.items[idx].value, "hp") != null;
}

fn mapDocError(err: doclib.Error) Error {
    return switch (err) {
        error.NotFound, error.OutOfRange => Error.InvalidState,
        error.InvalidArgument => Error.InvalidArgument,
        error.InvalidHeader => Error.InvalidHeader,
        error.InvalidState => Error.InvalidState,
        error.UnsupportedEncoding => Error.UnsupportedEncoding,
        error.EncodingViolation => Error.EncodingViolation,
        error.InvalidSyntax => Error.InvalidSyntax,
        error.OutOfMemory => Error.OutOfMemory,
        error.WriteFailed => Error.WriteFailed,
    };
}

fn unfoldedTrimmedBounds(s: []const u8) struct { start: usize, end: usize } {
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == ' ' or s[i] == '\t') {
            i += 1;
        } else if (i + 2 < s.len and s[i] == '\r' and s[i + 1] == '\n' and (s[i + 2] == ' ' or s[i + 2] == '\t')) {
            i += 2;
        } else if (i + 1 < s.len and s[i] == '\n' and (s[i + 1] == ' ' or s[i + 1] == '\t')) {
            i += 1;
        } else {
            break;
        }
    }
    const start = i;
    var end = i;
    while (i < s.len) {
        if (i + 2 < s.len and s[i] == '\r' and s[i + 1] == '\n' and (s[i + 2] == ' ' or s[i + 2] == '\t')) {
            i += 2;
            continue;
        }
        if (i + 1 < s.len and s[i] == '\n' and (s[i + 1] == ' ' or s[i + 1] == '\t')) {
            i += 1;
            continue;
        }
        const c = s[i];
        i += 1;
        if (c != ' ' and c != '\t') {
            end = i;
        }
    }
    return .{ .start = start, .end = end };
}

fn nextUnfoldedByte(s: []const u8, pos: *usize, end: usize) ?u8 {
    while (pos.* < end) {
        const i = pos.*;
        if (i + 2 < end and s[i] == '\r' and s[i + 1] == '\n' and (s[i + 2] == ' ' or s[i + 2] == '\t')) {
            pos.* = i + 2;
            continue;
        }
        if (i + 1 < end and s[i] == '\n' and (s[i + 1] == ' ' or s[i + 1] == '\t')) {
            pos.* = i + 1;
            continue;
        }
        pos.* = i + 1;
        return s[i];
    }
    return null;
}

fn eqlNormalizedHeaderValue(a: []const u8, b: []const u8) bool {
    const ba = unfoldedTrimmedBounds(a);
    const bb = unfoldedTrimmedBounds(b);
    var pa = ba.start;
    var pb = bb.start;
    while (true) {
        const ca = nextUnfoldedByte(a, &pa, ba.end);
        const cb = nextUnfoldedByte(b, &pb, bb.end);
        if (ca != cb) {
            return false;
        }
        if (ca == null) {
            return true;
        }
    }
}

test "RFC 9787 classification helpers: isStructuralHeader and isUserFacingHeader" {
    try std.testing.expect(isStructuralHeader("MIME-Version"));
    try std.testing.expect(isStructuralHeader("mime-version"));
    try std.testing.expect(isStructuralHeader("Content-Type"));
    try std.testing.expect(isStructuralHeader("content-transfer-encoding"));
    try std.testing.expect(isStructuralHeader("Content-Disposition"));
    try std.testing.expect(isStructuralHeader("Content-ID"));
    try std.testing.expect(!isStructuralHeader("Subject"));
    try std.testing.expect(!isStructuralHeader("HP-Outer"));
    try std.testing.expect(!isStructuralHeader("Content"));

    try std.testing.expect(isUserFacingHeader("Subject"));
    try std.testing.expect(isUserFacingHeader("subject"));
    try std.testing.expect(isUserFacingHeader("From"));
    try std.testing.expect(isUserFacingHeader("To"));
    try std.testing.expect(isUserFacingHeader("Cc"));
    try std.testing.expect(isUserFacingHeader("Date"));
    try std.testing.expect(isUserFacingHeader("Reply-To"));
    try std.testing.expect(isUserFacingHeader("Followup-To"));
    try std.testing.expect(isUserFacingHeader("Sender"));
    try std.testing.expect(isUserFacingHeader("Resent-From"));
    try std.testing.expect(isUserFacingHeader("Resent-Sender"));
    try std.testing.expect(isUserFacingHeader("Resent-To"));
    try std.testing.expect(isUserFacingHeader("Resent-Cc"));
    try std.testing.expect(isUserFacingHeader("Resent-Date"));

    try std.testing.expect(!isUserFacingHeader("Message-ID"));
    try std.testing.expect(!isUserFacingHeader("In-Reply-To"));
    try std.testing.expect(!isUserFacingHeader("References"));
    try std.testing.expect(!isUserFacingHeader("Content-Type"));
    try std.testing.expect(!isUserFacingHeader("X-Custom"));
}

test "isMainBodyPart across multipart/mixed, multipart/alternative, multipart/related, message, and attachments" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"mix\"");

    const alt = try doc.createPart(.multipart);
    try alt.addHeader("Content-Type", "multipart/alternative; boundary=\"alt\"");
    try doc.root.insertChild(0, alt);

    const plain = try doc.createPart(.leaf);
    try plain.addHeader("Content-Type", "text/plain");
    try alt.insertChild(0, plain);

    const rel = try doc.createPart(.multipart);
    try rel.addHeader("Content-Type", "multipart/related; boundary=\"rel\"; type=\"text/html\"");
    try alt.insertChild(1, rel);

    const html = try doc.createPart(.leaf);
    try html.addHeader("Content-Type", "text/html");
    try rel.insertChild(0, html);

    const inline_img = try doc.createPart(.leaf);
    try inline_img.addHeader("Content-Type", "image/png");
    try rel.insertChild(1, inline_img);

    const attached_txt = try doc.createPart(.leaf);
    try attached_txt.addHeader("Content-Type", "text/plain");
    try attached_txt.addHeader("Content-Disposition", "attachment; filename=\"note.txt\"");
    try doc.root.insertChild(1, attached_txt);

    // First-child text parts under multipart/alternative are Main Body Parts
    try std.testing.expect(isMainBodyPart(plain, doc.root));
    try std.testing.expect(isMainBodyPart(html, doc.root));

    // Second child of multipart/related is NOT a Main Body Part
    try std.testing.expect(!isMainBodyPart(inline_img, doc.root));

    // Second child of multipart/mixed and attachment disposition are NOT Main Body Parts
    try std.testing.expect(!isMainBodyPart(attached_txt, doc.root));

    // Non-leaf containers are NOT Main Body Parts
    try std.testing.expect(!isMainBodyPart(alt, doc.root));
    try std.testing.expect(!isMainBodyPart(doc.root, doc.root));

    // Content-Disposition: attachment on an ancestor disqualifies descendants
    try alt.addHeader("Content-Disposition", "attachment");
    try std.testing.expect(!isMainBodyPart(plain, doc.root));
    try std.testing.expect(!isMainBodyPart(html, doc.root));
    try alt.removeAllHeaders("Content-Disposition");
    try std.testing.expect(isMainBodyPart(plain, doc.root));

    // Walk through .message ancestor succeeds; unrelated root returns false
    const msg_doc = try doclib.Document.create(std.testing.allocator, .message);
    defer msg_doc.destroy();
    try msg_doc.root.addHeader("Content-Type", "message/rfc822");
    const msg_leaf = try msg_doc.createPart(.leaf);
    try msg_leaf.addHeader("Content-Type", "text/plain");
    try msg_doc.root.insertChild(0, msg_leaf);

    try std.testing.expect(isMainBodyPart(msg_leaf, msg_doc.root));
    try std.testing.expect(!isMainBodyPart(msg_leaf, doc.root));

    // Destroyed checks
    const detached = try doc.createPart(.leaf);
    try detached.destroyDetached();
    try std.testing.expect(!isMainBodyPart(detached, doc.root));
}

test "parseHpOuter and isValidHpOuterAbnf" {
    const f1 = parseHpOuter("Subject: [...]").?;
    try std.testing.expectEqualStrings("Subject", f1.name);
    try std.testing.expectEqualStrings("[...]", f1.value);
    try std.testing.expect(isValidHpOuterAbnf("Subject: [...]"));

    const f2 = parseHpOuter("  \tX-Test:\t value with spaces ").?;
    try std.testing.expectEqualStrings("X-Test", f2.name);
    try std.testing.expectEqualStrings("value with spaces ", f2.value);
    // ABNF requires literal ": " (single ASCII space after colon)
    try std.testing.expect(!isValidHpOuterAbnf("  \tX-Test:\t value"));

    const f3 = parseHpOuter("Subject: ").?;
    try std.testing.expectEqualStrings("Subject", f3.name);
    try std.testing.expectEqualStrings("", f3.value);
    try std.testing.expect(isValidHpOuterAbnf("Subject: "));

    const f4 = parseHpOuter("Subject:no-space").?;
    try std.testing.expectEqualStrings("Subject", f4.name);
    try std.testing.expectEqualStrings("no-space", f4.value);
    try std.testing.expect(!isValidHpOuterAbnf("Subject:no-space"));

    try std.testing.expect(parseHpOuter("NoColon") == null);
    try std.testing.expect(parseHpOuter(": empty-name") == null);
    try std.testing.expect(parseHpOuter("Bad Name: val") == null);
    try std.testing.expect(!isValidHpOuterAbnf("NoColon"));
    try std.testing.expect(!isValidHpOuterAbnf(": empty-name"));
    try std.testing.expect(!isValidHpOuterAbnf("Bad Name: val"));
    try std.testing.expect(!isValidHpOuterAbnf("Subject: bad\r\nInjected: 1"));
}

test "inspectPayload and headerProtectionState handle RFC 9788 modes and Section 10.2 attacks" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"b1\"; hp=\"cipher\"");
    try doc.root.addHeader("Subject", "Secret Meeting");
    try doc.root.addHeader("From", "Alice <alice@example.com>");
    try doc.root.addHeader("To", "Bob <bob@example.com>");
    try doc.root.addHeader("HP-Outer", "Subject: [...]");
    try doc.root.addHeader("HP-Outer", "From: Alice <alice@example.com>");

    const child = try doc.createPart(.leaf);
    try child.addHeader("Content-Type", "text/plain; hp=\"clear\"");
    try doc.root.insertChild(0, child);

    // Encrypted + valid signature
    const enc_sig: CryptoContext = .{ .is_encrypted = true, .is_sig_valid = true };
    const info = inspectPayload(doc.root, enc_sig);
    try std.testing.expectEqual(types.HpMode.cipher, info.mode);
    try std.testing.expectEqual(@as(?*const doclib.Part, doc.root), info.protected_headers_part);
    try std.testing.expectEqual(@as(?*const doclib.Part, doc.root), info.body_part);
    try std.testing.expect(info.has_hp_outer);

    try std.testing.expectEqual(
        types.HpState.signed_and_encrypted,
        headerProtectionState(doc.root, null, "Subject", "Secret Meeting", enc_sig),
    );
    try std.testing.expectEqual(
        types.HpState.signed_and_encrypted,
        headerProtectionState(doc.root, null, "To", "Bob <bob@example.com>", enc_sig),
    );
    try std.testing.expectEqual(
        types.HpState.signed_only,
        headerProtectionState(doc.root, null, "From", "Alice <alice@example.com>", enc_sig),
    );
    // Obscured outer placeholder "[...]" is not in refprotected
    try std.testing.expectEqual(
        types.HpState.unprotected,
        headerProtectionState(doc.root, null, "Subject", "[...]", enc_sig),
    );
    // HP-Outer itself is not in refprotected
    try std.testing.expectEqual(
        types.HpState.unprotected,
        headerProtectionState(doc.root, null, "HP-Outer", "Subject: [...]", enc_sig),
    );
    // Unprotected outer header not in payload
    try std.testing.expectEqual(
        types.HpState.unprotected,
        headerProtectionState(doc.root, null, "Received", "from mx.example", enc_sig),
    );

    // Encrypted + invalid/no signature
    const enc_nosig: CryptoContext = .{ .is_encrypted = true, .is_sig_valid = false };
    try std.testing.expectEqual(
        types.HpState.encrypted_only,
        headerProtectionState(doc.root, null, "Subject", "Secret Meeting", enc_nosig),
    );
    try std.testing.expectEqual(
        types.HpState.unprotected,
        headerProtectionState(doc.root, null, "From", "Alice <alice@example.com>", enc_nosig),
    );

    // Section 10.2 attack: hp="cipher" WITHOUT actual encrypting layer must never report encrypted!
    const signed_only_ctx: CryptoContext = .{ .is_encrypted = false, .is_sig_valid = true };
    try std.testing.expectEqual(
        types.HpState.signed_only,
        headerProtectionState(doc.root, null, "Subject", "Secret Meeting", signed_only_ctx),
    );

    // Section 10.2 attack: hp="clear" wrapped in transport encryption must not report confidential!
    try doc.root.setHeader("Content-Type", "multipart/mixed; boundary=\"b1\"; hp=\"clear\"");
    const clear_info = inspectPayload(doc.root, enc_sig);
    try std.testing.expectEqual(types.HpMode.clear, clear_info.mode);
    try std.testing.expect(!clear_info.has_hp_outer);
    try std.testing.expectEqual(
        types.HpState.signed_only,
        headerProtectionState(doc.root, null, "Subject", "Secret Meeting", enc_sig),
    );

    // Section 4.1: hp parameter on nested child must be ignored when absent on payload root
    try doc.root.setHeader("Content-Type", "multipart/mixed; boundary=\"b1\"");
    const no_hp_info = inspectPayload(doc.root, enc_sig);
    try std.testing.expectEqual(types.HpMode.none, no_hp_info.mode);
    try std.testing.expectEqual(
        types.HpState.unprotected,
        headerProtectionState(doc.root, null, "Subject", "Secret Meeting", enc_sig),
    );
}

test "inspectPayload and headerProtectionState RFC8551HP 4-criteria fallback" {
    const parser = @import("parser.zig");

    // Outer envelope headers (part A)
    const outer_doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer outer_doc.destroy();
    try outer_doc.root.addHeader("Content-Type", "application/pkcs7-mime; smime-type=enveloped-data");
    try outer_doc.root.addHeader("From", "Alice <alice@example.com>");
    try outer_doc.root.addHeader("Subject", "[...]");

    // Valid RFC8551HP Cryptographic Payload: message/rfc822 wrapping non-crypto child
    const raw_rfc8551 =
        "Content-Type: message/rfc822\r\n" ++
        "\r\n" ++
        "Subject: Confidential Legacy\r\n" ++
        "From: Alice <alice@example.com>\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "Hello\r\n";

    const payload_doc = try parser.parse(raw_rfc8551, .{ .recursive_message = true }, true, std.testing.allocator);
    defer payload_doc.destroy();

    const enc_sig: CryptoContext = .{ .is_encrypted = true, .is_sig_valid = true };
    const info = inspectPayload(payload_doc.root, enc_sig);
    try std.testing.expectEqual(types.HpMode.legacy_rfc8551, info.mode);
    try std.testing.expectEqual(@as(?*const doclib.Part, payload_doc.root.children.items[0]), info.protected_headers_part);
    try std.testing.expectEqual(@as(?*const doclib.Part, payload_doc.root.children.items[0]), info.body_part);

    try std.testing.expectEqual(
        types.HpState.signed_and_encrypted,
        headerProtectionState(payload_doc.root, outer_doc.root, "Subject", "Confidential Legacy", enc_sig),
    );
    try std.testing.expectEqual(
        types.HpState.signed_only,
        headerProtectionState(payload_doc.root, outer_doc.root, "From", "Alice <alice@example.com>", enc_sig),
    );

    // Criterion 4 failure: hp= on immediate child disqualifies RFC8551HP
    const child = payload_doc.root.children.items[0];
    try child.setHeader("Content-Type", "text/plain; hp=\"clear\"");
    try std.testing.expectEqual(types.HpMode.none, inspectPayload(payload_doc.root, enc_sig).mode);

    // Criterion 3 failure: child is a cryptographic layer (multipart/signed or pkcs7-mime)
    try child.setHeader("Content-Type", "application/pkcs7-mime; smime-type=signed-data");
    try std.testing.expectEqual(types.HpMode.none, inspectPayload(payload_doc.root, enc_sig).mode);
}

test "hasLegacyDisplay and stripPlainLegacyDisplay" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "text/plain; charset=\"utf-8\"; hp-legacy-display=\"1\"");
    try std.testing.expect(hasLegacyDisplay(doc.root, true));
    try std.testing.expect(!hasLegacyDisplay(doc.root, false));

    try doc.root.setHeader("Content-Type", "text/html; hp-legacy-display=1");
    try std.testing.expect(hasLegacyDisplay(doc.root, true));

    try doc.root.setHeader("Content-Type", "text/plain; hp-legacy-display=\"2\"");
    try std.testing.expect(!hasLegacyDisplay(doc.root, true));

    try doc.root.setHeader("Content-Type", "application/pdf; hp-legacy-display=\"1\"");
    try std.testing.expect(!hasLegacyDisplay(doc.root, true));

    try std.testing.expectEqualStrings(
        "Real body\r\nLine 2",
        stripPlainLegacyDisplay("Subject: Secret\r\nCc: a@example.com\r\n\r\nReal body\r\nLine 2"),
    );
    try std.testing.expectEqualStrings(
        "Real body\n",
        stripPlainLegacyDisplay("Subject: Secret\n\nReal body\n"),
    );
    try std.testing.expectEqualStrings("Real body", stripPlainLegacyDisplay("\r\nReal body"));
    try std.testing.expectEqualStrings("Real body", stripPlainLegacyDisplay("\nReal body"));
    try std.testing.expectEqualStrings("", stripPlainLegacyDisplay("Subject: No blank line"));
    try std.testing.expectEqualStrings("", stripPlainLegacyDisplay(""));
}

test "composePayload handles clear, encrypted with legacy display, sanitization, and atomic validation" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"mix\"");

    const alt = try doc.createPart(.multipart);
    try alt.addHeader("Content-Type", "multipart/alternative; boundary=\"alt\"");
    try doc.root.insertChild(0, alt);

    const plain = try doc.createPart(.leaf);
    try plain.addHeader("Content-Type", "text/plain; charset=\"utf-8\"");
    try plain.setBodyDecoded("Original body.", .auto);
    try alt.insertChild(0, plain);

    const html = try doc.createPart(.leaf);
    try html.addHeader("Content-Type", "text/html; charset=\"utf-8\"");
    try html.setBodyDecoded("<p>Original HTML.</p>", .auto);
    try alt.insertChild(1, html);

    const attach = try doc.createPart(.leaf);
    try attach.addHeader("Content-Type", "text/plain");
    try attach.addHeader("Content-Disposition", "attachment; filename=\"a.txt\"");
    try attach.setBodyDecoded("Attachment text.", .auto);
    try doc.root.insertChild(1, attach);

    // Upfront validation failure must not mutate payload_root
    try std.testing.expectError(Error.InvalidArgument, composePayload(doc.root, .{
        .is_encrypted = true,
        .orig_headers = &.{
            .{ .name = "Subject", .value = "Hello" },
            .{ .name = "Content-Type", .value = "text/plain" },
        },
    }));
    try std.testing.expect(doc.root.findHeader("Subject", 0) == null);
    try std.testing.expect(headerlib.Header.findParam(
        doc.root.headers.items[doc.root.findHeader("Content-Type", 0).?].value,
        "hp",
    ) == null);

    // Valid encrypted composition with obscured Subject, exposed From, and folded Subject
    try composePayload(doc.root, .{
        .is_encrypted = true,
        .orig_headers = &.{
            .{ .name = "From", .value = "Alice <alice@example.com>" },
            .{ .name = "Subject", .value = "Secret\r\n   Meeting" },
            .{ .name = "Message-ID", .value = "<123@example.com>" },
        },
        .outer_headers = &.{
            .{ .name = "From", .value = "Alice <alice@example.com>" },
            .{ .name = "Subject", .value = "[...]" },
            .{ .name = "Message-ID", .value = "<123@example.com>" },
        },
        .add_plain_legacy_display = true,
    });

    const ctx: CryptoContext = .{ .is_encrypted = true, .is_sig_valid = true };
    const info = inspectPayload(doc.root, ctx);
    try std.testing.expectEqual(types.HpMode.cipher, info.mode);
    try std.testing.expect(info.has_hp_outer);

    try std.testing.expectEqual(
        types.HpState.signed_and_encrypted,
        headerProtectionState(doc.root, null, "Subject", "Secret   Meeting", ctx),
    );
    try std.testing.expectEqual(
        types.HpState.signed_and_encrypted,
        headerProtectionState(doc.root, null, "Subject", "Secret\r\n   Meeting", ctx),
    );
    try std.testing.expectEqual(
        types.HpState.signed_only,
        headerProtectionState(doc.root, null, "From", "Alice <alice@example.com>", ctx),
    );

    // text/plain Main Body Part got single-line sanitized legacy display + hp-legacy-display="1"
    try std.testing.expect(hasLegacyDisplay(plain, true));
    const plain_body = try plain.decodeBodyAlloc(std.testing.allocator);
    defer std.testing.allocator.free(plain_body);
    try std.testing.expectEqualStrings("Subject: Secret Meeting\r\n\r\nOriginal body.", plain_body);
    try std.testing.expectEqualStrings("Original body.", stripPlainLegacyDisplay(plain_body));

    // text/html and attachment were NOT mutated
    try std.testing.expect(!hasLegacyDisplay(html, true));
    const html_body = try html.decodeBodyAlloc(std.testing.allocator);
    defer std.testing.allocator.free(html_body);
    try std.testing.expectEqualStrings("<p>Original HTML.</p>", html_body);

    try std.testing.expect(!hasLegacyDisplay(attach, true));
    const attach_body = try attach.decodeBodyAlloc(std.testing.allocator);
    defer std.testing.allocator.free(attach_body);
    try std.testing.expectEqualStrings("Attachment text.", attach_body);
}

test "composePayload clear mode, single-leaf combined params, base64 body, and verbatim outer skip" {
    // 1. Clear mode on untyped leaf
    {
        const doc = try doclib.Document.create(std.testing.allocator, .leaf);
        defer doc.destroy();
        try doc.root.setBodyDecoded("Clear body", .auto);

        try composePayload(doc.root, .{
            .is_encrypted = false,
            .orig_headers = &.{
                .{ .name = "Subject", .value = "Public" },
            },
            .outer_headers = &.{
                .{ .name = "Subject", .value = "[...]" },
            },
            .add_plain_legacy_display = true,
        });

        const ct_idx = doc.root.findHeader("Content-Type", 0).?;
        try std.testing.expectEqualStrings("text/plain; hp=\"clear\"", doc.root.headers.items[ct_idx].value);
        try std.testing.expect(doc.root.findHeader("HP-Outer", 0) == null);
        try std.testing.expect(!hasLegacyDisplay(doc.root, false));
    }

    // 2. Single base64 leaf payload_root gets both hp-legacy-display="1" and hp="cipher"
    {
        const doc = try doclib.Document.create(std.testing.allocator, .leaf);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "text/plain; charset=\"utf-8\"; hp=\"clear\"");
        try doc.root.setBodyRaw("SGVsbG8=", .base64); // "Hello"

        try composePayload(doc.root, .{
            .is_encrypted = true,
            .orig_headers = &.{
                .{ .name = "Subject", .value = "Private" },
                .{ .name = "From", .value = "Alice <alice@example.com>" },
            },
            .outer_headers = &.{
                .{ .name = "Subject", .value = "[...]" },
                .{ .name = "From", .value = "Alice\r\n <alice@example.com>" },
            },
            .add_plain_legacy_display = true,
        });

        const ctx: CryptoContext = .{ .is_encrypted = true, .is_sig_valid = true };
        const info = inspectPayload(doc.root, ctx);
        try std.testing.expectEqual(types.HpMode.cipher, info.mode);
        try std.testing.expect(hasLegacyDisplay(doc.root, true));

        const decoded = try doc.root.decodeBodyAlloc(std.testing.allocator);
        defer std.testing.allocator.free(decoded);
        try std.testing.expectEqualStrings(
            "Subject: Private\r\nFrom: Alice <alice@example.com>\r\n\r\nHello",
            decoded,
        );
        try std.testing.expectEqualStrings("Hello", stripPlainLegacyDisplay(decoded));

        // Folded outer_header was unfolded cleanly in HP-Outer
        const first_outer = doc.root.findHeader("HP-Outer", 0).?;
        const second_outer = doc.root.findHeader("HP-Outer", first_outer + 1).?;
        try std.testing.expect(isValidHpOuterAbnf(doc.root.headers.items[second_outer].value));
        try std.testing.expectEqualStrings(
            "From: Alice <alice@example.com>",
            doc.root.headers.items[second_outer].value,
        );
    }

    // 3. When all User-Facing headers appear verbatim in outer_headers, no legacy display is added
    {
        const doc = try doclib.Document.create(std.testing.allocator, .leaf);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "text/plain");
        try doc.root.setBodyDecoded("Untouched", .auto);

        try composePayload(doc.root, .{
            .is_encrypted = true,
            .orig_headers = &.{
                .{ .name = "Subject", .value = "Exposed" },
                .{ .name = "Message-ID", .value = "<id@example.com>" },
            },
            .outer_headers = &.{
                .{ .name = "Subject", .value = "Exposed" },
            },
            .add_plain_legacy_display = true,
        });

        try std.testing.expect(!hasLegacyDisplay(doc.root, true));
        const decoded = try doc.root.decodeBodyAlloc(std.testing.allocator);
        defer std.testing.allocator.free(decoded);
        try std.testing.expectEqualStrings("Untouched", decoded);
    }

    // 4. Destroyed payload_root -> Error.InvalidState
    {
        const doc = try doclib.Document.create(std.testing.allocator, .leaf);
        defer doc.destroy();
        doc.root.destroyed = true;
        try std.testing.expectError(Error.InvalidState, composePayload(doc.root, .{
            .is_encrypted = false,
            .orig_headers = &.{},
        }));
    }
}
