//! S/MIME inspection, parameter classification, and exact `multipart/signed`
//! signed-bytes extraction (RFC 1847, RFC 8551, RFC 7114).
//!
//! All inspection and signed-bytes extraction functions are const-safe and
//! never mutate `Document` or `Part`. Zero cryptographic primitives or ASN.1
//! DER parsing live in this module.

const std = @import("std");
const types = @import("types.zig");
const doclib = @import("doc.zig");
const headerslib = @import("headers.zig");
const serializerlib = @import("serializer.zig");

pub const Error = error{
    InvalidArgument,
    InvalidState,
    InvalidSyntax,
    NotSignedPart,
    EncodingViolation,
    UnsupportedEncoding,
    BoundaryCollision,
    OutOfMemory,
    WriteFailed,
};

pub const SmimeInfo = struct {
    kind: types.SmimeKind = .none,
    smime_type: types.SmimeType = .none,
    smime_type_raw: []const u8 = "",
    protocol: []const u8 = "",
    micalg_raw: []const u8 = "",
    filename: []const u8 = "",
    is_legacy_media_type: bool = false,
    detected_by_filename: bool = false,
    signed_part: ?*const doclib.Part = null,
    control_part: ?*const doclib.Part = null,
    payload_part: ?*const doclib.Part = null,
};

pub const MicalgClass = enum {
    modern,
    historical,
    unknown,
};

/// Zero-allocation iterator over comma-separated `micalg` parameter tokens,
/// trimming CFWS/whitespace via `Header.singleToken` and skipping empty or
/// malformed segments.
pub const MicalgIterator = struct {
    inner: std.mem.SplitIterator(u8, .scalar),

    pub fn init(raw: []const u8) MicalgIterator {
        return .{ .inner = std.mem.splitScalar(u8, raw, ',') };
    }

    pub fn next(self: *MicalgIterator) ?[]const u8 {
        while (self.inner.next()) |segment| {
            const tok = headerslib.Header.singleToken(segment) orelse continue;
            if (tok.len == 0) {
                continue;
            }
            return tok;
        }
        return null;
    }
};

/// Maps a `smime-type` parameter value to `types.SmimeType` using exact
/// case-sensitive matching per RFC 7114 / RFC 8551.
pub fn parseSmimeType(val: []const u8) types.SmimeType {
    if (val.len == 0) return .none;
    if (std.mem.eql(u8, val, "enveloped-data")) return .enveloped_data;
    if (std.mem.eql(u8, val, "signed-data")) return .signed_data;
    if (std.mem.eql(u8, val, "certs-only")) return .certs_only;
    if (std.mem.eql(u8, val, "compressed-data")) return .compressed_data;
    if (std.mem.eql(u8, val, "authEnveloped-data")) return .auth_enveloped_data;
    return .unknown;
}

/// Returns true if `val` is a registered S/MIME `smime-type` token (exact case
/// per RFC 7114 / RFC 8551) or a valid `"OID.<digits/dots>"` identifier.
pub fn isValidSmimeTypeValue(val: []const u8) bool {
    const registered = [_][]const u8{
        "enveloped-data",
        "signed-data",
        "certs-only",
        "compressed-data",
        "authEnveloped-data",
        "signed-receipt",
        "CMC-Request",
        "CMC-Response",
        "enveloped-x400",
        "signed-x400",
        "server-generated-key",
    };
    for (registered) |item| {
        if (std.mem.eql(u8, val, item)) {
            return true;
        }
    }
    if (std.mem.startsWith(u8, val, "OID.")) {
        const oid = val["OID.".len..];
        if (oid.len == 0 or oid[0] == '.' or oid[oid.len - 1] == '.') {
            return false;
        }
        var prev_dot = false;
        for (oid) |c| {
            if (c == '.') {
                if (prev_dot) return false;
                prev_dot = true;
            } else if (c >= '0' and c <= '9') {
                prev_dot = false;
            } else {
                return false;
            }
        }
        return true;
    }
    return false;
}

/// Classifies an RFC 1847 / RFC 8551 `micalg` token (case-insensitive).
pub fn classifyMicalg(token: []const u8) MicalgClass {
    const modern = [_][]const u8{
        "sha-224",
        "sha-256",
        "sha-384",
        "sha-512",
        "shake-128",
        "shake-256",
        "shake128",
        "shake256",
        "unknown",
    };
    for (modern) |item| {
        if (std.ascii.eqlIgnoreCase(token, item)) {
            return .modern;
        }
    }
    const historical = [_][]const u8{
        "md5",
        "sha-1",
        "sha1",
        "rsa-md5",
        "rsa-sha1",
    };
    for (historical) |item| {
        if (std.ascii.eqlIgnoreCase(token, item)) {
            return .historical;
        }
    }
    return .unknown;
}

/// Extracts a part's filename from `Content-Disposition` `filename` first,
/// falling back to `Content-Type` `name`, supporting quoted-pair unescaping
/// and RFC 2231 extended/continued parameters. Caller owns the returned slice.
pub fn extractFilenameAlloc(allocator: std.mem.Allocator, part: *const doclib.Part) std.mem.Allocator.Error!?[]u8 {
    if (part.destroyed) {
        return null;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();

    if (part.findHeader("Content-Disposition", 0)) |cd_idx| {
        if (try headerslib.Header.extractParamValue(arena.allocator(), part.headers.items[cd_idx].value, "filename")) |val| {
            if (val.len > 0) {
                return try allocator.dupe(u8, val);
            }
        }
    }
    if (part.findHeader("Content-Type", 0)) |ct_idx| {
        if (try headerslib.Header.extractParamValue(arena.allocator(), part.headers.items[ct_idx].value, "name")) |val| {
            if (val.len > 0) {
                return try allocator.dupe(u8, val);
            }
        }
    }
    return null;
}

fn plainParamSlice(param: headerslib.Header.ParamMatch) []const u8 {
    if (param.quoted and param.has_escaped_chars) {
        return "";
    }
    return param.value;
}

fn findBorrowedFilename(part: *const doclib.Part) []const u8 {
    if (part.findHeader("Content-Disposition", 0)) |cd_idx| {
        if (headerslib.Header.findParam(part.headers.items[cd_idx].value, "filename")) |p| {
            const plain = plainParamSlice(p);
            if (plain.len > 0) return plain;
        }
    }
    if (part.findHeader("Content-Type", 0)) |ct_idx| {
        if (headerslib.Header.findParam(part.headers.items[ct_idx].value, "name")) |p| {
            const plain = plainParamSlice(p);
            if (plain.len > 0) return plain;
        }
    }
    return "";
}

const FilenameFallback = struct {
    kind: types.SmimeKind,
    smime_type: types.SmimeType,
};

fn classifyOctetStreamExtension(fname: []const u8) ?FilenameFallback {
    if (headerslib.Header.hasFileExtensionIgnoreCase(fname, ".p7m")) {
        return .{ .kind = .pkcs7_mime, .smime_type = .none };
    }
    if (headerslib.Header.hasFileExtensionIgnoreCase(fname, ".p7c")) {
        return .{ .kind = .pkcs7_mime, .smime_type = .certs_only };
    }
    if (headerslib.Header.hasFileExtensionIgnoreCase(fname, ".p7z")) {
        return .{ .kind = .pkcs7_mime, .smime_type = .compressed_data };
    }
    if (headerslib.Header.hasFileExtensionIgnoreCase(fname, ".p7s")) {
        return .{ .kind = .pkcs7_signature, .smime_type = .none };
    }
    return null;
}

fn tryDetectByParamFilename(part: *const doclib.Part, raw_header_val: []const u8, param_name: []const u8, info: *SmimeInfo) bool {
    const param = headerslib.Header.findParam(raw_header_val, param_name) orelse return false;
    var stack_buf: [512]u8 = undefined;
    const unescaped = headerslib.Header.unescapeParamBuf(param, &stack_buf) orelse return false;
    const match = classifyOctetStreamExtension(unescaped) orelse return false;
    info.kind = match.kind;
    info.smime_type = match.smime_type;
    info.detected_by_filename = true;
    info.payload_part = part;
    info.filename = plainParamSlice(param);
    return true;
}

/// Const-safe, zero-allocation S/MIME entity classification and metadata
/// inspection. Returns default `SmimeInfo{}` for non-S/MIME or destroyed parts.
pub fn inspectPart(part: *const doclib.Part) SmimeInfo {
    if (part.destroyed) {
        return .{};
    }
    const ct_idx = part.findHeader("Content-Type", 0) orelse return .{};
    const ct_val = part.headers.items[ct_idx].value;

    var info: SmimeInfo = .{};

    if (headerslib.Header.isMultipartSigned(ct_val)) {
        info.kind = .multipart_signed;
        if (headerslib.Header.findParam(ct_val, "protocol")) |proto_param| {
            info.protocol = plainParamSlice(proto_param);
            var proto_buf: [256]u8 = undefined;
            if (headerslib.Header.unescapeParamBuf(proto_param, &proto_buf)) |proto_unescaped| {
                if (headerslib.Header.isLegacyPkcs7Signature(proto_unescaped)) {
                    info.is_legacy_media_type = true;
                }
            }
        }
        if (headerslib.Header.findParam(ct_val, "micalg")) |mic_param| {
            info.micalg_raw = plainParamSlice(mic_param);
        }
        if (part.children.items.len == 2) {
            if (!part.children.items[0].destroyed) {
                info.signed_part = part.children.items[0];
            }
            if (!part.children.items[1].destroyed) {
                info.control_part = part.children.items[1];
            }
        }
        return info;
    }

    if (headerslib.Header.isMultipartEncrypted(ct_val)) {
        info.kind = .multipart_encrypted;
        if (headerslib.Header.findParam(ct_val, "protocol")) |proto_param| {
            info.protocol = plainParamSlice(proto_param);
            var proto_buf: [256]u8 = undefined;
            if (headerslib.Header.unescapeParamBuf(proto_param, &proto_buf)) |proto_unescaped| {
                if (headerslib.Header.isLegacyPkcs7Mime(proto_unescaped)) {
                    info.is_legacy_media_type = true;
                }
            }
        }
        if (part.children.items.len == 2) {
            if (!part.children.items[0].destroyed) {
                info.control_part = part.children.items[0];
            }
            if (!part.children.items[1].destroyed) {
                info.payload_part = part.children.items[1];
            }
        }
        return info;
    }

    if (headerslib.Header.isAnyPkcs7Mime(ct_val)) {
        info.kind = .pkcs7_mime;
        info.is_legacy_media_type = headerslib.Header.isLegacyPkcs7Mime(ct_val);
        info.payload_part = part;
        if (headerslib.Header.findParam(ct_val, "smime-type")) |st_param| {
            info.smime_type_raw = st_param.value;
            var st_buf: [256]u8 = undefined;
            if (headerslib.Header.unescapeParamBuf(st_param, &st_buf)) |st_unescaped| {
                info.smime_type = parseSmimeType(st_unescaped);
            } else {
                info.smime_type = .unknown;
            }
        }
        info.filename = findBorrowedFilename(part);
        return info;
    }

    if (headerslib.Header.isAnyPkcs7Signature(ct_val)) {
        info.kind = .pkcs7_signature;
        info.is_legacy_media_type = headerslib.Header.isLegacyPkcs7Signature(ct_val);
        info.payload_part = part;
        info.filename = findBorrowedFilename(part);
        return info;
    }

    // RFC 8551 Section 3.10 fallback for application/octet-stream with S/MIME extensions.
    if (headerslib.Header.hasMediaType(ct_val, "application", "octet-stream")) {
        if (part.findHeader("Content-Disposition", 0)) |cd_idx| {
            if (tryDetectByParamFilename(part, part.headers.items[cd_idx].value, "filename", &info)) {
                return info;
            }
        }
        _ = tryDetectByParamFilename(part, ct_val, "name", &info);
    }

    return info;
}

/// Zero-copy slice of the exact signed MIME entity bytes (Child 0) of a
/// `multipart/signed` part when Child 0 is clean and retains a valid `raw_span`.
/// Per RFC 1847 Section 2.1 and RFC 2046 Section 5.1.1, excludes the opening
/// `--boundary<EOL>` and the `<EOL>` preceding the separator `--boundary`.
pub fn signedBytesSlice(mp_signed: *const doclib.Part) ?[]const u8 {
    if (mp_signed.destroyed) {
        return null;
    }
    if (mp_signed.kind != .multipart or !mp_signed.isMultipartSigned()) {
        return null;
    }
    if (mp_signed.children.items.len != 2) {
        return null;
    }
    const child0 = mp_signed.children.items[0];
    if (child0.destroyed or child0.dirty or !child0.raw_span.valid) {
        return null;
    }
    return mp_signed.doc.source[child0.raw_span.offset..][0..child0.raw_span.len];
}

/// Writes the exact signed MIME entity bytes (Child 0) of a `multipart/signed`
/// part to `w` according to `mode`:
/// - `.wire`: emits exact untouched `raw_span` bytes if clean, or falls back to
///   lossless `Serializer.writePart` when dirty or newly constructed.
/// - `.canonical_crlf`: serializes Child 0 with `line_ending = .crlf` (keeping
///   `canonicalize = false`), normalizing headers and non-binary text line
///   endings to `\r\n` while preserving header casing/spacing and binary parts.
pub fn writeSignedBytes(mp_signed: *const doclib.Part, mode: types.SignedBytesMode, w: *std.Io.Writer) Error!void {
    if (mp_signed.destroyed) {
        return Error.InvalidState;
    }
    if (mp_signed.kind != .multipart or !mp_signed.isMultipartSigned() or mp_signed.children.items.len != 2) {
        return Error.NotSignedPart;
    }
    const child0 = mp_signed.children.items[0];
    if (child0.destroyed) {
        return Error.InvalidState;
    }
    switch (mode) {
        .wire => {
            if (signedBytesSlice(mp_signed)) |slice| {
                w.writeAll(slice) catch return Error.WriteFailed;
            } else {
                try serializerlib.Serializer.writePart(child0, .{}, false, w);
            }
        },
        .canonical_crlf => {
            try serializerlib.Serializer.writePart(child0, .{ .line_ending = .crlf }, false, w);
        },
    }
}

/// Allocates and returns the exact signed MIME entity bytes (Child 0) of a
/// `multipart/signed` part according to `mode`. Caller owns the returned slice.
pub fn signedBytesAlloc(
    allocator: std.mem.Allocator,
    mp_signed: *const doclib.Part,
    mode: types.SignedBytesMode,
) Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeSignedBytes(mp_signed, mode, &out.writer) catch |e| {
        if (e == error.WriteFailed) {
            return Error.OutOfMemory;
        }
        return e;
    };
    return try out.toOwnedSlice();
}

test "parseSmimeType and isValidSmimeTypeValue enforce exact case and OID syntax" {
    try std.testing.expectEqual(types.SmimeType.none, parseSmimeType(""));
    try std.testing.expectEqual(types.SmimeType.enveloped_data, parseSmimeType("enveloped-data"));
    try std.testing.expectEqual(types.SmimeType.signed_data, parseSmimeType("signed-data"));
    try std.testing.expectEqual(types.SmimeType.certs_only, parseSmimeType("certs-only"));
    try std.testing.expectEqual(types.SmimeType.compressed_data, parseSmimeType("compressed-data"));
    try std.testing.expectEqual(types.SmimeType.auth_enveloped_data, parseSmimeType("authEnveloped-data"));
    try std.testing.expectEqual(types.SmimeType.unknown, parseSmimeType("authenveloped-data"));
    try std.testing.expectEqual(types.SmimeType.unknown, parseSmimeType("Signed-Data"));
    try std.testing.expectEqual(types.SmimeType.unknown, parseSmimeType("custom-type"));

    const valid_types = [_][]const u8{
        "enveloped-data",
        "signed-data",
        "certs-only",
        "compressed-data",
        "authEnveloped-data",
        "signed-receipt",
        "CMC-Request",
        "CMC-Response",
        "enveloped-x400",
        "signed-x400",
        "server-generated-key",
        "OID.1.2.840.113549.1.7.2",
        "OID.0",
    };
    for (valid_types) |t| {
        try std.testing.expect(isValidSmimeTypeValue(t));
    }

    const invalid_types = [_][]const u8{
        "",
        "Signed-Data",
        "authenveloped-data",
        "cmc-request",
        "oid.1.2.3",
        "OID.",
        "OID..1.2",
        "OID.1.2.",
        "OID.1.a.2",
        "unknown-type",
    };
    for (invalid_types) |t| {
        try std.testing.expect(!isValidSmimeTypeValue(t));
    }
}

test "MicalgIterator and classifyMicalg handle lists, CFWS, and classes" {
    try std.testing.expectEqual(MicalgClass.modern, classifyMicalg("sha-256"));
    try std.testing.expectEqual(MicalgClass.modern, classifyMicalg("SHA-512"));
    try std.testing.expectEqual(MicalgClass.modern, classifyMicalg("shake-128"));
    try std.testing.expectEqual(MicalgClass.modern, classifyMicalg("shake256"));
    try std.testing.expectEqual(MicalgClass.modern, classifyMicalg("unknown"));
    try std.testing.expectEqual(MicalgClass.historical, classifyMicalg("md5"));
    try std.testing.expectEqual(MicalgClass.historical, classifyMicalg("SHA-1"));
    try std.testing.expectEqual(MicalgClass.historical, classifyMicalg("sha1"));
    try std.testing.expectEqual(MicalgClass.historical, classifyMicalg("rsa-md5"));
    try std.testing.expectEqual(MicalgClass.historical, classifyMicalg("rsa-sha1"));
    try std.testing.expectEqual(MicalgClass.unknown, classifyMicalg("custom-alg"));

    var it = MicalgIterator.init("sha-256, (comment) md5 , bad token, , custom-alg");
    const t1 = it.next().?;
    try std.testing.expectEqualStrings("sha-256", t1);
    try std.testing.expectEqual(MicalgClass.modern, classifyMicalg(t1));

    const t2 = it.next().?;
    try std.testing.expectEqualStrings("md5", t2);
    try std.testing.expectEqual(MicalgClass.historical, classifyMicalg(t2));

    const t3 = it.next().?;
    try std.testing.expectEqualStrings("custom-alg", t3);
    try std.testing.expectEqual(MicalgClass.unknown, classifyMicalg(t3));

    try std.testing.expect(it.next() == null);

    var empty_it = MicalgIterator.init("");
    try std.testing.expect(empty_it.next() == null);
}

test "inspectPart classifies multipart/signed, multipart/encrypted, pkcs7-mime, pkcs7-signature, legacy, fallback, and destroyed" {
    const parserlib = @import("parser.zig");

    // 1. multipart/signed
    {
        const raw =
            "MIME-Version: 1.0\r\n" ++
            "Content-Type: multipart/signed; boundary=\"sig\"; protocol=\"application/pkcs7-signature\"; micalg=\"sha-256, md5\"\r\n" ++
            "\r\n" ++
            "--sig\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "\r\n" ++
            "hello\r\n" ++
            "--sig\r\n" ++
            "Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n" ++
            "Content-Disposition: attachment; filename=\"smime.p7s\"\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "\r\n" ++
            "AAAA\r\n" ++
            "--sig--\r\n";

        const doc = try parserlib.parse(raw, .{}, true, std.testing.allocator);
        defer doc.destroy();

        const info = inspectPart(doc.root);
        try std.testing.expectEqual(types.SmimeKind.multipart_signed, info.kind);
        try std.testing.expectEqual(types.SmimeType.none, info.smime_type);
        try std.testing.expectEqualStrings("application/pkcs7-signature", info.protocol);
        try std.testing.expectEqualStrings("sha-256, md5", info.micalg_raw);
        try std.testing.expect(!info.is_legacy_media_type);
        try std.testing.expect(!info.detected_by_filename);
        try std.testing.expectEqual(@as(?*const doclib.Part, doc.root.children.items[0]), info.signed_part);
        try std.testing.expectEqual(@as(?*const doclib.Part, doc.root.children.items[1]), info.control_part);
        try std.testing.expect(info.payload_part == null);

        const sig_info = inspectPart(info.control_part.?);
        try std.testing.expectEqual(types.SmimeKind.pkcs7_signature, sig_info.kind);
        try std.testing.expectEqualStrings("smime.p7s", sig_info.filename);
        try std.testing.expectEqual(@as(?*const doclib.Part, doc.root.children.items[1]), sig_info.payload_part);
        try std.testing.expect(!sig_info.is_legacy_media_type);
        try std.testing.expect(!sig_info.detected_by_filename);

        const inner_info = inspectPart(info.signed_part.?);
        try std.testing.expectEqual(types.SmimeKind.none, inner_info.kind);
    }

    // 2. multipart/encrypted
    {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc\"");
        const ctrl = try doc.createPart(.leaf);
        const payload = try doc.createPart(.leaf);
        try doc.root.insertChild(0, ctrl);
        try doc.root.insertChild(1, payload);

        const info = inspectPart(doc.root);
        try std.testing.expectEqual(types.SmimeKind.multipart_encrypted, info.kind);
        try std.testing.expectEqualStrings("application/pgp-encrypted", info.protocol);
        try std.testing.expectEqual(@as(?*const doclib.Part, ctrl), info.control_part);
        try std.testing.expectEqual(@as(?*const doclib.Part, payload), info.payload_part);
        try std.testing.expect(info.signed_part == null);
    }

    // 3. application/pkcs7-mime with all smime-type variants & legacy x-pkcs7-*
    {
        const cases = [_]struct {
            ct: []const u8,
            exp_kind: types.SmimeKind,
            exp_type: types.SmimeType,
            exp_raw: []const u8,
            exp_legacy: bool,
        }{
            .{ .ct = "application/pkcs7-mime; smime-type=enveloped-data", .exp_kind = .pkcs7_mime, .exp_type = .enveloped_data, .exp_raw = "enveloped-data", .exp_legacy = false },
            .{ .ct = "application/pkcs7-mime; smime-type=\"signed-data\"", .exp_kind = .pkcs7_mime, .exp_type = .signed_data, .exp_raw = "signed-data", .exp_legacy = false },
            .{ .ct = "application/pkcs7-mime; smime-type=certs-only", .exp_kind = .pkcs7_mime, .exp_type = .certs_only, .exp_raw = "certs-only", .exp_legacy = false },
            .{ .ct = "application/pkcs7-mime; smime-type=compressed-data", .exp_kind = .pkcs7_mime, .exp_type = .compressed_data, .exp_raw = "compressed-data", .exp_legacy = false },
            .{ .ct = "application/pkcs7-mime; smime-type=authEnveloped-data", .exp_kind = .pkcs7_mime, .exp_type = .auth_enveloped_data, .exp_raw = "authEnveloped-data", .exp_legacy = false },
            .{ .ct = "application/pkcs7-mime; smime-type=authenveloped-data", .exp_kind = .pkcs7_mime, .exp_type = .unknown, .exp_raw = "authenveloped-data", .exp_legacy = false },
            .{ .ct = "application/pkcs7-mime; smime-type=\"\"", .exp_kind = .pkcs7_mime, .exp_type = .none, .exp_raw = "", .exp_legacy = false },
            .{ .ct = "application/pkcs7-mime", .exp_kind = .pkcs7_mime, .exp_type = .none, .exp_raw = "", .exp_legacy = false },
            .{ .ct = "application/x-pkcs7-mime; smime-type=signed-data; name=\"smime.p7m\"", .exp_kind = .pkcs7_mime, .exp_type = .signed_data, .exp_raw = "signed-data", .exp_legacy = true },
            .{ .ct = "application/x-pkcs7-signature; name=\"smime.p7s\"", .exp_kind = .pkcs7_signature, .exp_type = .none, .exp_raw = "", .exp_legacy = true },
        };

        for (cases) |c| {
            const doc = try doclib.Document.create(std.testing.allocator, .leaf);
            defer doc.destroy();
            try doc.root.addHeader("Content-Type", c.ct);
            const info = inspectPart(doc.root);
            try std.testing.expectEqual(c.exp_kind, info.kind);
            try std.testing.expectEqual(c.exp_type, info.smime_type);
            try std.testing.expectEqualStrings(c.exp_raw, info.smime_type_raw);
            try std.testing.expectEqual(c.exp_legacy, info.is_legacy_media_type);
            try std.testing.expectEqual(@as(?*const doclib.Part, doc.root), info.payload_part);
        }
    }

    // 4. Legacy multipart/signed protocol
    {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "multipart/signed; protocol=\"application/x-pkcs7-signature\"; micalg=sha1; boundary=\"b\"");
        const info = inspectPart(doc.root);
        try std.testing.expectEqual(types.SmimeKind.multipart_signed, info.kind);
        try std.testing.expect(info.is_legacy_media_type);
        try std.testing.expectEqualStrings("application/x-pkcs7-signature", info.protocol);
        try std.testing.expectEqualStrings("sha1", info.micalg_raw);
    }

    // 5. application/octet-stream RFC 8551 Section 3.10 fallback
    {
        const fallback_cases = [_]struct {
            cd: ?[]const u8,
            ct: []const u8,
            exp_kind: types.SmimeKind,
            exp_type: types.SmimeType,
            exp_detected: bool,
            exp_fname: []const u8,
        }{
            .{ .cd = "attachment; filename=\"msg.P7M\"", .ct = "application/octet-stream", .exp_kind = .pkcs7_mime, .exp_type = .none, .exp_detected = true, .exp_fname = "msg.P7M" },
            .{ .cd = null, .ct = "application/octet-stream; name=\"certs.p7c\"", .exp_kind = .pkcs7_mime, .exp_type = .certs_only, .exp_detected = true, .exp_fname = "certs.p7c" },
            .{ .cd = "attachment; filename=\"comp.p7z\"", .ct = "application/octet-stream", .exp_kind = .pkcs7_mime, .exp_type = .compressed_data, .exp_detected = true, .exp_fname = "comp.p7z" },
            .{ .cd = "attachment; filename=\"sig.p7s\"", .ct = "application/octet-stream", .exp_kind = .pkcs7_signature, .exp_type = .none, .exp_detected = true, .exp_fname = "sig.p7s" },
            // Fallback from non-S/MIME Content-Disposition filename to Content-Type name
            .{ .cd = "attachment; filename=\"blob.bin\"", .ct = "application/octet-stream; name=\"sig.p7s\"", .exp_kind = .pkcs7_signature, .exp_type = .none, .exp_detected = true, .exp_fname = "sig.p7s" },
            // Non-S/MIME octet-stream
            .{ .cd = "attachment; filename=\"archive.zip\"", .ct = "application/octet-stream", .exp_kind = .none, .exp_type = .none, .exp_detected = false, .exp_fname = "" },
            // RFC 8551 §3.2.1 media-type precedence: text/plain with .p7m filename must NOT classify as S/MIME
            .{ .cd = "attachment; filename=\"fake.p7m\"", .ct = "text/plain", .exp_kind = .none, .exp_type = .none, .exp_detected = false, .exp_fname = "" },
        };

        for (fallback_cases) |c| {
            const doc = try doclib.Document.create(std.testing.allocator, .leaf);
            defer doc.destroy();
            try doc.root.addHeader("Content-Type", c.ct);
            if (c.cd) |cd| {
                try doc.root.addHeader("Content-Disposition", cd);
            }
            const info = inspectPart(doc.root);
            try std.testing.expectEqual(c.exp_kind, info.kind);
            try std.testing.expectEqual(c.exp_type, info.smime_type);
            try std.testing.expectEqual(c.exp_detected, info.detected_by_filename);
            try std.testing.expectEqualStrings(c.exp_fname, info.filename);
        }
    }

    // 6. Destroyed part safety
    {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        const child = try doc.createPart(.leaf);
        try child.addHeader("Content-Type", "application/pkcs7-mime; smime-type=signed-data");
        try doc.root.insertChild(0, child);
        try doc.root.removeChild(0);

        const info = inspectPart(child);
        try std.testing.expectEqual(types.SmimeKind.none, info.kind);
        try std.testing.expect(info.payload_part == null);
    }
}

test "extractFilenameAlloc handles plain, quoted-escaped, RFC 2231, and destroyed parts without leaks" {
    const alloc = std.testing.allocator;

    // 1. Content-Disposition plain filename takes precedence over Content-Type name
    {
        const doc = try doclib.Document.create(alloc, .leaf);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "application/pkcs7-mime; name=\"fallback.p7m\"");
        try doc.root.addHeader("Content-Disposition", "attachment; filename=\"primary.p7m\"");

        const fname = (try extractFilenameAlloc(alloc, doc.root)).?;
        defer alloc.free(fname);
        try std.testing.expectEqualStrings("primary.p7m", fname);
    }

    // 2. Quoted-escaped filename
    {
        const doc = try doclib.Document.create(alloc, .leaf);
        defer doc.destroy();
        try doc.root.addHeader("Content-Disposition", "attachment; filename=\"my\\\"file\\\\.p7m\"");

        const fname = (try extractFilenameAlloc(alloc, doc.root)).?;
        defer alloc.free(fname);
        try std.testing.expectEqualStrings("my\"file\\.p7m", fname);
    }

    // 3. RFC 2231 single extended filename*=
    {
        const doc = try doclib.Document.create(alloc, .leaf);
        defer doc.destroy();
        try doc.root.addHeader("Content-Disposition", "attachment; filename*=utf-8''smime%20doc.p7m");

        const fname = (try extractFilenameAlloc(alloc, doc.root)).?;
        defer alloc.free(fname);
        try std.testing.expectEqualStrings("smime doc.p7m", fname);
    }

    // 4. RFC 2231 continuation filename*0* + filename*1
    {
        const doc = try doclib.Document.create(alloc, .leaf);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "application/octet-stream; name*0*=utf-8''part%20; name*1=one.p7s");

        const fname = (try extractFilenameAlloc(alloc, doc.root)).?;
        defer alloc.free(fname);
        try std.testing.expectEqualStrings("part one.p7s", fname);
    }

    // 5. Missing filename & destroyed part
    {
        const doc = try doclib.Document.create(alloc, .multipart);
        defer doc.destroy();
        const child = try doc.createPart(.leaf);
        try doc.root.insertChild(0, child);
        try std.testing.expect((try extractFilenameAlloc(alloc, child)) == null);

        try doc.root.removeChild(0);
        try std.testing.expect((try extractFilenameAlloc(alloc, child)) == null);
    }
}

test "signedBytes exact boundary CRLF exclusion and empty-header Child 0" {
    const parserlib = @import("parser.zig");

    // Case A: Child 0 with NO trailing CRLF before separator boundary
    {
        const signed_entity = "Content-Type: text/plain\r\n\r\nHello world";
        const raw =
            "MIME-Version: 1.0\r\n" ++
            "Content-Type: multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256\r\n" ++
            "\r\n" ++
            "--b1\r\n" ++
            signed_entity ++
            "\r\n--b1\r\n" ++
            "Content-Type: application/pkcs7-signature\r\n\r\nSIG\r\n" ++
            "--b1--\r\n";

        const doc = try parserlib.parse(raw, .{}, true, std.testing.allocator);
        defer doc.destroy();

        try std.testing.expectEqualStrings(signed_entity, signedBytesSlice(doc.root).?);

        const wire_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .wire);
        defer std.testing.allocator.free(wire_bytes);
        try std.testing.expectEqualStrings(signed_entity, wire_bytes);

        const canon_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .canonical_crlf);
        defer std.testing.allocator.free(canon_bytes);
        try std.testing.expectEqualStrings(signed_entity, canon_bytes);
    }

    // Case B: Child 0 WITH an explicit trailing CRLF belonging to Child 0 body
    {
        const signed_entity = "Content-Type: text/plain\r\n\r\nHello world\r\n";
        const raw =
            "MIME-Version: 1.0\r\n" ++
            "Content-Type: multipart/signed; boundary=\"b2\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256\r\n" ++
            "\r\n" ++
            "--b2\r\n" ++
            signed_entity ++
            "\r\n--b2\r\n" ++
            "Content-Type: application/pkcs7-signature\r\n\r\nSIG\r\n" ++
            "--b2--\r\n";

        const doc = try parserlib.parse(raw, .{}, true, std.testing.allocator);
        defer doc.destroy();

        try std.testing.expectEqualStrings(signed_entity, signedBytesSlice(doc.root).?);
        const canon_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .canonical_crlf);
        defer std.testing.allocator.free(canon_bytes);
        try std.testing.expectEqualStrings(signed_entity, canon_bytes);
    }

    // Case C: Empty-header Child 0 (`\r\nbody` after `--b3\r\n`)
    {
        const signed_entity = "\r\nbody only";
        const raw =
            "MIME-Version: 1.0\r\n" ++
            "Content-Type: multipart/signed; boundary=\"b3\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256\r\n" ++
            "\r\n" ++
            "--b3\r\n" ++
            signed_entity ++
            "\r\n--b3\r\n" ++
            "Content-Type: application/pkcs7-signature\r\n\r\nSIG\r\n" ++
            "--b3--\r\n";

        const doc = try parserlib.parse(raw, .{}, true, std.testing.allocator);
        defer doc.destroy();

        try std.testing.expectEqualStrings(signed_entity, signedBytesSlice(doc.root).?);
        const canon_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .canonical_crlf);
        defer std.testing.allocator.free(canon_bytes);
        try std.testing.expectEqualStrings(signed_entity, canon_bytes);
    }
}

test "signedBytes preserves unusual header casing/spacing in .wire and .canonical_crlf" {
    const parserlib = @import("parser.zig");

    const signed_entity =
        "cOnTeNt-TyPe: text/plain;   charset=\"utf-8\"\r\n" ++
        "X-Custom-Header: value1;\r\n" ++
        "\t  folded-param=2\r\n" ++
        "\r\n" ++
        "Body text\r\n";
    const raw =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/signed; boundary=\"b_case\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256\r\n" ++
        "\r\n" ++
        "--b_case\r\n" ++
        signed_entity ++
        "\r\n--b_case\r\n" ++
        "Content-Type: application/pkcs7-signature\r\n\r\nSIG\r\n" ++
        "--b_case--\r\n";

    const doc = try parserlib.parse(raw, .{}, true, std.testing.allocator);
    defer doc.destroy();

    const wire_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .wire);
    defer std.testing.allocator.free(wire_bytes);
    try std.testing.expectEqualStrings(signed_entity, wire_bytes);

    const canon_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .canonical_crlf);
    defer std.testing.allocator.free(canon_bytes);
    try std.testing.expectEqualStrings(signed_entity, canon_bytes);
}

test "signedBytes .wire preserves LF while .canonical_crlf normalizes text and leaves binary untouched" {
    const parserlib = @import("parser.zig");

    const lf_child0 =
        "Content-Type: multipart/mixed; boundary=\"inner\"\n" ++
        "\n" ++
        "--inner\n" ++
        "Content-Type: text/plain; charset=utf-8\n" ++
        "\n" ++
        "Line 1\n" ++
        "Line 2\n" ++
        "--inner\n" ++
        "Content-Type: application/octet-stream\n" ++
        "Content-Transfer-Encoding: binary\n" ++
        "\n" ++
        "\x01\n\x02\n\x03" ++
        "\n--inner--\n";

    const expected_crlf_child0 =
        "Content-Type: multipart/mixed; boundary=\"inner\"\r\n" ++
        "\r\n" ++
        "--inner\r\n" ++
        "Content-Type: text/plain; charset=utf-8\r\n" ++
        "\r\n" ++
        "Line 1\r\n" ++
        "Line 2\r\n" ++
        "--inner\r\n" ++
        "Content-Type: application/octet-stream\r\n" ++
        "Content-Transfer-Encoding: binary\r\n" ++
        "\r\n" ++
        "\x01\n\x02\n\x03" ++
        "\r\n--inner--\r\n";

    const raw =
        "MIME-Version: 1.0\n" ++
        "Content-Type: multipart/signed; boundary=\"outer\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256\n" ++
        "\n" ++
        "--outer\n" ++
        lf_child0 ++
        "\n--outer\n" ++
        "Content-Type: application/pkcs7-signature\n\nSIG\n" ++
        "--outer--\n";

    const doc = try parserlib.parse(raw, .{ .allow_bare_lf = true }, true, std.testing.allocator);
    defer doc.destroy();

    try std.testing.expectEqualStrings(lf_child0, signedBytesSlice(doc.root).?);

    const wire_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .wire);
    defer std.testing.allocator.free(wire_bytes);
    try std.testing.expectEqualStrings(lf_child0, wire_bytes);

    const canon_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .canonical_crlf);
    defer std.testing.allocator.free(canon_bytes);
    try std.testing.expectEqualStrings(expected_crlf_child0, canon_bytes);
}

test "signedBytes dirty Child 0 fallback and error handling" {
    const parserlib = @import("parser.zig");

    // Dirty Child 0 fallback after setBodyDecoded and header edit
    {
        const raw =
            "MIME-Version: 1.0\r\n" ++
            "Content-Type: multipart/signed; boundary=\"b\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256\r\n" ++
            "\r\n" ++
            "--b\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "\r\n" ++
            "original\r\n" ++
            "--b\r\n" ++
            "Content-Type: application/pkcs7-signature\r\n\r\nSIG\r\n" ++
            "--b--\r\n";

        const doc = try parserlib.parse(raw, .{}, true, std.testing.allocator);
        defer doc.destroy();

        try std.testing.expect(signedBytesSlice(doc.root) != null);

        const child0 = doc.root.children.items[0];
        try child0.setHeader("X-Edited", "yes");
        try child0.setBodyDecoded("updated\r\nline", .seven_bit);

        try std.testing.expect(signedBytesSlice(doc.root) == null);

        const wire_bytes = try signedBytesAlloc(std.testing.allocator, doc.root, .wire);
        defer std.testing.allocator.free(wire_bytes);
        try std.testing.expectEqualStrings(
            "Content-Type: text/plain\r\nX-Edited: yes\r\nContent-Transfer-Encoding: 7bit\r\n\r\nupdated\r\nline",
            wire_bytes,
        );
    }

    // Non-signed multipart/mixed -> Error.NotSignedPart
    {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"m\"");
        try doc.root.insertChild(0, try doc.createPart(.leaf));
        try doc.root.insertChild(1, try doc.createPart(.leaf));

        try std.testing.expect(signedBytesSlice(doc.root) == null);
        try std.testing.expectError(Error.NotSignedPart, signedBytesAlloc(std.testing.allocator, doc.root, .wire));
    }

    // 1-child multipart/signed -> Error.NotSignedPart
    {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        try doc.root.addHeader("Content-Type", "multipart/signed; boundary=\"s\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256");
        try doc.root.insertChild(0, try doc.createPart(.leaf));

        try std.testing.expect(signedBytesSlice(doc.root) == null);
        try std.testing.expectError(Error.NotSignedPart, signedBytesAlloc(std.testing.allocator, doc.root, .wire));
    }

    // Destroyed part -> Error.InvalidState
    {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        const mp = try doc.createPart(.multipart);
        try mp.addHeader("Content-Type", "multipart/signed; boundary=\"s\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256");
        try mp.insertChild(0, try doc.createPart(.leaf));
        try mp.insertChild(1, try doc.createPart(.leaf));
        try doc.root.insertChild(0, mp);
        try doc.root.removeChild(0);

        try std.testing.expect(signedBytesSlice(mp) == null);
        try std.testing.expectError(Error.InvalidState, signedBytesAlloc(std.testing.allocator, mp, .wire));
    }
}
