//! Demonstrates a complete zero-crypto S/MIME (RFC 1847 / RFC 8551) and
//! Header Protection (RFC 9788) send + receive workflow using libpanto's
//! Native Zig API.
//!
//! Build and run with:
//!   zig build examples && ./zig-out/bin/example-smime_workflow_zig

const std = @import("std");
const panto = @import("libpanto");

const mock_sig_prefix = "MOCK-SHA256-SIG:";
const mock_cms_env_prefix = "MOCK-CMS-ENVELOPED:";

fn mockSign(alloc: std.mem.Allocator, signed_bytes: []const u8) ![]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(signed_bytes, &digest, .{});

    const sig = try alloc.alloc(u8, mock_sig_prefix.len + digest.len);
    @memcpy(sig[0..mock_sig_prefix.len], mock_sig_prefix);
    @memcpy(sig[mock_sig_prefix.len..], &digest);
    return sig;
}

fn mockVerify(signed_bytes: []const u8, sig_der: []const u8) bool {
    if (sig_der.len != mock_sig_prefix.len + 32) return false;
    if (!std.mem.startsWith(u8, sig_der, mock_sig_prefix)) return false;

    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(signed_bytes, &expected, .{});
    return std.mem.eql(u8, sig_der[mock_sig_prefix.len..], &expected);
}

fn mockEncryptCms(alloc: std.mem.Allocator, inner_mime: []const u8) ![]u8 {
    const out = try alloc.alloc(u8, mock_cms_env_prefix.len + inner_mime.len);
    @memcpy(out[0..mock_cms_env_prefix.len], mock_cms_env_prefix);
    @memcpy(out[mock_cms_env_prefix.len..], inner_mime);
    return out;
}

const UnwrapResult = struct {
    was_encrypted: bool = false,
    sig_valid: bool = false,
    inner_mime: ?[]const u8 = null,
};

fn mockUnwrapCms(cms_der: []const u8) UnwrapResult {
    if (std.mem.startsWith(u8, cms_der, mock_cms_env_prefix)) {
        return .{
            .was_encrypted = true,
            .inner_mime = cms_der[mock_cms_env_prefix.len..],
        };
    }
    return .{};
}

fn composeSignedAndEncrypted(alloc: std.mem.Allocator, plain_body_utf8: []const u8) ![]u8 {
    // 1. Build inner MIME payload with RFC 9788 Header Protection.
    const inner_doc = try panto.Document.create(alloc, .leaf);
    defer inner_doc.deinit();

    const payload = try inner_doc.createPart(.leaf);
    try payload.addHeader("Content-Type", "text/plain; charset=\"utf-8\"");
    try payload.setBodyDecoded(plain_body_utf8, .eight_bit);

    try panto.hp.composePayload(payload, .{
        .is_encrypted = true,
        .orig_headers = &.{
            .{ .name = "Subject", .value = "Q4 Board Forecast" },
            .{ .name = "From", .value = "Alice <alice@example.com>" },
        },
        .outer_headers = &.{
            .{ .name = "From", .value = "Alice <alice@example.com>" },
            .{ .name = "Subject", .value = "[...]" },
        },
        .add_plain_legacy_display = true,
    });

    // 2. Prepare for signing per RFC 8551 Section 3.1, serialize, and sign.
    try panto.smime.prepareForSigning(payload, .{});

    var sign_aw: std.Io.Writer.Allocating = .init(alloc);
    defer sign_aw.deinit();
    try panto.smime.serializeForSigning(payload, &sign_aw.writer);

    const sig_der = try mockSign(alloc, sign_aw.written());
    defer alloc.free(sig_der);

    // 3. Wrap into multipart/signed without mutating `payload`.
    const mp_signed = try panto.smime.wrapMultipartSigned(inner_doc, payload, sig_der, .{
        .micalg = "sha-256",
    });
    const old_inner_root = try inner_doc.setRoot(mp_signed);
    try old_inner_root.destroyDetached();

    const signed_wire = try inner_doc.toOwnedSlice(alloc, .{});
    defer alloc.free(signed_wire);

    // 4. Encrypt externally and wrap in application/pkcs7-mime + outer headers.
    const cms_der = try mockEncryptCms(alloc, signed_wire);
    defer alloc.free(cms_der);

    const outer_doc = try panto.Document.create(alloc, .leaf);
    defer outer_doc.deinit();

    const p7m = try panto.smime.wrapPkcs7Mime(outer_doc, cms_der, .{
        .smime_type = .enveloped_data,
    });
    const old_outer_root = try outer_doc.setRoot(p7m);
    try old_outer_root.destroyDetached();

    try p7m.addHeader("MIME-Version", "1.0");
    try p7m.addHeader("From", "Alice <alice@example.com>");
    try p7m.addHeader("To", "Bob <bob@example.org>");
    try p7m.addHeader("Subject", "[...]");

    const val = outer_doc.validate(null, null);
    if (val.err != null) return error.InvalidComposedMessage;

    return try outer_doc.toOwnedSlice(alloc, .{});
}

const ReceiveSummary = struct {
    crypto: panto.HpCryptoContext,
    subject_state: panto.HpState,
    from_state: panto.HpState,
    body: []u8,
};

fn receiveUnknownMessage(alloc: std.mem.Allocator, raw_email: []const u8, label: []const u8) !ReceiveSummary {
    const outer_doc = try panto.parse(alloc, raw_email, .{
        .mode = .lenient,
        .allow_bare_lf = true,
        .recursive_message = true,
    });
    defer outer_doc.deinit();

    // Keep outer_doc (and intermediate decrypted docs) alive until Header
    // Protection finishes because SmimeInfo/HpInfo borrow slices from their docs.
    var extra_docs: std.ArrayList(*panto.Document) = .empty;
    defer {
        for (extra_docs.items) |d| d.deinit();
        extra_docs.deinit(alloc);
    }

    var cur_part: *const panto.Part = outer_doc.root;
    var crypto: panto.HpCryptoContext = .{};

    var depth: usize = 0;
    while (depth < 8) : (depth += 1) {
        const info = panto.smime.inspectPart(cur_part);
        switch (info.kind) {
            .none, .pkcs7_signature => break,

            .multipart_signed => {
                const signed_bytes = try panto.smime.signedBytesAlloc(alloc, cur_part, .canonical_crlf);
                defer alloc.free(signed_bytes);

                const sig_der = try info.control_part.?.decodeBodyAlloc(alloc);
                defer alloc.free(sig_der);

                if (mockVerify(signed_bytes, sig_der)) {
                    crypto.is_sig_valid = true;
                }
                cur_part = info.signed_part.?;
            },

            .pkcs7_mime => {
                const cms_der = try info.payload_part.?.decodeBodyAlloc(alloc);
                defer alloc.free(cms_der);

                const unwrapped = mockUnwrapCms(cms_der);
                if (unwrapped.was_encrypted) crypto.is_encrypted = true;
                if (unwrapped.sig_valid) crypto.is_sig_valid = true;

                const inner_bytes = unwrapped.inner_mime orelse break;
                const next_doc = try panto.parse(alloc, inner_bytes, .{
                    .mode = .lenient,
                    .allow_bare_lf = true,
                    .recursive_message = true,
                });
                try extra_docs.append(alloc, next_doc);
                cur_part = next_doc.root;
            },

            .multipart_encrypted => {
                // Decode control_part & payload_part, decrypt externally, re-parse.
                crypto.is_encrypted = true;
                break;
            },
        }
    }

    const hp_info = panto.hp.inspectPayload(cur_part, crypto);
    const hdr_part = hp_info.protected_headers_part orelse outer_doc.root;

    const subject_state: panto.HpState = if (hdr_part.findHeader("Subject", 0)) |idx|
        panto.hp.headerProtectionState(cur_part, outer_doc.root, "Subject", hdr_part.headers.items[idx].value, crypto)
    else
        .unprotected;

    const from_state: panto.HpState = if (hdr_part.findHeader("From", 0)) |idx|
        panto.hp.headerProtectionState(cur_part, outer_doc.root, "From", hdr_part.headers.items[idx].value, crypto)
    else
        .unprotected;

    const body_part = hp_info.body_part orelse cur_part;
    const body = if (body_part.kind == .leaf) blk: {
        const decoded = try body_part.decodeBodyAlloc(alloc);
        defer alloc.free(decoded);
        const visible = if (panto.hp.hasLegacyDisplay(body_part, crypto.is_encrypted))
            panto.hp.stripPlainLegacyDisplay(decoded)
        else
            decoded;
        break :blk try alloc.dupe(u8, visible);
    } else try alloc.dupe(u8, "");

    std.debug.print(
        "[{s}] encrypted={any} sig_valid={any} subject_hp={s} from_hp={s} body=\"{s}\"\n",
        .{ label, crypto.is_encrypted, crypto.is_sig_valid, @tagName(subject_state), @tagName(from_state), body },
    );

    return .{
        .crypto = crypto,
        .subject_state = subject_state,
        .from_state = from_state,
        .body = body,
    };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer std.debug.assert(gpa.deinit() == .ok);
    const alloc = gpa.allocator();

    // 1. Signed + encrypted RFC 9788 message with trailing-space & "From " hazards
    const protected_wire = try composeSignedAndEncrypted(alloc, "Hello S/MIME caf\xc3\xa9!\nFrom trailing ");
    defer alloc.free(protected_wire);

    const s1 = try receiveUnknownMessage(alloc, protected_wire, "signed+encrypted+HP");
    defer alloc.free(s1.body);
    if (!s1.crypto.is_encrypted or !s1.crypto.is_sig_valid) return error.UnexpectedCryptoState;
    if (s1.subject_state != .signed_and_encrypted or s1.from_state != .signed_only) return error.UnexpectedHpState;
    if (!std.mem.eql(u8, s1.body, "Hello S/MIME caf\xc3\xa9!\r\nFrom trailing ")) return error.UnexpectedBody;

    // 2. Plain non-S/MIME email passes through the same receiver cleanly
    const plain_raw =
        "MIME-Version: 1.0\r\n" ++
        "From: alice@example.com\r\n" ++
        "Subject: Unprotected Hello\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "Plaintext body.";
    const s2 = try receiveUnknownMessage(alloc, plain_raw, "plain-email");
    defer alloc.free(s2.body);
    if (s2.crypto.is_encrypted or s2.crypto.is_sig_valid) return error.UnexpectedCryptoState;
    if (s2.subject_state != .unprotected or s2.from_state != .unprotected) return error.UnexpectedHpState;
    if (!std.mem.eql(u8, s2.body, "Plaintext body.")) return error.UnexpectedBody;
}
