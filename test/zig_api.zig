const std = @import("std");
const panto = @import("libpanto");

test "Zig API: version metadata is exposed" {
    try std.testing.expect(panto.version_string.len > 0);
    _ = panto.version_major;
    _ = panto.version_minor;
    _ = panto.version_patch;
}

test "Zig API: lossless parse, surgical edit, validate, and serialize" {
    const alloc = std.testing.allocator;
    const raw =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/mixed; boundary=\"b1\"\r\n" ++
        "\r\n" ++
        "--b1\r\n" ++
        "x-keep:   spacing\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "hello world\r\n" ++
        "--b1\r\n" ++
        "Content-Type: application/octet-stream\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "Zm9vYmFy\r\n" ++
        "--b1--";

    const doc = try panto.parse(alloc, raw, .{ .mode = .strict });
    defer doc.deinit();

    try std.testing.expectEqual(panto.PartKind.multipart, doc.root.kind);
    try std.testing.expectEqual(@as(usize, 2), doc.root.children.items.len);

    // Lossless round-trip
    const unchanged = try doc.toOwnedSlice(alloc, .{});
    defer alloc.free(unchanged);
    try std.testing.expectEqualStrings(raw, unchanged);

    // Decode base64 attachment body
    const att = doc.root.children.items[1];
    try std.testing.expectEqual(panto.CTE.base64, att.cte());
    const decoded = try att.decodeBodyAlloc(alloc);
    defer alloc.free(decoded);
    try std.testing.expectEqualStrings("foobar", decoded);

    // Validate clean document
    const val = doc.validate(null, null);
    try std.testing.expect(val.err == null);

    // Surgical edit on second part preserves first part's unusual spacing verbatim
    try att.setBodyDecoded("updated payload", .auto);
    const edited = try doc.toOwnedSlice(alloc, .{});
    defer alloc.free(edited);
    try std.testing.expect(std.mem.indexOf(u8, edited, "x-keep:   spacing\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, edited, "updated payload") != null);
}

test "Zig API: build document from scratch, stream to std.Io.Writer, and validate diagnostics" {
    const alloc = std.testing.allocator;

    const doc = try panto.Document.create(alloc, .leaf);
    defer doc.deinit();

    try doc.root.addHeader("Content-Type", "text/plain; charset=utf-8");
    try doc.root.setBodyDecoded("caf\xc3\xa9", .quoted_printable);

    // Missing MIME-Version produces a warning diagnostic via Zig callback, but no error
    const Collector = struct {
        saw_missing_mime_version: bool = false,
        fn onDiag(ctx: ?*anyopaque, diag: panto.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .missing_mime_version and diag.severity == .warning) {
                self.saw_missing_mime_version = true;
            }
            return true;
        }
    };
    var col: Collector = .{};
    const res = panto.validate(doc, &Collector.onDiag, &col);
    try std.testing.expect(res.err == null);
    try std.testing.expect(col.saw_missing_mime_version);

    // Stream directly into any std.Io.Writer
    var aw: std.Io.Writer.Allocating = .init(alloc);
    defer aw.deinit();
    try doc.write(.{ .ensure_mime_version = true }, &aw.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=utf-8\r\n" ++
            "Content-Transfer-Encoding: quoted-printable\r\n" ++
            "MIME-Version: 1.0\r\n" ++
            "\r\n" ++
            "caf=C3=A9",
        aw.written(),
    );
}

test "Zig API: parseBorrowed, parseWithDetail, and cte helpers" {
    const alloc = std.testing.allocator;

    const ok_msg = "Subject: Hi\r\n\r\nbody";
    const borrowed = try panto.parseBorrowed(alloc, ok_msg, .{ .mode = .strict });
    defer borrowed.deinit();
    try std.testing.expectEqualStrings("body", borrowed.root.bodyRaw());

    var detail: panto.ParseErrorDetail = undefined;
    try std.testing.expectError(
        panto.ParseError.InvalidSyntax,
        panto.parseWithDetail(alloc, "Subject: hi\n\nbody", .{ .mode = .strict }, true, &detail),
    );
    try std.testing.expect(detail.message.len > 0);

    var enc: std.Io.Writer.Allocating = .init(alloc);
    defer enc.deinit();
    try panto.cte.encode(.base64, "hello", &enc.writer);
    try std.testing.expectEqualStrings("aGVsbG8=", enc.written());

    var dec: std.Io.Writer.Allocating = .init(alloc);
    defer dec.deinit();
    try panto.cte.decode(.base64, enc.written(), &dec.writer);
    try std.testing.expectEqualStrings("hello", dec.written());
}

test "Zig API: S/MIME prepare, serialize-for-signing, wrap multipart/signed, outer edit, validate, and extract signed bytes" {
    const alloc = std.testing.allocator;

    const doc = try panto.Document.create(alloc, .leaf);
    defer doc.deinit();

    const signed_part = try doc.createPart(.leaf);
    try signed_part.addHeader("Content-Type", "text/plain; charset=utf-8");
    try signed_part.setBodyDecoded("From Alice\nHello world   \nLine two", .seven_bit);

    try panto.smime.prepareForSigning(signed_part, .{});

    var sign_aw: std.Io.Writer.Allocating = .init(alloc);
    defer sign_aw.deinit();
    try panto.smime.serializeForSigning(signed_part, &sign_aw.writer);
    const signed_bytes = sign_aw.written();

    const fake_sig_der = "FAKE-CMS-DER-SIGNATURE";
    const mp_signed = try panto.smime.wrapMultipartSigned(doc, signed_part, fake_sig_der, .{
        .micalg = "sha-256",
    });
    const old_root = try doc.setRoot(mp_signed);
    try old_root.destroyDetached();

    // Add outer RFC 5322 / MIME headers after wrapping without touching signed child
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("From", "alice@example.com");
    try doc.root.addHeader("To", "bob@example.com");
    try doc.root.addHeader("Subject", "Signed Message");

    const wire_msg = try doc.toOwnedSlice(alloc, .{});
    defer alloc.free(wire_msg);

    const parsed = try panto.parse(alloc, wire_msg, .{ .mode = .strict });
    defer parsed.deinit();

    const DiagCounter = struct {
        count: usize = 0,
        fn onDiag(ctx: ?*anyopaque, _: panto.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.count += 1;
            return true;
        }
    };
    var diags: DiagCounter = .{};
    const val = panto.validate(parsed, &DiagCounter.onDiag, &diags);
    try std.testing.expect(val.err == null);
    try std.testing.expectEqual(@as(usize, 0), diags.count);

    const info = panto.smime.inspectPart(parsed.root);
    try std.testing.expectEqual(panto.SmimeKind.multipart_signed, info.kind);
    try std.testing.expectEqualStrings("application/pkcs7-signature", info.protocol);
    try std.testing.expectEqualStrings("sha-256", info.micalg_raw);
    try std.testing.expect(!info.is_legacy_media_type);
    try std.testing.expect(info.signed_part != null);
    try std.testing.expect(info.control_part != null);

    const sig_decoded = try info.control_part.?.decodeBodyAlloc(alloc);
    defer alloc.free(sig_decoded);
    try std.testing.expectEqualStrings(fake_sig_der, sig_decoded);

    var extracted: std.Io.Writer.Allocating = .init(alloc);
    defer extracted.deinit();
    try panto.smime.writeSignedBytes(parsed.root, .wire, &extracted.writer);
    try std.testing.expectEqualStrings(signed_bytes, extracted.written());

    const slice = panto.smime.signedBytesSlice(parsed.root) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(signed_bytes, slice);
}

test "Zig API: opaque pkcs7-mime authEnveloped-data, certs-only, and compressed-data round-trip" {
    const alloc = std.testing.allocator;

    const cases = [_]struct {
        smime_type: panto.SmimeType,
        raw_type: []const u8,
        expected_filename: []const u8,
        payload: []const u8,
    }{
        .{
            .smime_type = .auth_enveloped_data,
            .raw_type = "authEnveloped-data",
            .expected_filename = "smime.p7m",
            .payload = "\x30\x80\x06\x09auth-enveloped-bytes",
        },
        .{
            .smime_type = .certs_only,
            .raw_type = "certs-only",
            .expected_filename = "smime.p7c",
            .payload = "\x30\x82\x01\x00certs-only-der",
        },
        .{
            .smime_type = .compressed_data,
            .raw_type = "compressed-data",
            .expected_filename = "smime.p7z",
            .payload = "\x30\x80\x06\x0bcompressed-der",
        },
    };

    for (cases) |tc| {
        const doc = try panto.Document.create(alloc, .leaf);
        defer doc.deinit();

        const p7m = try panto.smime.wrapPkcs7Mime(doc, tc.payload, .{ .smime_type = tc.smime_type });
        const old_root = try doc.setRoot(p7m);
        try old_root.destroyDetached();
        try doc.root.addHeader("MIME-Version", "1.0");

        const wire = try doc.toOwnedSlice(alloc, .{});
        defer alloc.free(wire);

        const parsed = try panto.parse(alloc, wire, .{ .mode = .strict });
        defer parsed.deinit();

        const val = parsed.validate(null, null);
        try std.testing.expect(val.err == null);

        const info = panto.smime.inspectPart(parsed.root);
        try std.testing.expectEqual(panto.SmimeKind.pkcs7_mime, info.kind);
        try std.testing.expectEqual(tc.smime_type, info.smime_type);
        try std.testing.expectEqualStrings(tc.raw_type, info.smime_type_raw);
        try std.testing.expectEqualStrings(tc.expected_filename, info.filename);
        try std.testing.expect(!info.is_legacy_media_type);
        try std.testing.expect(info.payload_part == parsed.root);

        const fname = (try panto.smime.extractFilenameAlloc(alloc, parsed.root)) orelse return error.TestUnexpectedResult;
        defer alloc.free(fname);
        try std.testing.expectEqualStrings(tc.expected_filename, fname);

        const decoded = try parsed.root.decodeBodyAlloc(alloc);
        defer alloc.free(decoded);
        try std.testing.expectEqualStrings(tc.payload, decoded);
    }
}

test "Zig API: RFC 9788 header protection compose, inspect, state, and legacy display stripping" {
    const alloc = std.testing.allocator;

    // 1. Compose RFC 9788 encrypted payload with obscured Subject, exposed From, and legacy display
    const payload_doc = try panto.Document.create(alloc, .leaf);
    defer payload_doc.deinit();
    try payload_doc.root.addHeader("Content-Type", "text/plain; charset=utf-8");
    try payload_doc.root.setBodyDecoded("Secret message body.", .auto);

    try panto.hp.composePayload(payload_doc.root, .{
        .is_encrypted = true,
        .orig_headers = &.{
            .{ .name = "Subject", .value = "Confidential Plan" },
            .{ .name = "From", .value = "alice@example.com" },
        },
        .outer_headers = &.{
            .{ .name = "From", .value = "alice@example.com" },
        },
        .add_plain_legacy_display = true,
    });

    const payload_wire = try payload_doc.toOwnedSlice(alloc, .{});
    defer alloc.free(payload_wire);

    // 2. Wrap payload bytes inside an enveloped pkcs7-mime outer container and round-trip
    const outer_doc = try panto.Document.create(alloc, .leaf);
    defer outer_doc.deinit();
    const p7m = try panto.smime.wrapPkcs7Mime(outer_doc, payload_wire, .{
        .smime_type = .enveloped_data,
    });
    const old_root = try outer_doc.setRoot(p7m);
    try old_root.destroyDetached();
    try outer_doc.root.addHeader("MIME-Version", "1.0");
    try outer_doc.root.addHeader("From", "alice@example.com");
    try outer_doc.root.addHeader("Subject", "...");

    const outer_wire = try outer_doc.toOwnedSlice(alloc, .{});
    defer alloc.free(outer_wire);

    const parsed_outer = try panto.parse(alloc, outer_wire, .{ .mode = .strict });
    defer parsed_outer.deinit();
    try std.testing.expect(parsed_outer.validate(null, null).err == null);

    const decrypted_bytes = try parsed_outer.root.decodeBodyAlloc(alloc);
    defer alloc.free(decrypted_bytes);

    // 3. Parse decrypted payload and inspect RFC 9788 state
    const parsed_payload = try panto.parse(alloc, decrypted_bytes, .{ .mode = .strict });
    defer parsed_payload.deinit();

    const crypto: panto.HpCryptoContext = .{ .is_encrypted = true, .is_sig_valid = true };
    const hp_info = panto.hp.inspectPayload(parsed_payload.root, crypto);
    try std.testing.expectEqual(panto.HpMode.cipher, hp_info.mode);
    try std.testing.expect(hp_info.has_hp_outer);
    try std.testing.expect(hp_info.protected_headers_part == parsed_payload.root);
    try std.testing.expect(hp_info.body_part == parsed_payload.root);

    try std.testing.expectEqual(
        panto.HpState.signed_and_encrypted,
        panto.hp.headerProtectionState(parsed_payload.root, parsed_outer.root, "Subject", "Confidential Plan", crypto),
    );
    try std.testing.expectEqual(
        panto.HpState.signed_only,
        panto.hp.headerProtectionState(parsed_payload.root, parsed_outer.root, "From", "alice@example.com", crypto),
    );

    const body_part = hp_info.body_part.?;
    try std.testing.expect(panto.hp.hasLegacyDisplay(body_part, true));
    const decoded_body = try body_part.decodeBodyAlloc(alloc);
    defer alloc.free(decoded_body);
    try std.testing.expectEqualStrings("Secret message body.", panto.hp.stripPlainLegacyDisplay(decoded_body));
}

test "Zig API: legacy S/MIME x-pkcs7 warnings, octet-stream extension fallback, and RFC8551HP" {
    const alloc = std.testing.allocator;

    // 1. Legacy application/x-pkcs7-mime emits warning via callback while err == null
    const legacy_raw =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: application/x-pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "AQID\r\n";
    const legacy_doc = try panto.parse(alloc, legacy_raw, .{ .mode = .strict });
    defer legacy_doc.deinit();

    const LegacyCollector = struct {
        saw_legacy_warning: bool = false,
        fn onDiag(ctx: ?*anyopaque, diag: panto.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .legacy_smime_media_type and diag.severity == .warning) {
                self.saw_legacy_warning = true;
            }
            return true;
        }
    };
    var lcol: LegacyCollector = .{};
    const res = panto.validate(legacy_doc, &LegacyCollector.onDiag, &lcol);
    try std.testing.expect(res.err == null);
    try std.testing.expect(lcol.saw_legacy_warning);

    const legacy_info = panto.smime.inspectPart(legacy_doc.root);
    try std.testing.expectEqual(panto.SmimeKind.pkcs7_mime, legacy_info.kind);
    try std.testing.expectEqual(panto.SmimeType.enveloped_data, legacy_info.smime_type);
    try std.testing.expect(legacy_info.is_legacy_media_type);

    // 2. application/octet-stream extension fallback (.p7m)
    const fallback_raw =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: application/octet-stream; name=\"envelope.p7m\"\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "AQID\r\n";
    const fallback_doc = try panto.parse(alloc, fallback_raw, .{ .mode = .strict });
    defer fallback_doc.deinit();

    const fallback_info = panto.smime.inspectPart(fallback_doc.root);
    try std.testing.expectEqual(panto.SmimeKind.pkcs7_mime, fallback_info.kind);
    try std.testing.expectEqual(panto.SmimeType.none, fallback_info.smime_type);
    try std.testing.expect(fallback_info.detected_by_filename);
    try std.testing.expectEqualStrings("envelope.p7m", fallback_info.filename);

    // 3. RFC8551HP read-only message/rfc822 fallback
    const outer_raw =
        "MIME-Version: 1.0\r\n" ++
        "From: alice@example.com\r\n" ++
        "Subject: ...\r\n" ++
        "Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "AQID\r\n";
    const outer_doc = try panto.parse(alloc, outer_raw, .{ .mode = .strict });
    defer outer_doc.deinit();

    const rfc8551_raw =
        "Content-Type: message/rfc822\r\n" ++
        "\r\n" ++
        "From: alice@example.com\r\n" ++
        "Subject: Hidden Legacy Subject\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "Inner body\r\n";
    const rfc8551_doc = try panto.parse(alloc, rfc8551_raw, .{ .mode = .strict, .recursive_message = true });
    defer rfc8551_doc.deinit();

    const crypto: panto.HpCryptoContext = .{ .is_encrypted = true, .is_sig_valid = true };
    const hp_info = panto.hp.inspectPayload(rfc8551_doc.root, crypto);
    try std.testing.expectEqual(panto.HpMode.legacy_rfc8551, hp_info.mode);
    try std.testing.expect(hp_info.protected_headers_part != null);
    try std.testing.expect(hp_info.body_part == hp_info.protected_headers_part);

    try std.testing.expectEqual(
        panto.HpState.signed_and_encrypted,
        panto.hp.headerProtectionState(rfc8551_doc.root, outer_doc.root, "Subject", "Hidden Legacy Subject", crypto),
    );
    try std.testing.expectEqual(
        panto.HpState.signed_only,
        panto.hp.headerProtectionState(rfc8551_doc.root, outer_doc.root, "From", "alice@example.com", crypto),
    );
}
