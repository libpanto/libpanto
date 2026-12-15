//! Read-only structural and RFC validator for `Document` trees.
//! Never mutates `doc`: diagnostics are streamed to a caller callback instead of
//! being stored in `doc.diagnostics`, validation stops early if the callback
//! returns `false`, and only `.err`-severity diagnostics affect the returned
//! status (warnings alone return `.ok`).

const std = @import("std");
const types = @import("types.zig");
const ctelib = @import("cte.zig");
const doclib = @import("doc.zig");
const headerlib = @import("headers.zig");
const serializerlib = @import("serializer.zig");

pub const Error = error{
    InvalidState,
    InvalidHeader,
    EncodingViolation,
    InvalidSyntax,
    BoundaryCollision,
};

pub const Callback = *const fn (ctx: ?*anyopaque, diag: doclib.Diagnostic) bool;

/// Summary returned by `validateDoc()`.
/// `err` is the first `.err`-severity error encountered (or `null` if only
/// warnings or no diagnostics were emitted). `message` points to a static string
/// literal and does not depend on `Document` lifetime.
pub const Result = struct {
    err: ?Error = null,
    message: []const u8 = "",
};

/// Validates `doc` recursively from `doc.root` without modifying it.
/// `cb` is optional; passing `null` still computes and returns the first error.
pub fn validateDoc(
    doc: *const doclib.Document,
    cb: ?Callback,
    ctx: ?*anyopaque,
) Result {
    var v = Validator{
        .allocator = doc.backing,
        .cb = cb,
        .ctx = ctx,
    };

    // RFC 2045 Section 4: root MIME entity should include MIME-Version.
    if (doc.root.findHeader("MIME-Version", 0) == null) {
        v.emit(
            .missing_mime_version,
            .warning,
            doc.root.header_span,
            "root entity missing MIME-Version header",
            doc.root,
            null,
        );
    }

    v.validatePart(doc.root);
    return .{
        .err = v.first_error,
        .message = v.first_error_msg,
    };
}

const Validator = struct {
    allocator: std.mem.Allocator,
    cb: ?Callback,
    ctx: ?*anyopaque,
    stopped: bool = false,
    in_signed_subtree: bool = false,
    first_error: ?Error = null,
    first_error_msg: []const u8 = "",

    fn emit(
        self: *Validator,
        code: types.DiagCode,
        severity: types.DiagSeverity,
        span: types.Span,
        message: []const u8,
        part: ?*const doclib.Part,
        err_kind: ?Error,
    ) void {
        if (self.stopped) {
            return;
        }

        if (severity == .err and self.first_error == null) {
            self.first_error = err_kind orelse Error.InvalidSyntax;
            self.first_error_msg = message;
        }

        if (self.cb) |callback| {
            const diag: doclib.Diagnostic = .{
                .code = code,
                .severity = severity,
                .span = span,
                .message = message,
                .part = part,
            };
            if (!callback(self.ctx, diag)) {
                self.stopped = true;
            }
        }
    }

    fn validatePart(self: *Validator, part: *const doclib.Part) void {
        if (self.stopped) {
            return;
        }

        if (part.destroyed) {
            self.emit(
                .none,
                .err,
                part.raw_span,
                "entity is destroyed",
                part,
                Error.InvalidState,
            );
            return;
        }

        // Validate headers
        var ct_count: usize = 0;
        var cte_count: usize = 0;
        for (part.headers.items) |h| {
            if (self.stopped) {
                return;
            }
            if (headerlib.Header.validateName(h.name)) |_| {} else |_| {
                self.emit(
                    .malformed_header,
                    .err,
                    h.span,
                    "invalid header field name",
                    part,
                    Error.InvalidHeader,
                );
            }
            if (headerlib.Header.validateValue(h.raw_value)) |_| {} else |_| {
                self.emit(
                    .malformed_header,
                    .err,
                    h.span,
                    "invalid header field value",
                    part,
                    Error.InvalidHeader,
                );
            }
            // Duplicate Content-Type or Content-Transfer-Encoding is an error
            // (not a warning) to prevent MIME smuggling when parsers disagree
            // on first vs. last header.
            if (headerlib.Header.eqlIgnoreCase(h.name, "Content-Type")) {
                ct_count += 1;
                if (ct_count > 1) {
                    self.emit(
                        .malformed_header,
                        .err,
                        h.span,
                        "duplicate Content-Type header",
                        part,
                        Error.InvalidHeader,
                    );
                }
            } else if (headerlib.Header.eqlIgnoreCase(h.name, "Content-Transfer-Encoding")) {
                cte_count += 1;
                if (cte_count > 1) {
                    self.emit(
                        .malformed_header,
                        .err,
                        h.span,
                        "duplicate Content-Transfer-Encoding header",
                        part,
                        Error.InvalidHeader,
                    );
                }
            }
        }

        const cte = part.cte();
        if (cte == .unknown) {
            self.emit(
                .unknown_cte,
                .warning,
                part.header_span,
                "unknown Content-Transfer-Encoding token",
                part,
                null,
            );
        }

        // RFC 2045 Section 6.4 + RFC 6532 Section 3.5: multipart/* and message/rfc822 cannot use base64 or QP;
        // message/global permits any CTE.
        const is_restricted_composite = (part.kind == .multipart or part.kind == .message or part.isMessageRfc822()) and !part.isMessageGlobal();
        if (is_restricted_composite) {
            if (cte == .base64 or cte == .quoted_printable) {
                self.emit(
                    .illegal_composite_cte,
                    .err,
                    part.header_span,
                    "composite entity cannot use base64 or quoted-printable CTE",
                    part,
                    Error.EncodingViolation,
                );
            }
        }

        // RFC 1847 Section 2.1 / RFC 8551 Section 3.1.3: signed content should be 7-bit safe.
        if (self.in_signed_subtree and (cte == .eight_bit or cte == .binary)) {
            self.emit(
                .unsafe_signed_cte,
                .warning,
                part.header_span,
                "multipart/signed content uses 8bit or binary CTE (RFC 1847 / RFC 8551)",
                part,
                null,
            );
        }

        switch (part.kind) {
            .leaf => self.validateLeafBody(part, cte),
            .message => {
                if (part.children.items.len > 1) {
                    self.emit(
                        .none,
                        .err,
                        part.raw_span,
                        "message entity has more than one child",
                        part,
                        Error.InvalidState,
                    );
                } else if (part.children.items.len == 1) {
                    self.validatePart(part.children.items[0]);
                }
            },
            .multipart => self.validateMultipart(part),
        }
    }

    fn validateLeafBody(self: *Validator, part: *const doclib.Part, cte: types.CTE) void {
        // Discard output so Base64/QP decoding and .decoded
        // encoding can be validated in one pass with zero output allocation.
        var discarding: std.Io.Writer.Discarding = .init(&.{});
        const nw = &discarding.writer;

        switch (part.body) {
            .empty => {},
            .raw => |bytes| {
                switch (cte) {
                    .base64 => {
                        ctelib.decode(.base64, bytes, nw) catch {
                            self.emit(
                                .invalid_base64,
                                .err,
                                part.body_span,
                                "leaf body contains invalid base64 data",
                                part,
                                Error.InvalidSyntax,
                            );
                        };
                    },
                    .quoted_printable => {
                        ctelib.decode(.quoted_printable, bytes, nw) catch {
                            self.emit(
                                .invalid_quoted_printable,
                                .err,
                                part.body_span,
                                "leaf body contains invalid quoted-printable data",
                                part,
                                Error.InvalidSyntax,
                            );
                        };
                    },
                    .seven_bit => {
                        if (ctelib.findTextCteViolation(bytes, 0x7f)) |v| {
                            self.emitTextCteViolation(part, v, true);
                        }
                    },
                    .eight_bit => {
                        if (ctelib.findTextCteViolation(bytes, 0xff)) |v| {
                            self.emitTextCteViolation(part, v, false);
                        }
                    },
                    else => {},
                }
            },
            .decoded => |bytes| {
                // Check 7bit/8bit with findTextCteViolation() rather than ctelib.encode()
                // so we emit specific diagnostic codes (.bare_cr, .bare_lf, .line_too_long)
                // instead of a generic EncodingViolation.
                if (cte == .seven_bit or cte == .eight_bit) {
                    const is_7bit = cte == .seven_bit;
                    if (ctelib.findTextCteViolation(bytes, if (is_7bit) 0x7f else 0xff)) |v| {
                        self.emitTextCteViolation(part, v, is_7bit);
                    }
                } else {
                    ctelib.encode(cte, bytes, nw) catch {
                        self.emit(
                            .none,
                            .err,
                            part.body_span,
                            "leaf body cannot be encoded with configured CTE",
                            part,
                            Error.EncodingViolation,
                        );
                    };
                }
            },
        }
    }

    fn emitTextCteViolation(self: *Validator, part: *const doclib.Part, v: ctelib.TextCteViolation, is_7bit: bool) void {
        const code: types.DiagCode = switch (v) {
            .bare_cr => .bare_cr,
            .bare_lf => .bare_lf,
            .line_too_long => .line_too_long,
            .nul_byte, .non_ascii => .none,
        };
        const msg: []const u8 = switch (v) {
            .nul_byte => if (is_7bit) "7bit leaf body contains NUL byte" else "8bit leaf body contains NUL byte",
            .non_ascii => "7bit leaf body contains non-ASCII byte (>0x7F)",
            .bare_cr => if (is_7bit) "7bit leaf body contains bare CR" else "8bit leaf body contains bare CR",
            .bare_lf => if (is_7bit) "7bit leaf body contains bare LF" else "8bit leaf body contains bare LF",
            .line_too_long => if (is_7bit) "7bit leaf body exceeds 998-octet line limit" else "8bit leaf body exceeds 998-octet line limit",
        };
        self.emit(code, .err, part.body_span, msg, part, Error.EncodingViolation);
    }

    fn validateMultipart(self: *Validator, part: *const doclib.Part) void {
        var is_signed = false;
        // RFC 2387: multipart/related should specify a `type` parameter.
        if (part.findHeader("Content-Type", 0)) |ct_idx| {
            const ct = part.headers.items[ct_idx];
            if (headerlib.Header.isMultipartRelated(ct.value) and headerlib.Header.findParam(ct.value, "type") == null) {
                self.emit(
                    .missing_related_type,
                    .warning,
                    ct.span,
                    "multipart/related missing required type parameter (RFC 2387)",
                    part,
                    null,
                );
            }

            is_signed = headerlib.Header.isMultipartSigned(ct.value);
            const is_encrypted = headerlib.Header.isMultipartEncrypted(ct.value);

            if (is_signed or is_encrypted) {
                // RFC 1847 Sections 2.1 & 2.2: multipart/signed and multipart/encrypted must contain exactly 2 body parts.
                if (part.children.items.len != 2) {
                    self.emit(
                        .invalid_part_count,
                        .err,
                        part.header_span,
                        "multipart/signed and multipart/encrypted must contain exactly 2 body parts (RFC 1847)",
                        part,
                        null,
                    );
                }

                if (is_signed) {
                    // RFC 1847 Section 2.1: protocol and micalg are required on multipart/signed.
                    // Note: boundary= is not required here when part.boundary is already set or auto-generated.
                    var protocol_mt: ?headerlib.Header.MediaType = null;
                    if (headerlib.Header.findParam(ct.value, "protocol")) |protocol_param| {
                        if (!protocol_param.quoted or protocol_param.unterminated_quote) {
                            self.emit(
                                .invalid_security_param,
                                .err,
                                ct.span,
                                "multipart/signed protocol parameter must be a quoted type/subtype (RFC 1847)",
                                part,
                                null,
                            );
                        }
                        if (parseExactMediaType(protocol_param.value)) |mt| {
                            protocol_mt = mt;
                        } else {
                            self.emit(
                                .invalid_security_param,
                                .err,
                                ct.span,
                                "multipart/signed protocol parameter must be a valid type/subtype (RFC 1847)",
                                part,
                                null,
                            );
                        }
                    } else {
                        self.emit(
                            .missing_security_param,
                            .err,
                            ct.span,
                            "multipart/signed missing required protocol parameter (RFC 1847)",
                            part,
                            null,
                        );
                    }

                    if (headerlib.Header.findParam(ct.value, "micalg")) |micalg_param| {
                        if (micalg_param.unterminated_quote or !isValidMicalgList(micalg_param.value)) {
                            self.emit(
                                .invalid_security_param,
                                .err,
                                ct.span,
                                "multipart/signed micalg parameter must be a non-empty comma-separated list of tokens (RFC 1847)",
                                part,
                                null,
                            );
                        }
                    } else {
                        self.emit(
                            .missing_security_param,
                            .err,
                            ct.span,
                            "multipart/signed missing required micalg parameter (RFC 1847)",
                            part,
                            null,
                        );
                    }

                    // RFC 1847 Section 2.1: second body part Content-Type must match protocol.
                    if (part.children.items.len == 2) {
                        if (protocol_mt) |expected_mt| {
                            const child1 = part.children.items[1];
                            if (!partMatchesMediaType(child1, expected_mt.typ, expected_mt.sub)) {
                                self.emit(
                                    .security_protocol_mismatch,
                                    .err,
                                    child1.header_span,
                                    "multipart/signed second part Content-Type does not match protocol parameter (RFC 1847)",
                                    child1,
                                    null,
                                );
                            }
                        }
                    }
                } else if (is_encrypted) {
                    // RFC 1847 Section 2.2: protocol is required on multipart/encrypted.
                    var protocol_mt: ?headerlib.Header.MediaType = null;
                    if (headerlib.Header.findParam(ct.value, "protocol")) |protocol_param| {
                        if (!protocol_param.quoted or protocol_param.unterminated_quote) {
                            self.emit(
                                .invalid_security_param,
                                .err,
                                ct.span,
                                "multipart/encrypted protocol parameter must be a quoted type/subtype (RFC 1847)",
                                part,
                                null,
                            );
                        }
                        if (parseExactMediaType(protocol_param.value)) |mt| {
                            protocol_mt = mt;
                        } else {
                            self.emit(
                                .invalid_security_param,
                                .err,
                                ct.span,
                                "multipart/encrypted protocol parameter must be a valid type/subtype (RFC 1847)",
                                part,
                                null,
                            );
                        }
                    } else {
                        self.emit(
                            .missing_security_param,
                            .err,
                            ct.span,
                            "multipart/encrypted missing required protocol parameter (RFC 1847)",
                            part,
                            null,
                        );
                    }

                    // RFC 1847 Section 2.2: first part must match protocol; second part must be application/octet-stream.
                    if (part.children.items.len == 2) {
                        if (protocol_mt) |expected_mt| {
                            const child0 = part.children.items[0];
                            if (!partMatchesMediaType(child0, expected_mt.typ, expected_mt.sub)) {
                                self.emit(
                                    .security_protocol_mismatch,
                                    .err,
                                    child0.header_span,
                                    "multipart/encrypted first part Content-Type does not match protocol parameter (RFC 1847)",
                                    child0,
                                    null,
                                );
                            }
                        }

                        const child1 = part.children.items[1];
                        if (!partMatchesMediaType(child1, "application", "octet-stream")) {
                            self.emit(
                                .security_protocol_mismatch,
                                .err,
                                child1.header_span,
                                "multipart/encrypted second part Content-Type must be application/octet-stream (RFC 1847)",
                                child1,
                                null,
                            );
                        }
                    }
                }
            }
        }

        // Check for duplicate Content-ID among direct children in O(P * H) time.
        // Uses a 32-entry stack buffer for typical multiparts (zero heap allocation)
        // and spills to a temporary StringHashMapUnmanaged on the document's allocator.
        const children = part.children.items;
        if (children.len <= 32) {
            var seen_buf: [32][]const u8 = undefined;
            var seen_len: usize = 0;
            for (children) |child| {
                if (self.stopped) {
                    break;
                }
                const cid = getContentId(child) orelse continue;
                var duplicate = false;
                for (seen_buf[0..seen_len]) |prev| {
                    if (std.mem.eql(u8, cid, prev)) {
                        duplicate = true;
                        break;
                    }
                }
                if (duplicate) {
                    self.emit(
                        .duplicate_content_id,
                        .warning,
                        child.header_span,
                        "duplicate Content-ID among multipart children",
                        child,
                        null,
                    );
                } else {
                    seen_buf[seen_len] = cid;
                    seen_len += 1;
                }
            }
        } else {
            var seen: std.StringHashMapUnmanaged(void) = .empty;
            defer seen.deinit(self.allocator);
            for (children) |child| {
                if (self.stopped) {
                    break;
                }
                const cid = getContentId(child) orelse continue;
                // Best-effort under OOM so non-fallible validateDoc() degrades gracefully.
                const gop = seen.getOrPut(self.allocator, cid) catch break;
                if (gop.found_existing) {
                    self.emit(
                        .duplicate_content_id,
                        .warning,
                        child.header_span,
                        "duplicate Content-ID among multipart children",
                        child,
                        null,
                    );
                }
            }
        }

        // Check explicit boundary collision against preamble and children.
        // An empty boundary is skipped because the serializer auto-generates a
        // collision-free one; OOM/error falls back to false to keep validateDoc() non-fallible.
        if (part.boundary.len > 0 and !self.stopped) {
            const collides = serializerlib.Serializer.boundaryCollides(part, .{}, part.boundary) catch false;
            if (collides) {
                self.emit(
                    .boundary_collision,
                    .err,
                    part.raw_span,
                    "multipart boundary collides with preamble or child content",
                    part,
                    Error.BoundaryCollision,
                );
            }
        }

        for (children, 0..) |child, idx| {
            if (self.stopped) {
                return;
            }
            const prev_signed = self.in_signed_subtree;
            if (is_signed and idx == 0) {
                self.in_signed_subtree = true;
            }
            self.validatePart(child);
            self.in_signed_subtree = prev_signed;
        }
    }
};

fn getContentId(part: *const doclib.Part) ?[]const u8 {
    const idx = part.findHeader("Content-ID", 0) orelse return null;
    const trimmed = std.mem.trim(u8, part.headers.items[idx].value, " \t\r\n");
    return if (trimmed.len == 0) null else trimmed;
}

/// Parse an exact `type "/" subtype` value with no trailing parameters or junk (RFC 1847 protocol).
fn parseExactMediaType(value: []const u8) ?headerlib.Header.MediaType {
    const trimmed = std.mem.trim(u8, value, " \t");
    const mt = headerlib.Header.parseMediaType(trimmed) orelse return null;
    if (mt.typ.len + 1 + mt.sub.len != trimmed.len or trimmed[mt.typ.len] != '/') {
        return null;
    }
    return mt;
}

fn partMatchesMediaType(part: *const doclib.Part, expected_typ: []const u8, expected_sub: []const u8) bool {
    const ct_idx = part.findHeader("Content-Type", 0) orelse return false;
    const mt = headerlib.Header.parseMediaType(part.headers.items[ct_idx].value) orelse return false;
    return std.ascii.eqlIgnoreCase(mt.typ, expected_typ) and std.ascii.eqlIgnoreCase(mt.sub, expected_sub);
}

/// Validate an RFC 1847 Section 2.1 `micalg` value: a non-empty comma-separated list of MIME tokens.
fn isValidMicalgList(value: []const u8) bool {
    if (value.len == 0) {
        return false;
    }
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |raw_part| {
        const tok = headerlib.Header.singleToken(raw_part) orelse return false;
        if (tok.len == 0) {
            return false;
        }
    }
    return true;
}

test "validateDoc reports warnings and errors without mutating doc and supports early stop" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    // Missing MIME-Version (warning), multipart/related missing type= (warning),
    // illegal composite CTE base64 (error), duplicate Content-ID (warning),
    // invalid base64 leaf (error), and boundary collision (error).
    try doc.root.addHeader("Content-Type", "multipart/related; boundary=\"b1\"");
    try doc.root.addHeader("Content-Transfer-Encoding", "base64");
    try doc.root.setBoundary("b1");

    const p1 = try doc.createPart(.leaf);
    try p1.addHeader("Content-ID", "<dup@example.com>");
    try p1.setBodyRaw("!!!not-valid-base64!!!", .base64);
    try doc.root.insertChild(0, p1);

    const p2 = try doc.createPart(.leaf);
    try p2.addHeader("Content-ID", "<dup@example.com>");
    try p2.setBodyRaw("contains --b1 collision", .seven_bit);
    try doc.root.insertChild(1, p2);

    const Collector = struct {
        codes: [16]types.DiagCode = @splat(.none),
        count: usize = 0,
        stop_after: usize = 16,

        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.count < self.codes.len) {
                self.codes[self.count] = diag.code;
            }
            self.count += 1;
            return self.count < self.stop_after;
        }

        fn contains(self: *const @This(), code: types.DiagCode) bool {
            for (self.codes[0..@min(self.count, self.codes.len)]) |c| {
                if (c == code) {
                    return true;
                }
            }
            return false;
        }
    };

    // Full validation collects all warnings & errors
    var full = Collector{};
    const res_full = validateDoc(doc, &Collector.cb, &full);
    try std.testing.expectEqual(@as(?Error, Error.EncodingViolation), res_full.err);
    try std.testing.expect(full.contains(.missing_mime_version));
    try std.testing.expect(full.contains(.illegal_composite_cte));
    try std.testing.expect(full.contains(.missing_related_type));
    try std.testing.expect(full.contains(.duplicate_content_id));
    try std.testing.expect(full.contains(.boundary_collision));
    try std.testing.expect(full.contains(.invalid_base64));

    // Early stop when callback returns false after 2 diagnostics
    var early = Collector{ .stop_after = 2 };
    _ = validateDoc(doc, &Collector.cb, &early);
    try std.testing.expectEqual(@as(usize, 2), early.count);

    // Null callback still returns first error
    const res_null = validateDoc(doc, null, null);
    try std.testing.expectEqual(@as(?Error, Error.EncodingViolation), res_null.err);
}

test "validateDoc returns ok for a clean RFC-compliant document" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("Content-Type", "text/plain");
    try doc.root.setBodyRaw("YWJj", .base64);

    const res = validateDoc(doc, null, null);
    try std.testing.expect(res.err == null);
}

test "validateDoc checks raw 8bit leaf bodies for NUL and >998 line limits (RFC 2045 Section 2.8)" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("Content-Type", "text/plain; charset=utf-8");

    // Valid 8bit UTF-8 passes
    try doc.root.setBodyRaw("caf\xc3\xa9\r\n", .eight_bit);
    try std.testing.expect(validateDoc(doc, null, null).err == null);

    // Embedded NUL violates 8bit
    try doc.root.setBodyRaw("caf\x00\xc3\xa9", .eight_bit);
    try std.testing.expectEqual(@as(?Error, Error.EncodingViolation), validateDoc(doc, null, null).err);

    // >998 octet line violates 8bit with .line_too_long diagnostic
    const long_line: [999]u8 = @splat(0xC3);
    try doc.root.setBodyRaw(&long_line, .eight_bit);
    const State = struct {
        saw_long: bool = false,
        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .line_too_long) {
                self.saw_long = true;
            }
            return true;
        }
    };
    var st = State{};
    try std.testing.expectEqual(@as(?Error, Error.EncodingViolation), validateDoc(doc, &State.cb, &st).err);
    try std.testing.expect(st.saw_long);
}

test "VULN-05: linear-time duplicate Content-ID detection across many children" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"b_perf\"");
    try doc.root.setBoundary("b_perf");

    const num_children: usize = 1500;
    const filler_headers: usize = 40;
    var cid_buf: [64]u8 = undefined;

    for (0..num_children) |i| {
        const child = try doc.createPart(.leaf);
        for (0..filler_headers) |_| {
            try child.addHeader("X-Filler", "val");
        }
        const cid = if (i == num_children - 1)
            "<id-42@example.com>"
        else
            try std.fmt.bufPrint(&cid_buf, "<id-{d}@example.com>", .{i});
        try child.addHeader("Content-ID", cid);
        try child.setBodyRaw("ok", .seven_bit);
        try doc.root.insertChild(i, child);
    }

    const State = struct {
        dup_count: usize = 0,
        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .duplicate_content_id) {
                self.dup_count += 1;
            }
            return true;
        }
    };

    const start = std.Io.Clock.awake.now(std.testing.io);
    var st = State{};
    const res = validateDoc(doc, &State.cb, &st);
    const elapsed_ns = start.durationTo(std.Io.Clock.awake.now(std.testing.io)).nanoseconds;
    const elapsed_ms = @divTrunc(elapsed_ns, std.time.ns_per_ms);

    try std.testing.expect(res.err == null);
    try std.testing.expectEqual(@as(usize, 1), st.dup_count);
    try std.testing.expect(elapsed_ms < 2000);
}

test "validateDoc classifies 7bit and 8bit leaf body violations specifically" {
    const Case = struct {
        body: []const u8,
        cte: types.CTE,
        expected_code: types.DiagCode,
        expected_msg_substr: []const u8,
    };

    const long_line: [999]u8 = @splat('a');
    const cases = [_]Case{
        .{ .body = "hello\nworld", .cte = .seven_bit, .expected_code = .bare_lf, .expected_msg_substr = "bare LF" },
        .{ .body = "hello\rworld", .cte = .seven_bit, .expected_code = .bare_cr, .expected_msg_substr = "bare CR" },
        .{ .body = "caf\xc3\xa9", .cte = .seven_bit, .expected_code = .none, .expected_msg_substr = "non-ASCII" },
        .{ .body = "a\x00b", .cte = .seven_bit, .expected_code = .none, .expected_msg_substr = "NUL" },
        .{ .body = &long_line, .cte = .seven_bit, .expected_code = .line_too_long, .expected_msg_substr = "998" },
        .{ .body = "caf\xc3\xa9\n", .cte = .eight_bit, .expected_code = .bare_lf, .expected_msg_substr = "8bit leaf body contains bare LF" },
    };

    const Capture = struct {
        code: types.DiagCode = .none,
        msg: []const u8 = "",
        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.severity == .err) {
                self.code = diag.code;
                self.msg = diag.message;
            }
            return true;
        }
    };

    for (cases) |tc| {
        const doc = try doclib.Document.create(std.testing.allocator, .leaf);
        defer doc.destroy();
        try doc.root.addHeader("MIME-Version", "1.0");
        try doc.root.addHeader("Content-Type", "text/plain");
        try doc.root.setBodyRaw(tc.body, tc.cte);

        var cap = Capture{};
        const res = validateDoc(doc, &Capture.cb, &cap);
        try std.testing.expectEqual(@as(?Error, Error.EncodingViolation), res.err);
        try std.testing.expectEqual(tc.expected_code, cap.code);
        try std.testing.expect(std.mem.indexOf(u8, cap.msg, tc.expected_msg_substr) != null);
    }
}

test "validateDoc duplicate Content-ID map spillover uses document allocator" {
    const CountingAlloc = struct {
        backing: std.mem.Allocator,
        allocs: usize = 0,
        frees: usize = 0,

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = allocFn,
                    .resize = resizeFn,
                    .remap = remapFn,
                    .free = freeFn,
                },
            };
        }

        fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const res = self.backing.rawAlloc(len, alignment, ret_addr) orelse return null;
            self.allocs += 1;
            return res;
        }

        fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawResize(memory, alignment, new_len, ret_addr);
        }

        fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
        }

        fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, alignment, ret_addr);
            self.frees += 1;
        }
    };

    var mock: CountingAlloc = .{ .backing = std.testing.allocator };
    const doc = try doclib.Document.create(mock.allocator(), .multipart);
    defer doc.destroy();
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"b1\"");
    try doc.root.setBoundary("b1");

    // 40 children (> 32 inline capacity) triggers hash-map spillover.
    var cid_buf: [32]u8 = undefined;
    for (0..40) |i| {
        const child = try doc.createPart(.leaf);
        const cid = try std.fmt.bufPrint(&cid_buf, "<id-{d}@example.com>", .{i});
        try child.addHeader("Content-ID", cid);
        try child.setBodyRaw("ok", .seven_bit);
        try doc.root.insertChild(i, child);
    }

    const allocs_before = mock.allocs;
    const frees_before = mock.frees;
    const res = validateDoc(doc, null, null);
    try std.testing.expect(res.err == null);
    try std.testing.expect(mock.allocs > allocs_before);
    try std.testing.expectEqual(mock.allocs - allocs_before, mock.frees - frees_before);
}

test "validateDoc enforces RFC 1847 exact 2-part rule for multipart/signed and multipart/encrypted" {
    const Capture = struct {
        count: usize = 0,
        code: types.DiagCode = .none,
        severity: types.DiagSeverity = .info,

        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .invalid_part_count) {
                self.count += 1;
                self.code = diag.code;
                self.severity = diag.severity;
            }
            return true;
        }
    };

    const cases = [_]struct {
        content_type: []const u8,
        expect_signed: bool,
        expect_encrypted: bool,
        child_count: usize,
        expect_err: bool,
    }{
        .{
            .content_type = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256",
            .expect_signed = true,
            .expect_encrypted = false,
            .child_count = 0,
            .expect_err = true,
        },
        .{
            .content_type = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256",
            .expect_signed = true,
            .expect_encrypted = false,
            .child_count = 1,
            .expect_err = true,
        },
        .{
            .content_type = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256",
            .expect_signed = true,
            .expect_encrypted = false,
            .child_count = 2,
            .expect_err = false,
        },
        .{
            .content_type = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256",
            .expect_signed = true,
            .expect_encrypted = false,
            .child_count = 3,
            .expect_err = true,
        },
        .{
            .content_type = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .expect_signed = false,
            .expect_encrypted = true,
            .child_count = 0,
            .expect_err = true,
        },
        .{
            .content_type = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .expect_signed = false,
            .expect_encrypted = true,
            .child_count = 1,
            .expect_err = true,
        },
        .{
            .content_type = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .expect_signed = false,
            .expect_encrypted = true,
            .child_count = 2,
            .expect_err = false,
        },
        .{
            .content_type = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .expect_signed = false,
            .expect_encrypted = true,
            .child_count = 3,
            .expect_err = true,
        },
    };

    for (cases) |tc| {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        try doc.root.addHeader("MIME-Version", "1.0");
        try doc.root.addHeader("Content-Type", tc.content_type);
        try doc.root.setBoundary("b1");

        try std.testing.expectEqual(tc.expect_signed, doc.root.isMultipartSigned());
        try std.testing.expectEqual(tc.expect_encrypted, doc.root.isMultipartEncrypted());

        for (0..tc.child_count) |i| {
            const child = try doc.createPart(.leaf);
            const child_ct = if (tc.expect_signed and i == 1)
                "application/pkcs7-signature"
            else if (tc.expect_encrypted and i == 0)
                "application/pgp-encrypted"
            else if (tc.expect_encrypted and i == 1)
                "application/octet-stream"
            else
                "text/plain";
            try child.addHeader("Content-Type", child_ct);
            try child.setBodyRaw("body", .seven_bit);
            try doc.root.insertChild(i, child);
        }

        var cap = Capture{};
        const res = validateDoc(doc, &Capture.cb, &cap);
        if (tc.expect_err) {
            try std.testing.expectEqual(@as(?Error, Error.InvalidSyntax), res.err);
            try std.testing.expectEqual(@as(usize, 1), cap.count);
            try std.testing.expectEqual(types.DiagCode.invalid_part_count, cap.code);
            try std.testing.expectEqual(types.DiagSeverity.err, cap.severity);
        } else {
            try std.testing.expect(res.err == null);
            try std.testing.expectEqual(@as(usize, 0), cap.count);
        }
    }
}

test "validateDoc validates RFC 1847 multipart/signed parameters and control part" {
    const DiagCollector = struct {
        codes: [16]types.DiagCode = undefined,
        len: usize = 0,

        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.len < self.codes.len) {
                self.codes[self.len] = diag.code;
                self.len += 1;
            }
            return true;
        }

        fn contains(self: *const @This(), code: types.DiagCode) bool {
            for (self.codes[0..self.len]) |c| {
                if (c == code) return true;
            }
            return false;
        }
    };

    const cases = [_]struct {
        root_ct: []const u8,
        child1_ct: ?[]const u8,
        expected_diag: ?types.DiagCode,
    }{
        // Valid: single micalg + case-insensitive protocol match.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"APPLICATION/PKCS7-SIGNATURE\"; micalg=sha-256",
            .child1_ct = "application/pkcs7-signature; name=\"smime.p7s\"",
            .expected_diag = null,
        },
        // Valid: comma-separated micalg list.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=\"sha-256,sha-384\"",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = null,
        },
        // Missing protocol.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; micalg=sha-256",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .missing_security_param,
        },
        // Unquoted protocol.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=application/pkcs7-signature; micalg=sha-256",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .invalid_security_param,
        },
        // Malformed protocol (not type/subtype).
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"not-a-mediatype\"; micalg=sha-256",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .invalid_security_param,
        },
        // Malformed protocol (trailing parameters inside quoted string).
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature; foo=bar\"; micalg=sha-256",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .invalid_security_param,
        },
        // Missing micalg.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .missing_security_param,
        },
        // Empty micalg.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=\"\"",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .invalid_security_param,
        },
        // Trailing comma in micalg.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=\"sha-256,\"",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .invalid_security_param,
        },
        // Empty middle element in micalg.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=\"sha-256,,sha-384\"",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .invalid_security_param,
        },
        // Whitespace inside micalg token.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=\"sha 256\"",
            .child1_ct = "application/pkcs7-signature",
            .expected_diag = .invalid_security_param,
        },
        // Child 1 Content-Type mismatch.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256",
            .child1_ct = "text/plain",
            .expected_diag = .security_protocol_mismatch,
        },
        // Child 1 missing Content-Type.
        .{
            .root_ct = "multipart/signed; boundary=\"b1\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256",
            .child1_ct = null,
            .expected_diag = .security_protocol_mismatch,
        },
    };

    for (cases) |tc| {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        try doc.root.addHeader("MIME-Version", "1.0");
        try doc.root.addHeader("Content-Type", tc.root_ct);
        try doc.root.setBoundary("b1");

        const c0 = try doc.createPart(.leaf);
        try c0.addHeader("Content-Type", "text/plain");
        try c0.setBodyRaw("hello", .seven_bit);
        try doc.root.insertChild(0, c0);

        const c1 = try doc.createPart(.leaf);
        if (tc.child1_ct) |ct| {
            try c1.addHeader("Content-Type", ct);
        }
        try c1.setBodyRaw("sig", .seven_bit);
        try doc.root.insertChild(1, c1);

        var col = DiagCollector{};
        const res = validateDoc(doc, &DiagCollector.cb, &col);
        if (tc.expected_diag) |expected| {
            try std.testing.expectEqual(@as(?Error, Error.InvalidSyntax), res.err);
            try std.testing.expect(col.contains(expected));
        } else {
            try std.testing.expect(res.err == null);
            try std.testing.expectEqual(@as(usize, 0), col.len);
        }
    }
}

test "validateDoc validates RFC 1847 multipart/encrypted parameters and child types" {
    const DiagCollector = struct {
        codes: [16]types.DiagCode = undefined,
        len: usize = 0,

        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.len < self.codes.len) {
                self.codes[self.len] = diag.code;
                self.len += 1;
            }
            return true;
        }

        fn contains(self: *const @This(), code: types.DiagCode) bool {
            for (self.codes[0..self.len]) |c| {
                if (c == code) return true;
            }
            return false;
        }
    };

    const cases = [_]struct {
        root_ct: []const u8,
        child0_ct: ?[]const u8,
        child1_ct: ?[]const u8,
        expected_diag: ?types.DiagCode,
    }{
        // Valid (case-insensitive).
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"; protocol=\"APPLICATION/PGP-ENCRYPTED\"",
            .child0_ct = "application/pgp-encrypted",
            .child1_ct = "APPLICATION/OCTET-STREAM",
            .expected_diag = null,
        },
        // Missing protocol.
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"",
            .child0_ct = "application/pgp-encrypted",
            .child1_ct = "application/octet-stream",
            .expected_diag = .missing_security_param,
        },
        // Unquoted protocol.
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"; protocol=application/pgp-encrypted",
            .child0_ct = "application/pgp-encrypted",
            .child1_ct = "application/octet-stream",
            .expected_diag = .invalid_security_param,
        },
        // Malformed protocol.
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"; protocol=\"invalid\"",
            .child0_ct = "application/pgp-encrypted",
            .child1_ct = "application/octet-stream",
            .expected_diag = .invalid_security_param,
        },
        // Child 0 mismatch.
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .child0_ct = "text/plain",
            .child1_ct = "application/octet-stream",
            .expected_diag = .security_protocol_mismatch,
        },
        // Child 0 missing Content-Type.
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .child0_ct = null,
            .child1_ct = "application/octet-stream",
            .expected_diag = .security_protocol_mismatch,
        },
        // Child 1 not application/octet-stream.
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .child0_ct = "application/pgp-encrypted",
            .child1_ct = "text/plain",
            .expected_diag = .security_protocol_mismatch,
        },
        // Child 1 missing Content-Type.
        .{
            .root_ct = "multipart/encrypted; boundary=\"b1\"; protocol=\"application/pgp-encrypted\"",
            .child0_ct = "application/pgp-encrypted",
            .child1_ct = null,
            .expected_diag = .security_protocol_mismatch,
        },
    };

    for (cases) |tc| {
        const doc = try doclib.Document.create(std.testing.allocator, .multipart);
        defer doc.destroy();
        try doc.root.addHeader("MIME-Version", "1.0");
        try doc.root.addHeader("Content-Type", tc.root_ct);
        try doc.root.setBoundary("b1");

        const c0 = try doc.createPart(.leaf);
        if (tc.child0_ct) |ct| {
            try c0.addHeader("Content-Type", ct);
        }
        try c0.setBodyRaw("Version: 1\r\n", .seven_bit);
        try doc.root.insertChild(0, c0);

        const c1 = try doc.createPart(.leaf);
        if (tc.child1_ct) |ct| {
            try c1.addHeader("Content-Type", ct);
        }
        try c1.setBodyRaw("ciphertext", .seven_bit);
        try doc.root.insertChild(1, c1);

        var col = DiagCollector{};
        const res = validateDoc(doc, &DiagCollector.cb, &col);
        if (tc.expected_diag) |expected| {
            try std.testing.expectEqual(@as(?Error, Error.InvalidSyntax), res.err);
            try std.testing.expect(col.contains(expected));
        } else {
            try std.testing.expect(res.err == null);
            try std.testing.expectEqual(@as(usize, 0), col.len);
        }
    }
}

test "validateDoc warns on 8bit or binary CTE inside multipart/signed child 0 subtree" {
    const Capture = struct {
        unsafe_count: usize = 0,
        last_severity: types.DiagSeverity = .info,

        fn cb(ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .unsafe_signed_cte) {
                self.unsafe_count += 1;
                self.last_severity = diag.severity;
            }
            return true;
        }
    };

    // Nested multipart inside child 0 containing an 8bit leaf and a binary leaf;
    // child 1 (signature) uses binary CTE and must NOT trigger unsafe_signed_cte.
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("Content-Type", "multipart/signed; boundary=\"outer\"; protocol=\"application/pkcs7-signature\"; micalg=sha-256");
    try doc.root.setBoundary("outer");

    const inner = try doc.createPart(.multipart);
    try inner.addHeader("Content-Type", "multipart/mixed; boundary=\"inner\"");
    try inner.setBoundary("inner");

    const leaf_8bit = try doc.createPart(.leaf);
    try leaf_8bit.addHeader("Content-Type", "text/plain; charset=utf-8");
    try leaf_8bit.addHeader("Content-Transfer-Encoding", "8bit");
    try leaf_8bit.setBodyRaw("caf\xc3\xa9", .eight_bit);
    try inner.insertChild(0, leaf_8bit);

    const leaf_bin = try doc.createPart(.leaf);
    try leaf_bin.addHeader("Content-Type", "application/octet-stream");
    try leaf_bin.addHeader("Content-Transfer-Encoding", "binary");
    try leaf_bin.setBodyRaw("\x00\x01\x02", .binary);
    try inner.insertChild(1, leaf_bin);

    const leaf_qp = try doc.createPart(.leaf);
    try leaf_qp.addHeader("Content-Type", "text/plain; charset=utf-8");
    try leaf_qp.addHeader("Content-Transfer-Encoding", "quoted-printable");
    try leaf_qp.setBodyRaw("caf=C3=A9", .quoted_printable);
    try inner.insertChild(2, leaf_qp);

    try doc.root.insertChild(0, inner);

    const sig = try doc.createPart(.leaf);
    try sig.addHeader("Content-Type", "application/pkcs7-signature");
    try sig.addHeader("Content-Transfer-Encoding", "binary");
    try sig.setBodyRaw("\x30\x82", .binary);
    try doc.root.insertChild(1, sig);

    var cap = Capture{};
    const res = validateDoc(doc, &Capture.cb, &cap);
    // Warnings alone do not fail validation.
    try std.testing.expect(res.err == null);
    try std.testing.expectEqual(@as(usize, 2), cap.unsafe_count);
    try std.testing.expectEqual(types.DiagSeverity.warning, cap.last_severity);
}
