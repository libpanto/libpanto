//! Read-only structural and RFC validator for `Document` trees.
//! Never mutates `doc`: diagnostics are streamed to a caller callback instead of
//! being stored in `doc.diagnostics`, validation stops early if the callback
//! returns `false`, and only `.err`-severity diagnostics affect the returned
//! status (warnings alone return `.ok`).

const std = @import("std");
const abi_types = @import("abi_types.zig");
const ctelib = @import("cte.zig");
const doclib = @import("doc.zig");
const headerlib = @import("headers.zig");
const serializerlib = @import("serializer.zig");
const writerlib = @import("writer.zig");

/// Summary returned by `validateDoc()`.
/// `status` is the first `.err`-severity status encountered (or `.ok` if only
/// warnings or no diagnostics were emitted). `message` points to a static string
/// literal and does not depend on `Document` lifetime.
pub const Result = struct {
    status: abi_types.PantoStatus = .ok,
    message: []const u8 = "",
};

/// Validates `doc` recursively from `doc.root` without modifying it.
/// `cb` is optional; passing `null` still computes and returns the first error
/// status. The `PantoDiagnostic` pointer passed to `cb` is stack-allocated for
/// the duration of the callback, so callers must copy any fields they keep.
pub fn validateDoc(
    doc: *const doclib.Document,
    cb: abi_types.PantoDiagCallback,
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
            .ok,
        );
    }

    v.validatePart(doc.root);
    return .{
        .status = v.first_error,
        .message = v.first_error_msg,
    };
}

const Validator = struct {
    allocator: std.mem.Allocator,
    cb: abi_types.PantoDiagCallback,
    ctx: ?*anyopaque,
    stopped: bool = false,
    first_error: abi_types.PantoStatus = .ok,
    first_error_msg: []const u8 = "",

    fn emit(
        self: *Validator,
        code: abi_types.PantoDiagCode,
        severity: abi_types.PantoDiagSeverity,
        span: abi_types.PantoSpan,
        message: []const u8,
        part: ?*const doclib.Part,
        err_status: abi_types.PantoStatus,
    ) void {
        if (self.stopped) {
            return;
        }

        if (severity == .err and self.first_error == .ok) {
            self.first_error = if (err_status == .ok) .err_syntax else err_status;
            self.first_error_msg = message;
        }

        if (self.cb) |callback| {
            const diag = abi_types.PantoDiagnostic{
                .struct_size = @sizeOf(abi_types.PantoDiagnostic),
                .code = code,
                .severity = severity,
                .span = span,
                .message = abi_types.PantoSlice.fromSlice(message),
                .part = if (part) |p| p.toOpaqueConst() else null,
            };
            if (!callback(self.ctx, &diag)) {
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
                .err_invalid_state,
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
                    .err_invalid_header,
                );
            }
            if (headerlib.Header.validateValue(h.raw_value)) |_| {} else |_| {
                self.emit(
                    .malformed_header,
                    .err,
                    h.span,
                    "invalid header field value",
                    part,
                    .err_invalid_header,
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
                        .err_invalid_header,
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
                        .err_invalid_header,
                    );
                }
            }
        }

        const cte = part.cte();
        if (cte == .cte_unknown) {
            self.emit(
                .unknown_cte,
                .warning,
                part.header_span,
                "unknown Content-Transfer-Encoding token",
                part,
                .ok,
            );
        }

        // RFC 2045 Section 6.4 + RFC 6532 Section 3.5: multipart/* and message/rfc822 cannot use base64 or QP;
        // message/global permits any CTE.
        const is_restricted_composite = (part.kind == .multipart or part.kind == .message or part.isMessageRfc822()) and !part.isMessageGlobal();
        if (is_restricted_composite) {
            if (cte == .cte_base64 or cte == .cte_quoted_printable) {
                self.emit(
                    .illegal_composite_cte,
                    .err,
                    part.header_span,
                    "composite entity cannot use base64 or quoted-printable CTE",
                    part,
                    .err_encoding_violation,
                );
            }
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
                        .err_invalid_state,
                    );
                } else if (part.children.items.len == 1) {
                    self.validatePart(part.children.items[0]);
                }
            },
            .multipart => self.validateMultipart(part),
            _ => {
                self.emit(
                    .none,
                    .err,
                    part.raw_span,
                    "invalid entity kind",
                    part,
                    .err_invalid_state,
                );
            },
        }
    }

    fn validateLeafBody(self: *Validator, part: *const doclib.Part, cte: abi_types.PantoCTE) void {
        // Discard output via nullWriter() so Base64/QP decoding and .decoded
        // encoding can be validated in one pass with zero output allocation.
        var nw = writerlib.Writer.nullWriter();

        switch (part.body) {
            .empty => {},
            .raw => |bytes| {
                switch (cte) {
                    .cte_base64 => {
                        ctelib.decode(.cte_base64, bytes, &nw) catch {
                            self.emit(
                                .invalid_base64,
                                .err,
                                part.body_span,
                                "leaf body contains invalid base64 data",
                                part,
                                .err_syntax,
                            );
                        };
                    },
                    .cte_quoted_printable => {
                        ctelib.decode(.cte_quoted_printable, bytes, &nw) catch {
                            self.emit(
                                .invalid_quoted_printable,
                                .err,
                                part.body_span,
                                "leaf body contains invalid quoted-printable data",
                                part,
                                .err_syntax,
                            );
                        };
                    },
                    .cte_7bit => {
                        if (ctelib.findTextCteViolation(bytes, 0x7f)) |v| {
                            self.emitTextCteViolation(part, v, true);
                        }
                    },
                    .cte_8bit => {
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
                if (cte == .cte_7bit or cte == .cte_8bit) {
                    const is_7bit = cte == .cte_7bit;
                    if (ctelib.findTextCteViolation(bytes, if (is_7bit) 0x7f else 0xff)) |v| {
                        self.emitTextCteViolation(part, v, is_7bit);
                    }
                } else {
                    ctelib.encode(cte, bytes, &nw) catch {
                        self.emit(
                            .none,
                            .err,
                            part.body_span,
                            "leaf body cannot be encoded with configured CTE",
                            part,
                            .err_encoding_violation,
                        );
                    };
                }
            },
        }
    }

    fn emitTextCteViolation(self: *Validator, part: *const doclib.Part, v: ctelib.TextCteViolation, is_7bit: bool) void {
        const code: abi_types.PantoDiagCode = switch (v) {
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
        self.emit(code, .err, part.body_span, msg, part, .err_encoding_violation);
    }

    fn validateMultipart(self: *Validator, part: *const doclib.Part) void {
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
                    .ok,
                );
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
                        .ok,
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
                        .ok,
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
                    .err_boundary_collision,
                );
            }
        }

        for (children) |child| {
            if (self.stopped) {
                return;
            }
            self.validatePart(child);
        }
    }
};

fn getContentId(part: *const doclib.Part) ?[]const u8 {
    const idx = part.findHeader("Content-ID", 0) orelse return null;
    const trimmed = std.mem.trim(u8, part.headers.items[idx].value, " \t\r\n");
    return if (trimmed.len == 0) null else trimmed;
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
    try p1.setBodyRaw("!!!not-valid-base64!!!", .cte_base64);
    try doc.root.insertChild(0, p1);

    const p2 = try doc.createPart(.leaf);
    try p2.addHeader("Content-ID", "<dup@example.com>");
    try p2.setBodyRaw("contains --b1 collision", .cte_7bit);
    try doc.root.insertChild(1, p2);

    const Collector = struct {
        codes: [16]abi_types.PantoDiagCode = @splat(.none),
        count: usize = 0,
        stop_after: usize = 16,

        fn cb(ctx: ?*anyopaque, diag: *const abi_types.PantoDiagnostic) callconv(.c) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.count < self.codes.len) {
                self.codes[self.count] = diag.code;
            }
            self.count += 1;
            return self.count < self.stop_after;
        }

        fn contains(self: *const @This(), code: abi_types.PantoDiagCode) bool {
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
    try std.testing.expectEqual(abi_types.PantoStatus.err_encoding_violation, res_full.status);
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

    // Null callback still returns first error status
    const res_null = validateDoc(doc, null, null);
    try std.testing.expectEqual(abi_types.PantoStatus.err_encoding_violation, res_null.status);
}

test "validateDoc returns ok for a clean RFC-compliant document" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("Content-Type", "text/plain");
    try doc.root.setBodyRaw("YWJj", .cte_base64);

    const res = validateDoc(doc, null, null);
    try std.testing.expectEqual(abi_types.PantoStatus.ok, res.status);
}

test "validateDoc checks raw 8bit leaf bodies for NUL and >998 line limits (RFC 2045 Section 2.8)" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();
    try doc.root.addHeader("MIME-Version", "1.0");
    try doc.root.addHeader("Content-Type", "text/plain; charset=utf-8");

    // Valid 8bit UTF-8 passes
    try doc.root.setBodyRaw("caf\xc3\xa9\r\n", .cte_8bit);
    try std.testing.expectEqual(abi_types.PantoStatus.ok, validateDoc(doc, null, null).status);

    // Embedded NUL violates 8bit
    try doc.root.setBodyRaw("caf\x00\xc3\xa9", .cte_8bit);
    try std.testing.expectEqual(abi_types.PantoStatus.err_encoding_violation, validateDoc(doc, null, null).status);

    // >998 octet line violates 8bit with .line_too_long diagnostic
    const long_line: [999]u8 = @splat(0xC3);
    try doc.root.setBodyRaw(&long_line, .cte_8bit);
    const State = struct {
        saw_long: bool = false,
        fn cb(ctx: ?*anyopaque, diag: *const abi_types.PantoDiagnostic) callconv(.c) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .line_too_long) {
                self.saw_long = true;
            }
            return true;
        }
    };
    var st = State{};
    try std.testing.expectEqual(abi_types.PantoStatus.err_encoding_violation, validateDoc(doc, &State.cb, &st).status);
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
        try child.setBodyRaw("ok", .cte_7bit);
        try doc.root.insertChild(i, child);
    }

    const State = struct {
        dup_count: usize = 0,
        fn cb(ctx: ?*anyopaque, diag: *const abi_types.PantoDiagnostic) callconv(.c) bool {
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

    try std.testing.expectEqual(abi_types.PantoStatus.ok, res.status);
    try std.testing.expectEqual(@as(usize, 1), st.dup_count);
    try std.testing.expect(elapsed_ms < 2000);
}

test "validateDoc classifies 7bit and 8bit leaf body violations specifically" {
    const Case = struct {
        body: []const u8,
        cte: abi_types.PantoCTE,
        expected_code: abi_types.PantoDiagCode,
        expected_msg_substr: []const u8,
    };

    const long_line: [999]u8 = @splat('a');
    const cases = [_]Case{
        .{ .body = "hello\nworld", .cte = .cte_7bit, .expected_code = .bare_lf, .expected_msg_substr = "bare LF" },
        .{ .body = "hello\rworld", .cte = .cte_7bit, .expected_code = .bare_cr, .expected_msg_substr = "bare CR" },
        .{ .body = "caf\xc3\xa9", .cte = .cte_7bit, .expected_code = .none, .expected_msg_substr = "non-ASCII" },
        .{ .body = "a\x00b", .cte = .cte_7bit, .expected_code = .none, .expected_msg_substr = "NUL" },
        .{ .body = &long_line, .cte = .cte_7bit, .expected_code = .line_too_long, .expected_msg_substr = "998" },
        .{ .body = "caf\xc3\xa9\n", .cte = .cte_8bit, .expected_code = .bare_lf, .expected_msg_substr = "8bit leaf body contains bare LF" },
    };

    const Capture = struct {
        code: abi_types.PantoDiagCode = .none,
        msg: []const u8 = "",
        fn cb(ctx: ?*anyopaque, diag: *const abi_types.PantoDiagnostic) callconv(.c) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.severity == .err) {
                self.code = diag.code;
                self.msg = diag.message.toSlice() orelse "";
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
        try std.testing.expectEqual(abi_types.PantoStatus.err_encoding_violation, res.status);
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
        try child.setBodyRaw("ok", .cte_7bit);
        try doc.root.insertChild(i, child);
    }

    const allocs_before = mock.allocs;
    const frees_before = mock.frees;
    const res = validateDoc(doc, null, null);
    try std.testing.expectEqual(abi_types.PantoStatus.ok, res.status);
    try std.testing.expect(mock.allocs > allocs_before);
    try std.testing.expectEqual(mock.allocs - allocs_before, mock.frees - frees_before);
}
