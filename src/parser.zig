const abi_types = @import("abi_types.zig");
const doclib = @import("doc.zig");
const std = @import("std");
const headerlib = @import("headers.zig");

pub const Error = error{
    AbiMismatch,
    InvalidArgument,
    InvalidSyntax,
    LimitExceeded,
    OutOfMemory,
};

pub const Options = struct {
    mode: abi_types.PantoParseMode = .lenient,
    recursive_message: bool = false,
    allow_bare_lf: bool = false,
    allow_missing_close_boundary: bool = false,
    max_depth: u32 = 64,
    max_parts: u32 = 10_000,
    max_headers_per_part: u32 = 1_000,
    max_header_bytes: usize = 1024 * 1024,
    max_line_bytes: usize = 0, // 0 -> 64 * 1024 in lenient, or 998 in strict
    max_total_bytes: usize = 256 * 1024 * 1024,

    pub fn effectiveMaxLineBytes(o: Options) usize {
        if (o.max_line_bytes > 0) {
            return o.max_line_bytes;
        }
        if (o.mode == .strict) {
            return 998;
        }
        return 64 * 1024;
    }
};

pub const ErrorDetail = struct {
    byte_offset: usize,
    line: u32,
    column: u32,
    message: []const u8,
};

pub const Line = struct {
    content: []const u8, // excludes trailing \r\n or \n
    start: usize,
    next_pos: usize, // index after \n, or bytes.len at EOF
};

pub fn parse(input: []const u8, opts: Options, borrow: bool, raw_allocator: ?*const abi_types.PantoAllocator) Error!*doclib.Document {
    return parseWithDetail(input, opts, borrow, raw_allocator, null);
}

pub fn parseWithDetail(
    input: []const u8,
    opts: Options,
    borrow: bool,
    raw_allocator: ?*const abi_types.PantoAllocator,
    err_detail: ?*ErrorDetail,
) Error!*doclib.Document {
    if (opts.max_total_bytes > 0 and input.len > opts.max_total_bytes) {
        if (err_detail) |d| {
            d.* = .{
                .byte_offset = 0,
                .line = 1,
                .column = 1,
                .message = "input exceeds max_total_bytes limit",
            };
        }
        return Error.LimitExceeded;
    }

    // initialize as leaf because we don't know the input type yet. This will be discovered later
    // by the parser.
    const doc = doclib.Document.create(raw_allocator, .leaf) catch |e| return switch (e) {
        error.AbiMismatch => Error.AbiMismatch,
        error.OutOfMemory => Error.OutOfMemory,
        else => Error.InvalidArgument,
    };
    errdefer doc.destroy();

    if (borrow) {
        doc.source = input;
    } else {
        doc.source = try doc.arena.allocator().dupe(u8, input);
    }

    var p = Parser{
        .doc = doc,
        .opts = opts,
        .err_detail = err_detail,
    };
    try p.parseEntity(doc.root, 0, doc.source, 0);

    return p.doc;
}

pub const Parser = struct {
    doc: *doclib.Document,
    opts: Options,
    part_count: u32 = 1,
    // for propagating back to C panto_error_t
    err_detail: ?*ErrorDetail = null,

    fn fail(self: *Parser, err: Error, byte_offset: usize, msg: []const u8) Error {
        if (self.err_detail) |d| {
            const loc = computeLineCol(self.doc.source, byte_offset);
            d.* = .{
                .byte_offset = byte_offset,
                .line = loc.line,
                .column = loc.column,
                .message = msg,
            };
        }
        return err;
    }

    fn computeLineCol(source: []const u8, offset: usize) struct { line: u32, column: u32 } {
        const clamped = @min(offset, source.len);
        var line: u32 = 1;
        var col: u32 = 1;
        for (source[0..clamped]) |b| {
            if (b == '\n') {
                line +|= 1;
                col = 1;
            } else {
                col +|= 1;
            }
        }
        return .{ .line = line, .column = col };
    }

    pub fn parseEntity(self: *Parser, part: *doclib.Part, base_offset: usize, bytes: []const u8, depth: u32) Error!void {
        if (self.opts.max_depth > 0 and depth > self.opts.max_depth) {
            return self.fail(Error.LimitExceeded, base_offset, "max_depth limit exceeded");
        }

        var pos: usize = 0;
        var header_end: usize = bytes.len;
        var body_start: usize = bytes.len;
        var last_header_val_start: usize = 0;

        while (pos < bytes.len) {
            const line = try self.nextLine(bytes, pos, base_offset, part);
            pos = line.next_pos;

            if (line.content.len == 0) {
                // end of headers, content should start here.
                header_end = line.start;
                body_start = line.next_pos;
                break;
            }

            if (self.opts.max_header_bytes > 0 and line.next_pos > self.opts.max_header_bytes) {
                return self.fail(Error.LimitExceeded, base_offset + line.start, "max_header_bytes limit exceeded");
            }

            const line_span = abi_types.PantoSpan{
                .offset = base_offset + line.start,
                .len = line.next_pos - line.start,
                .valid = true,
            };

            if (line.content[0] == ' ' or line.content[0] == '\t') {
                // handle folded line continuation per RFC 5322 §2.2.3
                if (part.headers.items.len == 0) {
                    if (self.opts.mode == .strict) {
                        return self.fail(Error.InvalidSyntax, line_span.offset, "folded header continuation without preceding header");
                    }
                    self.doc.addDiagnostic(.{
                        .code = .malformed_header,
                        .severity = .warning,
                        .span = line_span,
                        .message = "folded header continuation without preceding header",
                        .part = part,
                    }) catch return Error.OutOfMemory;
                    continue;
                }

                if (headerlib.Header.validateValue(line.content)) |_| {} else |_| {
                    if (self.opts.mode == .strict) {
                        return self.fail(Error.InvalidSyntax, line_span.offset, "invalid folded header continuation value");
                    }
                    self.doc.addDiagnostic(.{
                        .code = .malformed_header,
                        .severity = .warning,
                        .span = line_span,
                        .message = "invalid folded header continuation value",
                        .part = part,
                    }) catch return Error.OutOfMemory;
                }

                const prev = &part.headers.items[part.headers.items.len - 1];
                prev.raw_value = bytes[last_header_val_start .. line.start + line.content.len];
                prev.span.len = (base_offset + line.next_pos) - prev.span.offset;
                continue;
            }

            if (self.opts.max_headers_per_part > 0 and part.headers.items.len >= self.opts.max_headers_per_part) {
                return self.fail(Error.LimitExceeded, line_span.offset, "max_headers_per_part limit exceeded");
            }

            const idx = std.mem.findScalar(u8, line.content, ':') orelse {
                if (self.opts.mode == .strict) {
                    return self.fail(Error.InvalidSyntax, line_span.offset, "header line missing ':' separator");
                }
                self.doc.addDiagnostic(.{
                    .code = .malformed_header,
                    .severity = .warning,
                    .span = line_span,
                    .message = "header line missing ':' separator",
                    .part = part,
                }) catch return Error.OutOfMemory;
                continue;
            };

            const header_name = line.content[0..idx];
            if (headerlib.Header.validateName(header_name)) |_| {} else |_| {
                if (self.opts.mode == .strict) {
                    return self.fail(Error.InvalidSyntax, line_span.offset, "invalid header field name");
                }
                self.doc.addDiagnostic(.{
                    .code = .malformed_header,
                    .severity = .warning,
                    .span = line_span,
                    .message = "invalid header field name",
                    .part = part,
                }) catch return Error.OutOfMemory;
                continue;
            }

            // find starting position of value after ':', skipping leading SP/HTAB
            var val_start = idx + 1;
            while (val_start < line.content.len and (line.content[val_start] == ' ' or line.content[val_start] == '\t')) {
                val_start += 1;
            }

            last_header_val_start = line.start + val_start;

            const header_value = line.content[val_start..];
            if (headerlib.Header.validateValue(header_value)) |_| {} else |_| {
                if (self.opts.mode == .strict) {
                    return self.fail(Error.InvalidSyntax, base_offset + last_header_val_start, "invalid header field value");
                }
                self.doc.addDiagnostic(.{
                    .code = .malformed_header,
                    .severity = .warning,
                    .span = line_span,
                    .message = "invalid header field value",
                    .part = part,
                }) catch return Error.OutOfMemory;
            }

            try part.headers.append(self.doc.arena.allocator(), .{
                .name = header_name,
                .raw_value = header_value,
                .value = header_value,
                .span = line_span,
                .is_dirty = false,
            });
        }

        for (part.headers.items) |*h| {
            h.value = try headerlib.Header.unfold(self.doc.arena.allocator(), h.raw_value);
        }

        // RFC 2045 Sections 5 & 6: Content-Type and Content-Transfer-Encoding are single-occurrence
        // headers; duplicates are a primary MIME smuggling vector.
        try self.checkDuplicateSingletonHeader(part, "Content-Type", "duplicate Content-Type header");
        try self.checkDuplicateSingletonHeader(part, "Content-Transfer-Encoding", "duplicate Content-Transfer-Encoding header");

        part.raw_span = .{ .offset = base_offset, .len = bytes.len, .valid = true };
        part.header_span = .{ .offset = base_offset, .len = header_end, .valid = true };
        part.body_span = .{ .offset = base_offset + body_start, .len = bytes.len - body_start, .valid = true };
        part.dirty = false;
        part.headers_dirty = false;
        part.body_dirty = false;

        const body_slice = bytes[body_start..];
        const body_base_offset = base_offset + body_start;

        if (part.findHeader("Content-Type", 0)) |ct_idx| {
            const ct_header = part.headers.items[ct_idx];
            if (headerlib.Header.parseMediaType(ct_header.value)) |mt| {
                if (std.ascii.eqlIgnoreCase(mt.typ, "multipart")) {
                    const param_opt = headerlib.Header.findParam(ct_header.value, "boundary");
                    const resolved_b: []const u8 = if (param_opt) |param| blk: {
                        if (param.quoted and param.has_escaped_chars) {
                            break :blk try headerlib.Header.unescapeQuoted(self.doc.arena.allocator(), param.value);
                        }
                        break :blk param.value;
                    } else "";
                    const missing_or_len = param_opt == null or
                        resolved_b.len == 0 or
                        resolved_b.len > 70;
                    const bad_strict_syntax = param_opt != null and
                        (param_opt.?.unterminated_quote or !doclib.Part.isValidBoundary(resolved_b));

                    if (missing_or_len or (self.opts.mode == .strict and bad_strict_syntax)) {
                        if (self.opts.mode == .strict) {
                            return self.fail(Error.InvalidSyntax, ct_header.span.offset, "multipart Content-Type missing valid boundary parameter");
                        }
                        self.doc.addDiagnostic(.{
                            .code = .malformed_header,
                            .severity = .warning,
                            .span = ct_header.span,
                            .message = "multipart Content-Type missing valid boundary parameter",
                            .part = part,
                        }) catch return Error.OutOfMemory;
                    } else {
                        if (bad_strict_syntax) {
                            self.doc.addDiagnostic(.{
                                .code = .malformed_header,
                                .severity = .warning,
                                .span = ct_header.span,
                                .message = "multipart boundary violates RFC 2046 bchars syntax",
                                .part = part,
                            }) catch return Error.OutOfMemory;
                        }
                        try self.checkCompositeCte(part);
                        part.kind = .multipart;
                        part.boundary = resolved_b;
                        part.body = .empty;
                        return self.parseMultipartBody(part, body_base_offset, body_slice, depth);
                    }
                } else if (std.ascii.eqlIgnoreCase(mt.typ, "message") and std.ascii.eqlIgnoreCase(mt.sub, "rfc822")) {
                    // RFC 2045 Section 6.4 forbids base64/quoted-printable on message/rfc822.
                    try self.checkCompositeCte(part);
                    if (self.opts.recursive_message) {
                        part.kind = .message;
                        part.body = .empty;
                        if (body_slice.len > 0) {
                            const child = try self.attachParsedChild(part);
                            try self.parseEntity(child, body_base_offset, body_slice, depth + 1);
                        }
                        return;
                    }
                } else if (std.ascii.eqlIgnoreCase(mt.typ, "message") and std.ascii.eqlIgnoreCase(mt.sub, "global")) {
                    // RFC 6532 Sections 3.5 & 3.7: message/global permits any CTE (including base64/quoted-printable).
                    // Only recurse into unencoded (identity CTE) message/global payloads; keep encoded ones as .leaf.
                    const cte = part.cte();
                    if (self.opts.recursive_message and cte != .cte_base64 and cte != .cte_quoted_printable) {
                        part.kind = .message;
                        part.body = .empty;
                        if (body_slice.len > 0) {
                            const child = try self.attachParsedChild(part);
                            try self.parseEntity(child, body_base_offset, body_slice, depth + 1);
                        }
                        return;
                    }
                }
            }
        } else if (part.parent) |parent| {
            // RFC 2046 Section 5.1.5: inside multipart/digest, an untyped child defaults to message/rfc822.
            if (parent.isMultipartDigest()) {
                try self.checkCompositeCte(part);
                if (self.opts.recursive_message) {
                    part.kind = .message;
                    part.body = .empty;
                    if (body_slice.len > 0) {
                        const child = try self.attachParsedChild(part);
                        try self.parseEntity(child, body_base_offset, body_slice, depth + 1);
                    }
                    return;
                }
            }
        }

        part.body = if (body_slice.len == 0) .empty else .{ .raw = body_slice };
    }

    fn parseMultipartBody(
        self: *Parser,
        part: *doclib.Part,
        body_base_offset: usize,
        body: []const u8,
        depth: u32,
    ) Error!void {
        if (self.opts.max_depth > 0 and depth > self.opts.max_depth) {
            return self.fail(Error.LimitExceeded, body_base_offset, "max_depth limit exceeded");
        }

        const boundary = part.boundary;

        var pos: usize = 0;
        var prev_eol_len: usize = 0;
        var in_part = false;
        var child_start: usize = 0;
        var saw_closing = false;

        while (pos < body.len) {
            const line_start = pos;
            const lf_opt = std.mem.findScalarPos(u8, body, pos, '\n');
            var content_end: usize = undefined;
            var next_pos: usize = undefined;
            var eol_len: usize = 0;

            if (lf_opt) |lf_idx| {
                if (lf_idx > line_start and body[lf_idx - 1] == '\r') {
                    content_end = lf_idx - 1;
                    eol_len = 2;
                } else {
                    content_end = lf_idx;
                    eol_len = 1;
                }
                next_pos = lf_idx + 1;
            } else {
                content_end = body.len;
                next_pos = body.len;
                eol_len = 0;
            }

            const line_content = body[line_start..content_end];
            pos = next_pos;

            if (std.mem.startsWith(u8, line_content, "--") and std.mem.startsWith(u8, line_content[2..], boundary)) {
                const after = line_content[2 + boundary.len ..];
                if (std.mem.startsWith(u8, after, "--") and isOnlyLinearWs(after[2..])) {
                    // --<boundary>-- (closing delimiter)
                    if (!in_part) {
                        part.preamble = body[0 .. line_start - prev_eol_len];
                    } else {
                        const child_end = if (line_start >= child_start + prev_eol_len) line_start - prev_eol_len else child_start;
                        const child = try self.attachParsedChild(part);
                        try self.parseEntity(child, body_base_offset + child_start, body[child_start..child_end], depth + 1);
                    }

                    part.epilogue = body[next_pos..];
                    saw_closing = true;
                    break;
                } else if (isOnlyLinearWs(after)) {
                    // --<boundary> (opening / separator delimiter)
                    if (!in_part) {
                        part.preamble = body[0 .. line_start - prev_eol_len];
                        in_part = true;
                        child_start = next_pos;
                    } else {
                        const child_end = if (line_start >= child_start + prev_eol_len) line_start - prev_eol_len else child_start;
                        const child = try self.attachParsedChild(part);
                        try self.parseEntity(child, body_base_offset + child_start, body[child_start..child_end], depth + 1);
                        child_start = next_pos;
                    }
                }
            }

            prev_eol_len = eol_len;
        }

        if (!saw_closing) {
            if (self.opts.mode == .strict and !self.opts.allow_missing_close_boundary) {
                return self.fail(Error.InvalidSyntax, body_base_offset + body.len, "multipart entity missing closing boundary delimiter");
            }
            if (in_part) {
                const child = try self.attachParsedChild(part);
                try self.parseEntity(child, body_base_offset + child_start, body[child_start..], depth + 1);
            }
            if (!self.opts.allow_missing_close_boundary) {
                self.doc.addDiagnostic(.{
                    .code = .missing_closing_boundary,
                    .severity = .warning,
                    .span = part.body_span,
                    .message = "multipart entity missing closing boundary delimiter",
                    .part = part,
                }) catch return Error.OutOfMemory;
            }
        }
    }

    fn checkDuplicateSingletonHeader(
        self: *Parser,
        part: *const doclib.Part,
        name: []const u8,
        msg: []const u8,
    ) Error!void {
        const first = part.findHeader(name, 0) orelse return;
        var dup_opt = part.findHeader(name, first + 1);
        while (dup_opt) |dup_idx| {
            const dup_h = part.headers.items[dup_idx];
            if (self.opts.mode == .strict) {
                return self.fail(Error.InvalidSyntax, dup_h.span.offset, msg);
            }
            self.doc.addDiagnostic(.{
                .code = .malformed_header,
                .severity = .warning,
                .span = dup_h.span,
                .message = msg,
                .part = part,
            }) catch return Error.OutOfMemory;
            dup_opt = part.findHeader(name, dup_idx + 1);
        }
    }

    fn checkCompositeCte(self: *Parser, part: *doclib.Part) Error!void {
        const cte = part.cte();
        if (cte == .cte_base64 or cte == .cte_quoted_printable) {
            if (self.opts.mode == .strict) {
                return self.fail(Error.InvalidSyntax, part.header_span.offset, "composite entity cannot use base64 or quoted-printable CTE");
            }
            self.doc.addDiagnostic(.{
                .code = .illegal_composite_cte,
                .severity = .warning,
                .span = part.header_span,
                .message = "composite entity cannot use base64 or quoted-printable CTE",
                .part = part,
            }) catch return Error.OutOfMemory;
        }
    }

    fn attachParsedChild(self: *Parser, parent: *doclib.Part) Error!*doclib.Part {
        if (self.opts.max_parts > 0 and self.part_count >= self.opts.max_parts) {
            return self.fail(Error.LimitExceeded, parent.body_span.offset, "max_parts limit exceeded");
        }
        self.part_count += 1;

        const child = self.doc.createPart(.leaf) catch |e| return switch (e) {
            error.OutOfMemory => Error.OutOfMemory,
            else => Error.InvalidArgument,
        };
        child.parent = parent;
        try parent.children.append(self.doc.arena.allocator(), child);
        return child;
    }

    fn isOnlyLinearWs(s: []const u8) bool {
        for (s) |c| {
            if (c != ' ' and c != '\t') {
                return false;
            }
        }
        return true;
    }

    // Scans a single line starting at `pos` in `bytes`.
    pub fn nextLine(
        self: *Parser,
        bytes: []const u8,
        pos: usize,
        base_offset: usize,
        part: ?*const doclib.Part,
    ) Error!Line {
        var idx = pos;
        var has_bare_cr = false;
        var has_bare_lf = false;
        var content_end = bytes.len;
        var next_pos = bytes.len;

        while (idx < bytes.len) {
            if (bytes[idx] == '\n') {
                const has_cr_before_lf = idx > pos and bytes[idx - 1] == '\r';
                if (has_cr_before_lf) {
                    content_end = idx - 1;
                } else {
                    content_end = idx;
                    has_bare_lf = true;
                }
                next_pos = idx + 1;
                break;
            }

            if (bytes[idx] == '\r') {
                if (idx + 1 >= bytes.len or bytes[idx + 1] != '\n') {
                    has_bare_cr = true;
                }
            }

            idx += 1;
        }

        const content = bytes[pos..content_end];
        const line_span = abi_types.PantoSpan{
            .offset = base_offset + pos,
            .len = next_pos - pos,
            .valid = true,
        };

        if (has_bare_lf and !self.opts.allow_bare_lf) {
            if (self.opts.mode == .strict) {
                return self.fail(Error.InvalidSyntax, line_span.offset, "line feed (LF) missing CR");
            } else {
                self.doc.addDiagnostic(.{
                    .code = .bare_lf,
                    .severity = .warning,
                    .span = line_span,
                    .message = "line feed (LF) missing CR",
                    .part = part,
                }) catch return Error.OutOfMemory;
            }
        }

        if (has_bare_cr) {
            if (self.opts.mode == .strict) {
                return self.fail(Error.InvalidSyntax, line_span.offset, "found bare CR inside line");
            } else {
                self.doc.addDiagnostic(.{
                    .code = .bare_cr,
                    .severity = .warning,
                    .span = line_span,
                    .message = "found bare CR inside line",
                    .part = part,
                }) catch return Error.OutOfMemory;
            }
        }

        if (content.len > self.opts.effectiveMaxLineBytes()) {
            if (self.opts.mode == .strict) {
                return self.fail(Error.LimitExceeded, line_span.offset, "line length exceeded");
            } else {
                self.doc.addDiagnostic(.{
                    .code = .line_too_long,
                    .severity = .warning,
                    .span = line_span,
                    .message = "line length exceeded",
                    .part = part,
                }) catch return Error.OutOfMemory;
            }
        }

        return .{
            .content = content,
            .start = pos,
            .next_pos = next_pos,
        };
    }
};

test "Parser parses leaf message with lossless round-trip and surgical edit" {
    const serializerlib = @import("serializer.zig");
    const writerlib = @import("writer.zig");

    const raw =
        "x-custom:   verbatim\r\n" ++
        "Subject: hello\r\n" ++
        " world\r\n" ++
        "\t!\r\n" ++
        "\r\n" ++
        "RAW BODY\r\n";

    const doc = try parse(raw, .{}, false, null);
    defer doc.destroy();

    try std.testing.expectEqual(@as(usize, 2), doc.root.headers.items.len);
    try std.testing.expectEqualStrings("x-custom", doc.root.headers.items[0].name);
    try std.testing.expectEqualStrings("verbatim", doc.root.headers.items[0].value);
    try std.testing.expectEqualStrings("Subject", doc.root.headers.items[1].name);
    try std.testing.expectEqualStrings("hello\r\n world\r\n\t!", doc.root.headers.items[1].raw_value);
    try std.testing.expectEqualStrings("hello world\t!", doc.root.headers.items[1].value);
    try std.testing.expectEqualStrings("RAW BODY\r\n", doc.root.bodyRaw());
    try std.testing.expect(!doc.root.dirty);

    const Sink = struct {
        buf: [512]u8 = @splat(0),
        len: usize = 0,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }
    };

    // 1. Byte-for-byte lossless round-trip
    var sink1 = Sink{};
    var w1 = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink1,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc, .{}, &w1);
    try std.testing.expectEqualStrings(raw, sink1.buf[0..sink1.len]);

    // 2. Surgical edit: adding a header preserves original header spacing, folding, and body verbatim
    try doc.root.addHeader("X-Added", "1");
    var sink2 = Sink{};
    var w2 = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink2,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc, .{}, &w2);
    try std.testing.expectEqualStrings(
        "x-custom:   verbatim\r\n" ++
            "Subject: hello\r\n" ++
            " world\r\n" ++
            "\t!\r\n" ++
            "X-Added: 1\r\n" ++
            "\r\n" ++
            "RAW BODY\r\n",
        sink2.buf[0..sink2.len],
    );
}

test "Parser strict vs lenient diagnostics and DoS limits" {
    // Bare LF fails in strict mode unless allow_bare_lf is set; records diagnostic in lenient mode
    const bare_lf_msg = "Subject: hi\n\nbody";
    try std.testing.expectError(Error.InvalidSyntax, parse(bare_lf_msg, .{ .mode = .strict }, true, null));

    const doc_allow = try parse(bare_lf_msg, .{ .mode = .strict, .allow_bare_lf = true }, true, null);
    defer doc_allow.destroy();
    try std.testing.expectEqual(@as(usize, 0), doc_allow.diagnostics.items.len);

    const doc_lenient = try parse(bare_lf_msg, .{ .mode = .lenient }, true, null);
    defer doc_lenient.destroy();
    try std.testing.expect(doc_lenient.diagnostics.items.len >= 1);
    try std.testing.expectEqual(abi_types.PantoDiagCode.bare_lf, doc_lenient.diagnostics.items[0].code);

    // Malformed header (missing ':') fails in strict, skipped with diagnostic in lenient
    const malformed = "not a header\r\nSubject: ok\r\n\r\nhi";
    try std.testing.expectError(Error.InvalidSyntax, parse(malformed, .{ .mode = .strict }, true, null));
    const doc_mal = try parse(malformed, .{ .mode = .lenient }, true, null);
    defer doc_mal.destroy();
    try std.testing.expectEqual(@as(usize, 1), doc_mal.root.headers.items.len);
    try std.testing.expectEqualStrings("Subject", doc_mal.root.headers.items[0].name);
    try std.testing.expectEqual(abi_types.PantoDiagCode.malformed_header, doc_mal.diagnostics.items[0].code);

    // DoS limits
    try std.testing.expectError(Error.LimitExceeded, parse(malformed, .{ .max_total_bytes = 5 }, true, null));
    try std.testing.expectError(Error.LimitExceeded, parse("A: 1\r\nB: 2\r\n\r\n", .{ .max_headers_per_part = 1 }, true, null));
    try std.testing.expectError(Error.LimitExceeded, parse("A: 1\r\nB: 2\r\n\r\n", .{ .max_header_bytes = 8 }, true, null));
}

test "Parser parses multipart with preamble, epilogue, nested multiparts, and surgical edits" {
    const serializerlib = @import("serializer.zig");
    const writerlib = @import("writer.zig");

    const raw =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/mixed; boundary=\"outer\"\r\n" ++
        "\r\n" ++
        "Preamble text\r\n" ++
        "--outer\r\n" ++
        "Content-Type: multipart/alternative; boundary=inner\r\n" ++
        "\r\n" ++
        "--inner\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "plain body\r\n" ++
        "--inner\r\n" ++
        "x-keep:   spacing\r\n" ++
        "Content-Type: text/html\r\n" ++
        "\r\n" ++
        "<p>html</p>\r\n" ++
        "--inner--\r\n" ++
        "--outer\r\n" ++
        "Content-Type: application/octet-stream\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "YWJj\r\n" ++
        "--outer--\r\n" ++
        "Epilogue text";

    const doc = try parse(raw, .{ .mode = .strict }, false, null);
    defer doc.destroy();

    try std.testing.expectEqual(abi_types.PantoPartKind.multipart, doc.root.kind);
    try std.testing.expectEqualStrings("outer", doc.root.boundary);
    try std.testing.expectEqualStrings("Preamble text", doc.root.preamble);
    try std.testing.expectEqualStrings("Epilogue text", doc.root.epilogue);
    try std.testing.expectEqual(@as(usize, 2), doc.root.children.items.len);
    try std.testing.expect(!doc.root.dirty);

    const alt = doc.root.children.items[0];
    try std.testing.expectEqual(abi_types.PantoPartKind.multipart, alt.kind);
    try std.testing.expectEqualStrings("inner", alt.boundary);
    try std.testing.expectEqual(@as(usize, 2), alt.children.items.len);
    try std.testing.expectEqualStrings("plain body", alt.children.items[0].bodyRaw());
    try std.testing.expectEqualStrings("<p>html</p>", alt.children.items[1].bodyRaw());

    const att = doc.root.children.items[1];
    try std.testing.expectEqual(abi_types.PantoPartKind.leaf, att.kind);
    try std.testing.expectEqualStrings("YWJj", att.bodyRaw());

    const Sink = struct {
        buf: [1024]u8 = @splat(0),
        len: usize = 0,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }
    };

    // 1. Byte-for-byte lossless round-trip
    var sink1 = Sink{};
    var w1 = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink1,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc, .{}, &w1);
    try std.testing.expectEqualStrings(raw, sink1.buf[0..sink1.len]);

    // 2. Surgical edit on inner plain leaf preserves sibling HTML's weird spacing & outer attachment verbatim
    try alt.children.items[0].setBodyRaw("UPDATED", .cte_7bit);
    var sink2 = Sink{};
    var w2 = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink2,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc, .{}, &w2);
    const edited = sink2.buf[0..sink2.len];
    try std.testing.expect(std.mem.indexOf(u8, edited, "UPDATED") != null);
    try std.testing.expect(std.mem.indexOf(u8, edited, "x-keep:   spacing\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, edited, "YWJj") != null);
}

test "Parser handles message/rfc822, missing closing boundary, max_depth, and max_parts" {
    const rfc822_msg =
        "Content-Type: message/rfc822\r\n" ++
        "\r\n" ++
        "Subject: Inner\r\n" ++
        "\r\n" ++
        "hello inner";

    // recursive_message = false -> stays leaf
    const doc_leaf = try parse(rfc822_msg, .{ .recursive_message = false }, true, null);
    defer doc_leaf.destroy();
    try std.testing.expectEqual(abi_types.PantoPartKind.leaf, doc_leaf.root.kind);

    // recursive_message = true -> promoted to .message with 1 child
    const doc_msg = try parse(rfc822_msg, .{ .recursive_message = true }, true, null);
    defer doc_msg.destroy();
    try std.testing.expectEqual(abi_types.PantoPartKind.message, doc_msg.root.kind);
    try std.testing.expectEqual(@as(usize, 1), doc_msg.root.children.items.len);
    try std.testing.expectEqualStrings("hello inner", doc_msg.root.children.items[0].bodyRaw());

    // Missing closing boundary
    const truncated =
        "Content-Type: multipart/mixed; boundary=\"b1\"\r\n" ++
        "\r\n" ++
        "--b1\r\n" ++
        "Subject: A\r\n" ++
        "\r\n" ++
        "truncated body";
    try std.testing.expectError(Error.InvalidSyntax, parse(truncated, .{ .mode = .strict }, true, null));

    const doc_trunc_allow = try parse(truncated, .{ .mode = .strict, .allow_missing_close_boundary = true }, true, null);
    defer doc_trunc_allow.destroy();
    try std.testing.expectEqual(@as(usize, 1), doc_trunc_allow.root.children.items.len);
    try std.testing.expectEqualStrings("truncated body", doc_trunc_allow.root.children.items[0].bodyRaw());

    const doc_trunc_lenient = try parse(truncated, .{ .mode = .lenient }, true, null);
    defer doc_trunc_lenient.destroy();
    try std.testing.expectEqual(@as(usize, 1), doc_trunc_lenient.root.children.items.len);
    try std.testing.expectEqual(@as(usize, 1), doc_trunc_lenient.diagnostics.items.len);
    try std.testing.expectEqual(abi_types.PantoDiagCode.missing_closing_boundary, doc_trunc_lenient.diagnostics.items[0].code);

    // max_depth and max_parts DoS limits
    const deep_msg =
        "Content-Type: message/rfc822\r\n" ++
        "\r\n" ++
        "Content-Type: message/rfc822\r\n" ++
        "\r\n" ++
        "Subject: TooDeep\r\n\r\nhi";
    try std.testing.expectError(Error.LimitExceeded, parse(deep_msg, .{ .recursive_message = true, .max_depth = 1 }, true, null));
    try std.testing.expectError(Error.LimitExceeded, parse(rfc822_msg, .{ .recursive_message = true, .max_parts = 1 }, true, null));
}

test "RFC regressions: message/global base64, comments in headers, folded NUL, and preamble blank line" {
    const serializerlib = @import("serializer.zig");
    const validatelib = @import("validate.zig");
    const writerlib = @import("writer.zig");

    // 1. RFC 6532 §3.5 & §3.7: message/global with base64 CTE is valid in strict mode,
    // stays .leaf (not parsed as raw headers), and validates with zero errors.
    const global_b64 =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: message/global (UTF-8)\r\n" ++
        "Content-Transfer-Encoding: base64 (RFC 6532)\r\n" ++
        "\r\n" ++
        "U3ViamVjdDogY2Fmw6kNCg0KaGk=";
    const doc_global = try parse(global_b64, .{ .mode = .strict, .recursive_message = true }, true, null);
    defer doc_global.destroy();
    try std.testing.expectEqual(abi_types.PantoPartKind.leaf, doc_global.root.kind);
    try std.testing.expectEqual(abi_types.PantoCTE.cte_base64, doc_global.root.cte());
    try std.testing.expectEqual(abi_types.PantoStatus.ok, validatelib.validateDoc(doc_global, null, null).status);

    // message/rfc822 with base64 is still forbidden per RFC 2045 §6.4 even with recursive_message = false
    const rfc822_b64 =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: message/rfc822\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "YWJj";
    try std.testing.expectError(Error.InvalidSyntax, parse(rfc822_b64, .{ .mode = .strict, .recursive_message = false }, true, null));
    const doc_822_lenient = try parse(rfc822_b64, .{ .mode = .lenient, .recursive_message = false }, true, null);
    defer doc_822_lenient.destroy();
    try std.testing.expectEqual(abi_types.PantoStatus.err_encoding_violation, validatelib.validateDoc(doc_822_lenient, null, null).status);

    // 2. RFC 5322 §2.2: folded continuation line with NUL fails in strict mode, records diagnostic in lenient
    const folded_nul = "Subject: line1\r\n bad\x00cont\r\n\r\nbody";
    try std.testing.expectError(Error.InvalidSyntax, parse(folded_nul, .{ .mode = .strict }, true, null));
    const doc_nul = try parse(folded_nul, .{ .mode = .lenient }, true, null);
    defer doc_nul.destroy();
    try std.testing.expect(doc_nul.diagnostics.items.len >= 1);
    try std.testing.expectEqual(abi_types.PantoDiagCode.malformed_header, doc_nul.diagnostics.items[0].code);

    // 3. RFC 2045 §5.1 & RFC 2046 §5.1.1: comments in Content-Type + preamble blank line preserved on dirty write
    const comment_mp =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/mixed (comment); (a; boundary=fake) boundary=real(end)\r\n" ++
        "\r\n" ++
        "Preamble line\r\n" ++
        "\r\n" ++
        "--real\r\n" ++
        "Content-Transfer-Encoding: base64 (comment)\r\n" ++
        "\r\n" ++
        "YWJj\r\n" ++
        "--real--";
    const doc_mp = try parse(comment_mp, .{ .mode = .strict }, false, null);
    defer doc_mp.destroy();
    try std.testing.expectEqual(abi_types.PantoPartKind.multipart, doc_mp.root.kind);
    try std.testing.expectEqualStrings("real", doc_mp.root.boundary);
    try std.testing.expectEqualStrings("Preamble line\r\n", doc_mp.root.preamble);
    try std.testing.expectEqual(@as(usize, 1), doc_mp.root.children.items.len);
    try std.testing.expectEqual(abi_types.PantoCTE.cte_base64, doc_mp.root.children.items[0].cte());

    // Mutate root header -> dirty serialize must still keep the blank line after "Preamble line\r\n"
    try doc_mp.root.addHeader("X-Test", "1");
    const Sink = struct {
        buf: [1024]u8 = @splat(0),
        len: usize = 0,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }
    };
    var sink = Sink{};
    var w = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc_mp, .{}, &w);
    try std.testing.expect(std.mem.indexOf(u8, sink.buf[0..sink.len], "Preamble line\r\n\r\n--real\r\n") != null);

    // 4. RFC 2046 Section 5.1.5: multipart/digest untyped child defaults to message/rfc822
    const digest =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/digest; boundary=\"dig\"\r\n" ++
        "\r\n" ++
        "--dig\r\n" ++
        "\r\n" ++
        "From: alice@example.com\r\n" ++
        "Subject: Item 1\r\n" ++
        "\r\n" ++
        "Digest item body\r\n" ++
        "--dig--";
    const doc_dig = try parse(digest, .{ .mode = .strict, .recursive_message = true }, true, null);
    defer doc_dig.destroy();
    try std.testing.expectEqual(abi_types.PantoPartKind.multipart, doc_dig.root.kind);
    try std.testing.expectEqual(@as(usize, 1), doc_dig.root.children.items.len);
    const dig_child = doc_dig.root.children.items[0];
    try std.testing.expectEqual(abi_types.PantoPartKind.message, dig_child.kind);
    try std.testing.expectEqual(@as(usize, 1), dig_child.children.items.len);
    try std.testing.expectEqualStrings("Digest item body", dig_child.children.items[0].bodyRaw());

    // 5. RFC 2046 Section 5.1.1: trailing space in boundary rejected in strict, warned in lenient
    const bad_b =
        "Content-Type: multipart/mixed; boundary=\"trail \"\r\n" ++
        "\r\n" ++
        "--trail \r\n" ++
        "\r\n" ++
        "hi\r\n" ++
        "--trail --";
    try std.testing.expectError(Error.InvalidSyntax, parse(bad_b, .{ .mode = .strict }, true, null));
    const doc_bad_b = try parse(bad_b, .{ .mode = .lenient }, true, null);
    defer doc_bad_b.destroy();
    try std.testing.expect(doc_bad_b.diagnostics.items.len >= 1);
    try std.testing.expectEqual(abi_types.PantoDiagCode.malformed_header, doc_bad_b.diagnostics.items[0].code);
}

test "fuzz Parser, Validator, and Lossless Round-Trip" {
    const serializerlib = @import("serializer.zig");
    const validatelib = @import("validate.zig");
    const writerlib = @import("writer.zig");

    const DynSink = struct {
        alloc: std.mem.Allocator,
        list: std.ArrayList(u8) = .empty,

        fn deinit(self: *@This()) void {
            self.list.deinit(self.alloc);
        }

        fn reset(self: *@This()) void {
            self.list.clearRetainingCapacity();
        }

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (len == 0) {
                return .ok;
            }
            self.list.appendSlice(self.alloc, data.?[0..len]) catch return .err_oom;
            return .ok;
        }

        fn pantoWriter(self: *@This()) abi_types.PantoWriter {
            return .{
                .struct_size = @sizeOf(abi_types.PantoWriter),
                .ctx = self,
                .write = &writeCb,
            };
        }
    };

    const Context = struct {
        fn testOne(_: @This(), smith: *std.testing.Smith) anyerror!void {
            var buf: [8192]u8 = undefined;
            const input = buf[0..smith.slice(&buf)];
            const lenient_opts: Options = .{
                .mode = .lenient,
                .recursive_message = true,
                .max_depth = 16,
                .max_parts = 256,
            };

            if (parse(input, lenient_opts, true, null)) |doc| {
                defer doc.destroy();

                _ = validatelib.validateDoc(doc, null, null);

                var sink = DynSink{ .alloc = std.testing.allocator };
                defer sink.deinit();
                var w = try writerlib.Writer.init(sink.pantoWriter());

                // Lossless write must either return an expected serializer error (e.g. illegal composite CTE)
                // or reproduce the exact input bytes verbatim.
                if (serializerlib.Serializer.writeDoc(doc, .{}, &w)) |_| {
                    try std.testing.expectEqualSlices(u8, input, sink.list.items);
                } else |_| {}

                // Canonical write must never panic.
                sink.reset();
                serializerlib.Serializer.writeDoc(doc, .{
                    .canonicalize = true,
                    .regenerate_colliding_boundary = true,
                }, &w) catch {};
            } else |_| {}

            // Strict mode must also never panic or leak.
            const strict_opts: Options = .{
                .mode = .strict,
                .recursive_message = true,
                .max_depth = 16,
                .max_parts = 256,
            };
            if (parse(input, strict_opts, true, null)) |sdoc| {
                sdoc.destroy();
            } else |_| {}
        }
    };

    try std.testing.fuzz(Context{}, Context.testOne, .{
        .corpus = &.{
            "",
            "Subject: Hi\r\n\r\nHello",
            "Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\n\r\nhi\r\n--b--",
            "Content-Type: multipart/digest; boundary=d\r\n\r\n--d\r\n\r\nSubject: A\r\n\r\nx\r\n--d--",
            "Content-Type: message/rfc822\r\n\r\nSubject: Inner\r\n\r\nbody",
            "Content-Type: message/global\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj",
        },
    });
}

test "VULN-02: duplicate Content-Type and Content-Transfer-Encoding smuggling" {
    const serializerlib = @import("serializer.zig");
    const validatelib = @import("validate.zig");
    const writerlib = @import("writer.zig");

    // 1. Duplicate Content-Type must fail in strict mode, warn in lenient mode, and fail validateDoc
    const dup_ct =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Type: multipart/mixed; boundary=\"smuggled\"\r\n" ++
        "\r\n" ++
        "plain or multipart?";
    try std.testing.expectError(Error.InvalidSyntax, parse(dup_ct, .{ .mode = .strict }, true, null));

    const doc_ct = try parse(dup_ct, .{ .mode = .lenient }, true, null);
    defer doc_ct.destroy();
    try std.testing.expect(doc_ct.diagnostics.items.len >= 1);
    try std.testing.expectEqual(abi_types.PantoDiagCode.malformed_header, doc_ct.diagnostics.items[0].code);
    try std.testing.expectEqual(abi_types.PantoStatus.err_invalid_header, validatelib.validateDoc(doc_ct, null, null).status);

    // 2. Duplicate Content-Transfer-Encoding must fail in strict mode, warn in lenient mode, and fail validateDoc
    const dup_cte =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Transfer-Encoding: 7bit\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "YWJj";
    try std.testing.expectError(Error.InvalidSyntax, parse(dup_cte, .{ .mode = .strict }, true, null));

    const doc_cte = try parse(dup_cte, .{ .mode = .lenient }, true, null);
    defer doc_cte.destroy();
    try std.testing.expect(doc_cte.diagnostics.items.len >= 1);
    try std.testing.expectEqual(abi_types.PantoDiagCode.malformed_header, doc_cte.diagnostics.items[0].code);
    try std.testing.expectEqual(abi_types.PantoStatus.err_invalid_header, validatelib.validateDoc(doc_cte, null, null).status);

    // 3. Serializer must not leave a stale colliding boundary on a duplicate Content-Type header
    const doc_mp = try doclib.Document.create(null, .multipart);
    defer doc_mp.destroy();
    try doc_mp.root.addHeader("Content-Type", "multipart/mixed; boundary=\"collide\"");
    try doc_mp.root.addHeader("Content-Type", "multipart/mixed; boundary=\"collide\"");
    try doc_mp.root.setBoundary("collide");

    const child = try doc_mp.createPart(.leaf);
    try child.setBodyRaw("body with --collide inside", .cte_7bit);
    try doc_mp.root.insertChild(0, child);

    const Sink = struct {
        buf: [1024]u8 = @splat(0),
        len: usize = 0,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }
    };
    var sink = Sink{};
    var w = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc_mp, .{ .regenerate_colliding_boundary = true }, &w);
    const out = sink.buf[0..sink.len];
    try std.testing.expect(std.mem.indexOf(u8, out, "boundary=\"----=_Part_00000001\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "boundary=\"collide\"") == null);
}

test "VULN-03: quoted-pair unescaping in multipart boundary parameter" {
    const serializerlib = @import("serializer.zig");
    const writerlib = @import("writer.zig");

    // Per RFC 5322 Section 3.2.1, "abc\:def" unescapes to "abc:def", so delimiter is "--abc:def".
    const msg =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/mixed; boundary=\"abc\\:def\"\r\n" ++
        "\r\n" ++
        "--abc:def\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "attached payload\r\n" ++
        "--abc:def--";

    const doc = try parse(msg, .{ .mode = .strict }, true, null);
    defer doc.destroy();

    try std.testing.expectEqual(abi_types.PantoPartKind.multipart, doc.root.kind);
    try std.testing.expectEqualStrings("abc:def", doc.root.boundary);
    try std.testing.expectEqual(@as(usize, 1), doc.root.children.items.len);
    try std.testing.expectEqualStrings("attached payload", doc.root.children.items[0].bodyRaw());

    // Lossless round-trip preserves original bytes verbatim
    const Sink = struct {
        buf: [512]u8 = @splat(0),
        len: usize = 0,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }
    };
    var sink = Sink{};
    var w = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc, .{}, &w);
    try std.testing.expectEqualStrings(msg, sink.buf[0..sink.len]);
}

test "VULN-04: header parameter and control-byte injection on dirty/canonical serialization" {
    const serializerlib = @import("serializer.zig");
    const writerlib = @import("writer.zig");

    const Sink = struct {
        buf: [1024]u8 = @splat(0),
        len: usize = 0,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }
    };

    // 1. Unquoted parameter value must stop at '"' and other tspecials (no parameter injection).
    const p = headerlib.Header.findParam("multipart/mixed; boundary=a\"; evil=\"1", "boundary").?;
    try std.testing.expectEqualStrings("a", p.value);

    // 2. Leniently parsed multipart with invalid boundary (contains bare CR).
    const bad_boundary_msg =
        "Content-Type: multipart/mixed; boundary=\"a\rb\"\r\n" ++
        "\r\n" ++
        "--a\rb\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "hello\r\n" ++
        "--a\rb--";

    const doc_b = try parse(bad_boundary_msg, .{ .mode = .lenient }, true, null);
    defer doc_b.destroy();

    // Mutate child to force non-fast-path multipart serialization.
    try doc_b.root.children.items[0].setBodyRaw("updated", .cte_7bit);

    // Without regeneration: must fail pre-flight with InvalidSyntax and 0 bytes written.
    var sink1 = Sink{};
    var w1 = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink1,
        .write = &Sink.writeCb,
    });
    try std.testing.expectError(error.InvalidSyntax, serializerlib.Serializer.writeDoc(doc_b, .{}, &w1));
    try std.testing.expectEqual(@as(usize, 0), sink1.len);

    // With regeneration: must replace invalid boundary with a clean generated one.
    var sink2 = Sink{};
    var w2 = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink2,
        .write = &Sink.writeCb,
    });
    try serializerlib.Serializer.writeDoc(doc_b, .{ .regenerate_colliding_boundary = true }, &w2);
    const out2 = sink2.buf[0..sink2.len];
    try std.testing.expect(std.mem.indexOf(u8, out2, "boundary=\"----=_Part_00000001\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out2, "a\rb") == null);

    // 3. Leniently parsed header with NUL / bare CR must be rejected pre-flight on canonicalize.
    const ctl_msg =
        "Subject: bad\x00header\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "body";

    const doc_ctl = try parse(ctl_msg, .{ .mode = .lenient }, true, null);
    defer doc_ctl.destroy();

    var sink3 = Sink{};
    var w3 = try writerlib.Writer.init(.{
        .struct_size = @sizeOf(abi_types.PantoWriter),
        .ctx = &sink3,
        .write = &Sink.writeCb,
    });
    try std.testing.expectError(error.InvalidSyntax, serializerlib.Serializer.writeDoc(doc_ctl, .{ .canonicalize = true }, &w3));
    try std.testing.expectEqual(@as(usize, 0), sink3.len);
}
