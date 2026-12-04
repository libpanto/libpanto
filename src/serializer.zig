const std = @import("std");
const doclib = @import("doc.zig");
const headerslib = @import("headers.zig");
const writerlib = @import("writer.zig");
const abi_types = @import("abi_types.zig");
const ctelib = @import("cte.zig");

pub const Error = error{
    InvalidArgument,
    InvalidState,
    InvalidSyntax,
    EncodingViolation,
    UnsupportedEncoding,
    BoundaryCollision,
    OutOfMemory,
    WriteFailed,
};

pub const Options = struct {
    canonicalize: bool = false,
    ensure_mime_version: bool = false,
    regenerate_colliding_boundary: bool = false,
    line_ending: abi_types.PantoLineEnding = .preserve,

    pub fn eol(self: Options) []const u8 {
        return switch (self.line_ending) {
            .preserve, .crlf => "\r\n",
            .lf => "\n",
            _ => "\r\n",
        };
    }
};

const BoundaryValue = struct {
    buf: [70]u8 = undefined,
    len: usize = 0,

    fn slice(self: *const BoundaryValue) []const u8 {
        return self.buf[0..self.len];
    }
};

const InlineBoundaryEntry = struct {
    part: *const doclib.Part,
    val: BoundaryValue,
};

/// Const-safe, per-serialization map of resolved multipart boundaries.
/// Uses a 32-entry stack buffer for typical emails (zero heap allocations)
/// and spills to an O(1) hash map when a document has >32 multipart entities.
const BoundaryMap = struct {
    inline_buf: [32]InlineBoundaryEntry = undefined,
    inline_len: usize = 0,
    heap: std.AutoHashMapUnmanaged(*const doclib.Part, BoundaryValue) = .empty,
    next_counter: u32 = 1,

    fn deinit(self: *BoundaryMap) void {
        self.heap.deinit(std.heap.smp_allocator);
    }

    fn get(self: *const BoundaryMap, part: *const doclib.Part) ?[]const u8 {
        for (self.inline_buf[0..self.inline_len]) |*entry| {
            if (entry.part == part) {
                return entry.val.slice();
            }
        }
        if (self.heap.getPtr(part)) |val_ptr| {
            return val_ptr.slice();
        }
        return null;
    }

    fn put(self: *BoundaryMap, part: *const doclib.Part, boundary: []const u8) Error!void {
        var val = BoundaryValue{ .len = boundary.len };
        @memcpy(val.buf[0..boundary.len], boundary);

        if (self.inline_len < self.inline_buf.len) {
            self.inline_buf[self.inline_len] = .{
                .part = part,
                .val = val,
            };
            self.inline_len += 1;
        } else {
            try self.heap.put(std.heap.smp_allocator, part, val);
        }
    }
};

pub const Serializer = struct {
    pub fn writeDoc(doc: *const doclib.Document, opts: Options, w: *writerlib.Writer) Error!void {
        var bmap = BoundaryMap{};
        defer bmap.deinit();
        try validatePart(doc.root, opts, true, &bmap);
        return writePartInner(doc.root, opts, true, &bmap, w);
    }

    pub fn writePart(part: *const doclib.Part, opts: Options, is_root: bool, w: *writerlib.Writer) Error!void {
        var bmap = BoundaryMap{};
        defer bmap.deinit();
        try validatePart(part, opts, is_root, &bmap);
        return writePartInner(part, opts, is_root, &bmap, w);
    }

    fn validatePart(part: *const doclib.Part, opts: Options, is_root: bool, bmap: *BoundaryMap) Error!void {
        if (part.destroyed) {
            return Error.InvalidState;
        }

        // RFC 2045 Section 6.4: composite types (multipart/*, message/*) cannot use base64 or quoted-printable.
        if (part.kind == .multipart or part.kind == .message) {
            const cte = part.cte();
            if (cte == .cte_base64 or cte == .cte_quoted_printable) {
                return Error.EncodingViolation;
            }
        }

        if (useFastPathWholePart(part, opts, is_root)) {
            return;
        }

        switch (part.kind) {
            .leaf => {
                try validateHeaders(part, "", opts, is_root);
                if (!opts.canonicalize and !part.body_dirty and part.body_span.valid) {
                    return;
                }
                switch (part.body) {
                    .empty, .raw => {},
                    .decoded => |bytes| {
                        var null_sink = NullSink{};
                        var nw = writerlib.Writer.init(null_sink.pantoWriter()) catch return Error.InvalidState;
                        try ctelib.encode(part.cte(), bytes, &nw);
                    },
                }
            },
            .message => {
                try validateHeaders(part, "", opts, is_root);
                if (part.children.items.len > 1) {
                    return Error.InvalidArgument;
                }
                if (part.children.items.len == 1) {
                    try validatePart(part.children.items[0], opts, false, bmap);
                }
            },
            .multipart => {
                // Post-order: resolve and cache all descendant boundaries first so
                // collision scanning at this level is strictly linear O(subtree) instead of O(2^D).
                for (part.children.items) |child| {
                    try validatePart(child, opts, false, bmap);
                }
                var boundary_buf: [70]u8 = undefined;
                const resolved = try resolveBoundary(part, opts, bmap, &boundary_buf);
                try validateHeaders(part, resolved, opts, is_root);
                try bmap.put(part, resolved);
            },
            _ => return Error.InvalidState,
        }
    }

    fn validateHeaders(part: *const doclib.Part, resolved_boundary: []const u8, opts: Options, is_root: bool) Error!void {
        const can_use_header_fast_path = useFastPathHeaders(part, opts, is_root) and
            (part.kind != .multipart or (part.boundary.len > 0 and std.mem.eql(u8, resolved_boundary, part.boundary) and contentTypeHasExactBoundary(part, resolved_boundary)));
        if (can_use_header_fast_path) {
            return;
        }

        var saw_content_type = false;
        for (part.headers.items) |h| {
            if (part.kind == .multipart and std.ascii.eqlIgnoreCase(h.name, "Content-Type")) {
                if (!saw_content_type) {
                    saw_content_type = true;
                    const existing = headerslib.Header.findParam(h.raw_value, "boundary");
                    if (existing) |range| {
                        if (paramMatchesBoundary(range, resolved_boundary) and !opts.canonicalize and opts.line_ending == .preserve and !h.is_dirty and h.span.valid) {
                            continue;
                        }
                        headerslib.Header.validateName(h.name) catch return Error.InvalidSyntax;
                        headerslib.Header.validateValue(h.raw_value[0..range.start]) catch return Error.InvalidSyntax;
                        headerslib.Header.validateValue(h.raw_value[range.end..]) catch return Error.InvalidSyntax;
                    } else {
                        headerslib.Header.validateName(h.name) catch return Error.InvalidSyntax;
                        const trimmed = std.mem.trimEnd(u8, h.raw_value, " \t\r\n");
                        headerslib.Header.validateValue(trimmed) catch return Error.InvalidSyntax;
                    }
                }
                continue;
            }

            if (!opts.canonicalize and opts.line_ending == .preserve and !h.is_dirty and h.span.valid) {
                continue;
            }

            headerslib.Header.validateName(h.name) catch return Error.InvalidSyntax;
            headerslib.Header.validateValue(h.raw_value) catch return Error.InvalidSyntax;
        }
    }

    fn writePartInner(
        part: *const doclib.Part,
        opts: Options,
        is_root: bool,
        bmap: ?*const BoundaryMap,
        w: *writerlib.Writer,
    ) Error!void {
        if (part.destroyed) {
            return Error.InvalidState;
        }

        if (useFastPathWholePart(part, opts, is_root)) {
            return w.writeAll(part.doc.source[part.raw_span.offset..][0..part.raw_span.len]);
        }

        var resolved_boundary: []const u8 = "";
        if (part.kind == .multipart) {
            if (bmap) |m| {
                resolved_boundary = m.get(part) orelse part.boundary;
            } else {
                resolved_boundary = part.boundary;
            }
        }

        // Write headers
        const can_use_header_fast_path = useFastPathHeaders(part, opts, is_root) and
            (part.kind != .multipart or (part.boundary.len > 0 and std.mem.eql(u8, resolved_boundary, part.boundary) and contentTypeHasExactBoundary(part, resolved_boundary)));

        if (can_use_header_fast_path) {
            try w.writeAll(part.doc.source[part.header_span.offset..][0..part.header_span.len]);
        } else {
            var saw_content_type = false;
            for (part.headers.items) |h| {
                if (part.kind == .multipart and std.ascii.eqlIgnoreCase(h.name, "Content-Type")) {
                    if (!saw_content_type) {
                        saw_content_type = true;
                        try writeContentTypeWithBoundary(h, resolved_boundary, opts, part.doc.source, w);
                    }
                    // Drop duplicate Content-Type headers on dirty/canonicalized multipart writes so
                    // a stale colliding boundary is never emitted on a second Content-Type line.
                    continue;
                } else if (!opts.canonicalize and opts.line_ending == .preserve and !h.is_dirty and h.span.valid) {
                    try w.writeAll(part.doc.source[h.span.offset..][0..h.span.len]);
                } else {
                    try w.writeAll(h.name);
                    try w.writeAll(": ");
                    try w.writeAll(h.raw_value);
                    try w.writeAll(opts.eol());
                }
            }

            if (part.kind == .multipart and !saw_content_type) {
                try w.writeAll("Content-Type: multipart/mixed; boundary=\"");
                try w.writeAll(resolved_boundary);
                try w.writeAll("\"");
                try w.writeAll(opts.eol());
            }

            if (is_root and opts.ensure_mime_version and part.findHeader("MIME-Version", 0) == null) {
                try w.writeAll("MIME-Version: 1.0");
                try w.writeAll(opts.eol());
            }
        }

        // Separate headers from the body
        try w.writeAll(opts.eol());

        // Write body
        switch (part.kind) {
            .leaf => {
                if (!opts.canonicalize and !part.body_dirty and part.body_span.valid) {
                    return try w.writeAll(part.doc.source[part.body_span.offset..][0..part.body_span.len]);
                }

                return switch (part.body) {
                    .empty => {},
                    .raw => |bytes| try w.writeAll(bytes),
                    .decoded => |bytes| try ctelib.encode(part.cte(), bytes, w),
                };
            },
            .message => {
                if (part.children.items.len == 0) {
                    return;
                }

                if (part.children.items.len == 1) {
                    return try writePartInner(part.children.items[0], opts, false, bmap, w);
                }
                return Error.InvalidArgument;
            },
            .multipart => {
                const eol = opts.eol();
                // RFC 2046 Section 5.1.1: multipart-body := [preamble CRLF] dash-boundary ...
                // The EOL preceding the first delimiter belongs to the delimiter, not preamble.
                if (part.preamble.len > 0) {
                    try w.writeAll(part.preamble);
                    try w.writeAll(eol);
                }

                for (part.children.items) |child| {
                    try w.writeAll("--");
                    try w.writeAll(resolved_boundary);
                    try w.writeAll(eol);
                    try writePartInner(child, opts, false, bmap, w);
                    try w.writeAll(eol);
                }

                try w.writeAll("--");
                try w.writeAll(resolved_boundary);
                try w.writeAll("--");

                if (part.epilogue.len > 0) {
                    try w.writeAll(eol);
                    try w.writeAll(part.epilogue);
                }
            },
            _ => return Error.InvalidState,
        }
    }

    fn resolveBoundary(part: *const doclib.Part, opts: Options, bmap: *BoundaryMap, buf: *[70]u8) Error![]const u8 {
        if (part.boundary.len > 0) {
            if (!doclib.Part.isValidBoundary(part.boundary)) {
                if (!opts.regenerate_colliding_boundary) {
                    return Error.InvalidSyntax;
                }
            } else {
                const collides = try boundaryCollidesWithMap(part, opts, bmap, part.boundary);
                if (!collides) {
                    return part.boundary;
                }
                if (!opts.regenerate_colliding_boundary) {
                    return Error.BoundaryCollision;
                }
            }
        }

        var attempts: u32 = 0;
        while (attempts < 100_000) : (attempts += 1) {
            const counter = bmap.next_counter;
            bmap.next_counter +%= 1;
            if (bmap.next_counter == 0) {
                bmap.next_counter = 1;
            }
            const candidate = std.fmt.bufPrint(buf, "----=_Part_{x:0>8}", .{counter}) catch return Error.InvalidState;
            if (!(try boundaryCollidesWithMap(part, opts, bmap, candidate))) {
                return candidate;
            }
        }
        return Error.BoundaryCollision;
    }

    pub fn boundaryCollides(part: *const doclib.Part, opts: Options, boundary: []const u8) Error!bool {
        return boundaryCollidesWithMap(part, opts, null, boundary);
    }

    fn boundaryCollidesWithMap(
        part: *const doclib.Part,
        opts: Options,
        bmap: ?*const BoundaryMap,
        boundary: []const u8,
    ) Error!bool {
        if (boundary.len == 0 or boundary.len > 70) {
            return Error.InvalidSyntax;
        }

        var needle_buf: [72]u8 = undefined;
        needle_buf[0] = '-';
        needle_buf[1] = '-';
        @memcpy(needle_buf[2..][0..boundary.len], boundary);
        const needle = needle_buf[0 .. 2 + boundary.len];

        var scanner = ContainsScanner{ .needle = needle };
        if (part.preamble.len > 0) {
            scanner.feed(part.preamble);
            if (scanner.found) {
                return true;
            }
        }

        for (part.children.items) |child| {
            scanner.resetTail();
            var w = writerlib.Writer.init(scanner.pantoWriter()) catch return Error.InvalidState;
            try writePartInner(child, opts, false, bmap, &w);
            if (scanner.found) {
                return true;
            }
        }
        return false;
    }

    fn paramMatchesBoundary(range: headerslib.Header.ParamMatch, boundary: []const u8) bool {
        if (range.quoted and range.has_escaped_chars) {
            return headerslib.Header.eqlUnescaped(range.value, boundary);
        }
        return std.mem.eql(u8, range.value, boundary);
    }

    fn contentTypeHasExactBoundary(part: *const doclib.Part, boundary: []const u8) bool {
        const idx = part.findHeader("Content-Type", 0) orelse return false;
        const h = part.headers.items[idx];
        const range = headerslib.Header.findParam(h.raw_value, "boundary") orelse return false;
        return paramMatchesBoundary(range, boundary);
    }

    fn writeContentTypeWithBoundary(
        h: headerslib.Header,
        boundary: []const u8,
        opts: Options,
        source: []const u8,
        w: *writerlib.Writer,
    ) Error!void {
        const existing = headerslib.Header.findParam(h.raw_value, "boundary");
        if (existing) |range| {
            if (paramMatchesBoundary(range, boundary) and !opts.canonicalize and opts.line_ending == .preserve and !h.is_dirty and h.span.valid) {
                return w.writeAll(source[h.span.offset..][0..h.span.len]);
            }
            try w.writeAll(h.name);
            try w.writeAll(": ");
            try w.writeAll(h.raw_value[0..range.start]);
            try w.writeAll("boundary=\"");
            try w.writeAll(boundary);
            try w.writeAll("\"");
            try w.writeAll(h.raw_value[range.end..]);
            try w.writeAll(opts.eol());
            return;
        }

        const trimmed = std.mem.trimEnd(u8, h.raw_value, " \t\r\n");
        try w.writeAll(h.name);
        try w.writeAll(": ");
        try w.writeAll(trimmed);
        if (trimmed.len > 0 and trimmed[trimmed.len - 1] == ';') {
            try w.writeAll(" boundary=\"");
        } else {
            try w.writeAll("; boundary=\"");
        }
        try w.writeAll(boundary);
        try w.writeAll("\"");
        try w.writeAll(opts.eol());
    }

    fn useFastPathWholePart(part: *const doclib.Part, opts: Options, is_root: bool) bool {
        const use_fast = !part.dirty and !opts.canonicalize and opts.line_ending == .preserve and part.raw_span.valid;
        if (!is_root) {
            return use_fast;
        }

        const mime_ok = !opts.ensure_mime_version or part.findHeader("MIME-Version", 0) != null;
        return use_fast and mime_ok;
    }

    fn useFastPathHeaders(part: *const doclib.Part, opts: Options, is_root: bool) bool {
        const use_fast = !opts.canonicalize and opts.line_ending == .preserve and !part.headers_dirty and part.header_span.valid;
        if (!is_root) {
            return use_fast;
        }

        const mime_ok = !opts.ensure_mime_version or part.findHeader("MIME-Version", 0) != null;
        return use_fast and mime_ok;
    }
};

const NullSink = struct {
    fn writeCb(_: ?*anyopaque, _: ?[*]const u8, _: usize) callconv(.c) abi_types.PantoStatus {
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

const ContainsScanner = struct {
    needle: []const u8,
    tail: [72]u8 = @splat(0),
    tail_len: usize = 0,
    found: bool = false,

    fn resetTail(self: *@This()) void {
        self.tail_len = 0;
    }

    fn feed(self: *@This(), chunk: []const u8) void {
        if (self.found or chunk.len == 0 or self.needle.len == 0) {
            return;
        }

        if (std.mem.indexOf(u8, chunk, self.needle) != null) {
            self.found = true;
            return;
        }

        const keep = self.needle.len - 1;
        if (keep == 0) {
            return;
        }

        if (self.tail_len > 0) {
            var window: [144]u8 = undefined;
            const prefix_len = @min(chunk.len, keep);
            @memcpy(window[0..self.tail_len], self.tail[0..self.tail_len]);
            @memcpy(window[self.tail_len..][0..prefix_len], chunk[0..prefix_len]);
            if (std.mem.indexOf(u8, window[0 .. self.tail_len + prefix_len], self.needle) != null) {
                self.found = true;
                return;
            }
        }

        if (chunk.len >= keep) {
            @memcpy(self.tail[0..keep], chunk[chunk.len - keep ..]);
            self.tail_len = keep;
        } else {
            const total = self.tail_len + chunk.len;
            if (total <= keep) {
                @memcpy(self.tail[self.tail_len..][0..chunk.len], chunk);
                self.tail_len = total;
            } else {
                const drop = total - keep;
                const remaining = self.tail_len - drop;
                std.mem.copyForwards(u8, self.tail[0..remaining], self.tail[drop..self.tail_len]);
                @memcpy(self.tail[remaining..][0..chunk.len], chunk);
                self.tail_len = keep;
            }
        }
    }

    fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        if (len > 0) {
            self.feed(data.?[0..len]);
        }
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

const TestSink = struct {
    buf: [2048]u8 = @splat(0),
    len: usize = 0,

    fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) abi_types.PantoStatus {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
        self.len += len;
        return .ok;
    }

    fn pantoWriter(self: *@This()) abi_types.PantoWriter {
        return .{
            .struct_size = @sizeOf(abi_types.PantoWriter),
            .ctx = self,
            .write = &writeCb,
        };
    }

    fn written(self: *const @This()) []const u8 {
        return self.buf[0..self.len];
    }
};

test "Serializer writes leaf parts with CTE encoding, line endings, and ensure_mime_version" {
    const doc = try doclib.Document.create(null, .leaf);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "text/plain; charset=utf-8");
    try doc.root.setBodyDecoded("foobar", .cte_base64);

    // Default CRLF + ensure_mime_version
    var sink1 = TestSink{};
    var w1 = try writerlib.Writer.init(sink1.pantoWriter());
    try Serializer.writeDoc(doc, .{ .ensure_mime_version = true }, &w1);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=utf-8\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "MIME-Version: 1.0\r\n" ++
            "\r\n" ++
            "Zm9vYmFy",
        sink1.written(),
    );

    // LF line ending without ensure_mime_version
    var sink2 = TestSink{};
    var w2 = try writerlib.Writer.init(sink2.pantoWriter());
    try Serializer.writeDoc(doc, .{ .line_ending = .lf }, &w2);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=utf-8\n" ++
            "Content-Transfer-Encoding: base64\n" ++
            "\n" ++
            "Zm9vYmFy",
        sink2.written(),
    );
}

test "Serializer writes encapsulated message/rfc822 parts" {
    const doc = try doclib.Document.create(null, .message);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "message/rfc822");

    const inner = try doc.createPart(.leaf);
    try inner.addHeader("Subject", "Inner");
    try inner.setBodyRaw("hello inner", .cte_7bit);
    try doc.root.insertChild(0, inner);

    var sink = TestSink{};
    var w = try writerlib.Writer.init(sink.pantoWriter());
    try Serializer.writeDoc(doc, .{}, &w);
    try std.testing.expectEqualStrings(
        "Content-Type: message/rfc822\r\n" ++
            "\r\n" ++
            "Subject: Inner\r\n" ++
            "Content-Transfer-Encoding: 7bit\r\n" ++
            "\r\n" ++
            "hello inner",
        sink.written(),
    );
}

test "Serializer lossless span fast paths vs canonicalize" {
    const doc = try doclib.Document.create(null, .leaf);
    defer doc.destroy();

    // Simulate a parsed document with non-canonical spacing/casing in source
    const raw_source = "x-custom:   verbatim\r\n\r\nRAW_BODY";
    doc.source = raw_source;
    try doc.root.addHeader("x-custom", "verbatim");
    doc.root.headers.items[0].span = .{ .offset = 0, .len = 22, .valid = true };
    doc.root.headers.items[0].is_dirty = false;
    doc.root.raw_span = .{ .offset = 0, .len = raw_source.len, .valid = true };
    doc.root.header_span = .{ .offset = 0, .len = 22, .valid = true };
    doc.root.body_span = .{ .offset = 24, .len = 8, .valid = true };
    doc.root.body = .{ .raw = "RAW_BODY" };
    doc.root.dirty = false;
    doc.root.headers_dirty = false;
    doc.root.body_dirty = false;

    // Clean whole-part fast path emits source verbatim
    var sink_clean = TestSink{};
    var w_clean = try writerlib.Writer.init(sink_clean.pantoWriter());
    try Serializer.writeDoc(doc, .{}, &w_clean);
    try std.testing.expectEqualStrings(raw_source, sink_clean.written());

    // Mutate headers only -> preserves clean header span + clean body span verbatim
    try doc.root.addHeader("X-Added", "1");
    var sink_hdr = TestSink{};
    var w_hdr = try writerlib.Writer.init(sink_hdr.pantoWriter());
    try Serializer.writeDoc(doc, .{}, &w_hdr);
    try std.testing.expectEqualStrings("x-custom:   verbatim\r\nX-Added: 1\r\n\r\nRAW_BODY", sink_hdr.written());

    // Canonicalize ignores cached spans and formats cleanly
    var sink_canon = TestSink{};
    var w_canon = try writerlib.Writer.init(sink_canon.pantoWriter());
    try Serializer.writeDoc(doc, .{ .canonicalize = true }, &w_canon);
    try std.testing.expectEqualStrings("x-custom: verbatim\r\nX-Added: 1\r\n\r\nRAW_BODY", sink_canon.written());
}

test "Serializer writes multipart with explicit boundary, preamble, epilogue, and nested children" {
    const doc = try doclib.Document.create(null, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/related; type=\"text/html\"");
    try doc.root.setBoundary("b123");
    try doc.root.setPreamble("Preamble text");
    try doc.root.setEpilogue("Epilogue text\r\n");

    const p1 = try doc.createPart(.leaf);
    try p1.addHeader("Content-Type", "text/html");
    try p1.setBodyRaw("<p>hi</p>", .cte_7bit);
    try doc.root.insertChild(0, p1);

    const p2 = try doc.createPart(.leaf);
    try p2.addHeader("Content-Type", "application/octet-stream");
    try p2.setBodyDecoded("abc", .cte_base64);
    try doc.root.insertChild(1, p2);

    var sink = TestSink{};
    var w = try writerlib.Writer.init(sink.pantoWriter());
    try Serializer.writeDoc(doc, .{ .ensure_mime_version = true }, &w);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/related; type=\"text/html\"; boundary=\"b123\"\r\n" ++
            "MIME-Version: 1.0\r\n" ++
            "\r\n" ++
            "Preamble text\r\n" ++
            "--b123\r\n" ++
            "Content-Type: text/html\r\n" ++
            "Content-Transfer-Encoding: 7bit\r\n" ++
            "\r\n" ++
            "<p>hi</p>\r\n" ++
            "--b123\r\n" ++
            "Content-Type: application/octet-stream\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "\r\n" ++
            "YWJj\r\n" ++
            "--b123--\r\n" ++
            "Epilogue text\r\n",
        sink.written(),
    );
}

test "Serializer detects boundary collision, auto-regenerates when enabled, and validates pre-flight" {
    const doc = try doclib.Document.create(null, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"collide\"");
    try doc.root.setBoundary("collide");

    const child = try doc.createPart(.leaf);
    try child.setBodyRaw("contains --collide inside body", .cte_7bit);
    try doc.root.insertChild(0, child);

    // Without regenerate_colliding_boundary -> fails pre-flight with 0 bytes written
    var sink_fail = TestSink{};
    var w_fail = try writerlib.Writer.init(sink_fail.pantoWriter());
    try std.testing.expectError(Error.BoundaryCollision, Serializer.writeDoc(doc, .{}, &w_fail));
    try std.testing.expectEqual(@as(usize, 0), sink_fail.len);

    // With regenerate_colliding_boundary -> picks fresh boundary and updates Content-Type on the fly
    var sink_regen = TestSink{};
    var w_regen = try writerlib.Writer.init(sink_regen.pantoWriter());
    try Serializer.writeDoc(doc, .{ .regenerate_colliding_boundary = true }, &w_regen);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.written(), "boundary=\"----=_Part_00000001\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.written(), "boundary=\"collide\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.written(), "----=_Part_00000001--") != null);

    // Illegal composite CTE (base64 on multipart) fails pre-flight with 0 bytes written
    try doc.root.setHeader("Content-Transfer-Encoding", "base64");
    var sink_cte = TestSink{};
    var w_cte = try writerlib.Writer.init(sink_cte.pantoWriter());
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc, .{ .regenerate_colliding_boundary = true }, &w_cte));
    try std.testing.expectEqual(@as(usize, 0), sink_cte.len);
}

test "Serializer auto-generates distinct boundaries for nested multiparts" {
    const doc = try doclib.Document.create(null, .multipart);
    defer doc.destroy();

    const inner = try doc.createPart(.multipart);
    try inner.addHeader("Content-Type", "multipart/alternative");

    const plain = try doc.createPart(.leaf);
    try plain.addHeader("Content-Type", "text/plain");
    try plain.setBodyRaw("hello", .cte_7bit);
    try inner.insertChild(0, plain);

    try doc.root.insertChild(0, inner);

    var sink = TestSink{};
    var w = try writerlib.Writer.init(sink.pantoWriter());
    try Serializer.writeDoc(doc, .{}, &w);

    const out = sink.written();
    // Inner picks 00000001; outer detects it in inner's output and bumps to 00000002
    try std.testing.expect(std.mem.indexOf(u8, out, "Content-Type: multipart/mixed; boundary=\"----=_Part_00000002\"\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Content-Type: multipart/alternative; boundary=\"----=_Part_00000001\"\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "------=_Part_00000001--\r\n------=_Part_00000002--") != null);
}

test "Serializer detects cross-chunk and preamble boundary collisions" {
    // 1. ContainsScanner sliding tail across small chunk boundaries
    var scanner = ContainsScanner{ .needle = "--abcdef" };
    scanner.feed("prefix -");
    try std.testing.expect(!scanner.found);
    scanner.feed("-abc");
    try std.testing.expect(!scanner.found);
    scanner.feed("def suffix");
    try std.testing.expect(scanner.found);

    // 2. Preamble collision fails pre-flight with 0 bytes written
    const doc = try doclib.Document.create(null, .multipart);
    defer doc.destroy();
    try doc.root.setBoundary("prehit");
    try doc.root.setPreamble("oops --prehit in preamble");

    var sink = TestSink{};
    var w = try writerlib.Writer.init(sink.pantoWriter());
    try std.testing.expectError(Error.BoundaryCollision, Serializer.writeDoc(doc, .{}, &w));
    try std.testing.expectEqual(@as(usize, 0), sink.len);
}

test "Serializer Content-Type boundary parameter edge cases" {
    // Unquoted, uppercase, quoted-fake, and trailing semicolon
    const doc = try doclib.Document.create(null, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/related; type=\"a; boundary=fake\"; BOUNDARY=old_unquoted; charset=utf-8");
    try doc.root.setBoundary("new_b");

    var sink1 = TestSink{};
    var w1 = try writerlib.Writer.init(sink1.pantoWriter());
    try Serializer.writeDoc(doc, .{}, &w1);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/related; type=\"a; boundary=fake\"; boundary=\"new_b\"; charset=utf-8\r\n" ++
            "\r\n" ++
            "--new_b--",
        sink1.written(),
    );

    // Trailing semicolon does not produce double ';;'
    try doc.root.setHeader("Content-Type", "multipart/mixed; ");
    var sink2 = TestSink{};
    var w2 = try writerlib.Writer.init(sink2.pantoWriter());
    try Serializer.writeDoc(doc, .{}, &w2);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/mixed; boundary=\"new_b\"\r\n" ++
            "\r\n" ++
            "--new_b--",
        sink2.written(),
    );
}

test "Serializer validates leaf decoded CTE pre-flight and honors explicit line_ending over cached spans" {
    // 1. Leaf decoded 8-bit bytes with 7bit CTE fails pre-flight with 0 bytes written
    const doc1 = try doclib.Document.create(null, .leaf);
    defer doc1.destroy();
    try doc1.root.addHeader("Subject", "Bad7Bit");
    doc1.root.body = .{ .decoded = "hello \x80 world" };

    var sink1 = TestSink{};
    var w1 = try writerlib.Writer.init(sink1.pantoWriter());
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc1, .{}, &w1));
    try std.testing.expectEqual(@as(usize, 0), sink1.len);

    // 2. Explicit line_ending = .lf overrides cached CRLF spans
    const doc2 = try doclib.Document.create(null, .leaf);
    defer doc2.destroy();
    const raw_source = "Subject: Hi\r\n\r\n";
    doc2.source = raw_source;
    try doc2.root.addHeader("Subject", "Hi");
    doc2.root.headers.items[0].span = .{ .offset = 0, .len = 13, .valid = true };
    doc2.root.headers.items[0].is_dirty = false;
    doc2.root.raw_span = .{ .offset = 0, .len = raw_source.len, .valid = true };
    doc2.root.header_span = .{ .offset = 0, .len = 13, .valid = true };
    doc2.root.dirty = false;
    doc2.root.headers_dirty = false;
    doc2.root.body_dirty = false;

    var sink2 = TestSink{};
    var w2 = try writerlib.Writer.init(sink2.pantoWriter());
    try Serializer.writeDoc(doc2, .{ .line_ending = .lf }, &w2);
    try std.testing.expectEqualStrings("Subject: Hi\n\n", sink2.written());
}

test "Serializer handles deep nested multiparts (depth=64) without exponential or factorial blowup" {
    const Helper = struct {
        fn buildNested(depth: usize, explicit_boundaries: bool) !*doclib.Document {
            const doc = try doclib.Document.create(null, .multipart);
            errdefer doc.destroy();

            var cur = doc.root;
            var d: usize = 0;
            while (d < depth) : (d += 1) {
                if (explicit_boundaries) {
                    var bbuf: [32]u8 = undefined;
                    const b = std.fmt.bufPrint(&bbuf, "b_{d:0>3}", .{d}) catch unreachable;
                    try cur.setBoundary(b);
                }

                if (d + 1 < depth) {
                    const next_mp = try doc.createPart(.multipart);
                    try cur.insertChild(0, next_mp);
                    cur = next_mp;
                } else {
                    const leaf = try doc.createPart(.leaf);
                    try leaf.setBodyRaw("hello world", .cte_7bit);
                    try cur.insertChild(0, leaf);
                }
            }
            return doc;
        }
    };

    // Depth 64 exercises both the 32-entry inline BoundaryMap and heap hash-map spillover.
    const doc_exp = try Helper.buildNested(64, true);
    defer doc_exp.destroy();
    var sink_exp = NullSink{};
    var w_exp = try writerlib.Writer.init(sink_exp.pantoWriter());
    try Serializer.writeDoc(doc_exp, .{ .canonicalize = true }, &w_exp);

    const doc_auto = try Helper.buildNested(64, false);
    defer doc_auto.destroy();
    var sink_auto = NullSink{};
    var w_auto = try writerlib.Writer.init(sink_auto.pantoWriter());
    try Serializer.writeDoc(doc_auto, .{}, &w_auto);
}
