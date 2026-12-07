//! Two-phase, const-safe MIME serializer.
//!
//! 1. Pre-flight validation & boundary resolution (`validatePart`): runs before
//!    any bytes are written to `w`, so invalid state, CTE encoding violations,
//!    or boundary collisions fail cleanly with 0 bytes emitted.
//! 2. Streaming emission (`writePartInner`): writes directly to `Writer` without
//!    buffering the whole message, using lossless span fast paths (`raw_span`,
//!    `header_span`, `h.span`, `body_span`) whenever parts are clean,
//!    `canonicalize == false`, and `line_ending == .preserve`.
//!
//! Serialization never mutates `Document` or `Part`; auto-generated or
//! regenerated boundaries live in a per-call `BoundaryMap`.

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

/// Serialization options.
/// `canonicalize = true` disables all raw-span fast paths so headers and bodies
/// are reformatted. `line_ending == .preserve` keeps original line endings on
/// untouched spans and uses `\r\n` for newly formatted headers and delimiters.
pub const Options = struct {
    canonicalize: bool = false,
    ensure_mime_version: bool = false,
    regenerate_colliding_boundary: bool = false,
    line_ending: abi_types.PantoLineEnding = .preserve,

    fn eol(self: Options) []const u8 {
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

// Const-safe, per-serialization map of resolved multipart boundaries.
// Uses a 32-entry stack buffer for typical emails (zero heap allocations)
// and spills to an O(1) hash map backed by the document's allocator when >32.
const BoundaryMap = struct {
    allocator: std.mem.Allocator,
    inline_buf: [32]InlineBoundaryEntry = undefined,
    inline_len: usize = 0,
    heap: std.AutoHashMapUnmanaged(*const doclib.Part, BoundaryValue) = .empty,
    next_counter: u32 = 1,

    fn deinit(self: *BoundaryMap) void {
        self.heap.deinit(self.allocator);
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
            try self.heap.put(self.allocator, part, val);
        }
    }
};

pub const Serializer = struct {
    /// Serializes `doc` starting from `doc.root` into `w`.
    /// Runs pre-flight validation first so non-I/O errors write 0 bytes; partial
    /// output can only occur if `w` itself fails with `WriteFailed` mid-stream.
    pub fn writeDoc(doc: *const doclib.Document, opts: Options, w: *writerlib.Writer) Error!void {
        var bmap = BoundaryMap{ .allocator = doc.backing };
        defer bmap.deinit();
        try validatePart(doc.root, opts, true, &bmap);
        return writePartInner(doc.root, opts, true, &bmap, w);
    }

    /// Serializes a single `part` subtree into `w` with the same pre-flight
    /// 0-bytes-on-error guarantee as `writeDoc()`. `is_root` controls whether
    /// `opts.ensure_mime_version` injects `MIME-Version: 1.0`.
    pub fn writePart(part: *const doclib.Part, opts: Options, is_root: bool, w: *writerlib.Writer) Error!void {
        var bmap = BoundaryMap{ .allocator = part.doc.backing };
        defer bmap.deinit();
        try validatePart(part, opts, is_root, &bmap);
        return writePartInner(part, opts, is_root, &bmap, w);
    }

    fn validatePart(part: *const doclib.Part, opts: Options, is_root: bool, bmap: *BoundaryMap) Error!void {
        if (part.destroyed) {
            return Error.InvalidState;
        }

        // RFC 2045 Section 6.4 + RFC 6532 Section 3.5: multipart/* and message/rfc822
        // cannot use base64 or quoted-printable; message/global permits any CTE.
        const is_restricted_composite = (part.kind == .multipart or part.kind == .message or part.isMessageRfc822()) and !part.isMessageGlobal();
        if (is_restricted_composite) {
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
                        var nw = writerlib.Writer.nullWriter();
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

    // Validates headers that will be formatted (non-fast-path), including the
    // slices around a rewritten `boundary=` parameter, so leniently parsed
    // invalid header bytes cannot cause header injection on output.
    fn validateHeaders(part: *const doclib.Part, resolved_boundary: []const u8, opts: Options, is_root: bool) Error!void {
        if (canUseHeaderBlockFastPath(part, resolved_boundary, opts, is_root)) {
            return;
        }

        var saw_content_type = false;
        for (part.headers.items) |h| {
            if (part.kind == .multipart and std.ascii.eqlIgnoreCase(h.name, "Content-Type")) {
                if (!saw_content_type) {
                    saw_content_type = true;
                    const existing = findBoundaryParam(h.raw_value);
                    if (existing) |match| {
                        if (boundaryMatchEquals(match, resolved_boundary) and canUseSingleHeaderFastPath(h, opts)) {
                            continue;
                        }
                        headerslib.Header.validateName(h.name) catch return Error.InvalidSyntax;
                        headerslib.Header.validateValue(h.raw_value[0..match.range.start]) catch return Error.InvalidSyntax;
                        headerslib.Header.validateValue(h.raw_value[match.range.end..]) catch return Error.InvalidSyntax;
                    } else {
                        headerslib.Header.validateName(h.name) catch return Error.InvalidSyntax;
                        const trimmed = std.mem.trimEnd(u8, h.raw_value, " \t\r\n");
                        headerslib.Header.validateValue(trimmed) catch return Error.InvalidSyntax;
                    }
                }
                continue;
            }

            if (canUseSingleHeaderFastPath(h, opts)) {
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

        try writeHeaders(part, resolved_boundary, opts, is_root, w);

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
                    .decoded => |bytes| try ctelib.encodeWithEol(part.cte(), bytes, opts.eol(), w),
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
                if (part.preamble.len > 0 or part.has_preamble_eol) {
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
                    const close_eol = if (opts.line_ending == .preserve and part.closing_eol.len > 0) part.closing_eol else eol;
                    try w.writeAll(close_eol);
                    try w.writeAll(part.epilogue);
                } else if (part.closing_eol.len > 0) {
                    const close_eol = if (opts.line_ending == .preserve) part.closing_eol else eol;
                    try w.writeAll(close_eol);
                }
            },
            _ => return Error.InvalidState,
        }
    }

    fn writeHeaders(
        part: *const doclib.Part,
        resolved_boundary: []const u8,
        opts: Options,
        is_root: bool,
        w: *writerlib.Writer,
    ) Error!void {
        if (canUseHeaderBlockFastPath(part, resolved_boundary, opts, is_root)) {
            return w.writeAll(part.doc.source[part.header_span.offset..][0..part.header_span.len]);
        }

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
            } else if (canUseSingleHeaderFastPath(h, opts)) {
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

    /// Checks whether `--<boundary>` appears in `part`'s preamble or any
    /// serialized child output, streaming through `ContainsScanner` without
    /// buffering child bytes. Shared with `validate.zig`.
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
            // Reset tail between preamble/children so bytes at the end of one
            // section plus the start of the next cannot trigger a false match.
            scanner.resetTail();
            var w = writerlib.Writer.init(scanner.pantoWriter()) catch return Error.InvalidState;
            try writePartInner(child, opts, false, bmap, &w);
            if (scanner.found) {
                return true;
            }
        }
        return false;
    }

    const BoundaryParamMatch = struct {
        range: headerslib.Header.ParamMatch,
        is_rfc2231_ext: bool,
    };

    fn findBoundaryParam(raw_value: []const u8) ?BoundaryParamMatch {
        if (headerslib.Header.findParam(raw_value, "boundary")) |range| {
            return .{ .range = range, .is_rfc2231_ext = false };
        }
        if (headerslib.Header.findParam(raw_value, "boundary*")) |range| {
            return .{ .range = range, .is_rfc2231_ext = true };
        }
        return null;
    }

    fn boundaryMatchEquals(match: BoundaryParamMatch, boundary: []const u8) bool {
        if (match.is_rfc2231_ext) {
            return headerslib.Header.eqlRfc2231Extended(match.range, boundary);
        }
        if (match.range.quoted and match.range.has_escaped_chars) {
            return headerslib.Header.eqlUnescaped(match.range.value, boundary);
        }
        return std.mem.eql(u8, match.range.value, boundary);
    }

    fn contentTypeHasExactBoundary(part: *const doclib.Part, boundary: []const u8) bool {
        const idx = part.findHeader("Content-Type", 0) orelse return false;
        const h = part.headers.items[idx];
        const match = findBoundaryParam(h.raw_value) orelse return false;
        return boundaryMatchEquals(match, boundary);
    }

    fn writeContentTypeWithBoundary(
        h: headerslib.Header,
        boundary: []const u8,
        opts: Options,
        source: []const u8,
        w: *writerlib.Writer,
    ) Error!void {
        const existing = findBoundaryParam(h.raw_value);
        if (existing) |match| {
            if (boundaryMatchEquals(match, boundary) and canUseSingleHeaderFastPath(h, opts)) {
                return w.writeAll(source[h.span.offset..][0..h.span.len]);
            }
            try w.writeAll(h.name);
            try w.writeAll(": ");
            try w.writeAll(h.raw_value[0..match.range.start]);
            try w.writeAll("boundary=\"");
            try w.writeAll(boundary);
            try w.writeAll("\"");
            try w.writeAll(h.raw_value[match.range.end..]);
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

    fn mimeVersionSatisfied(part: *const doclib.Part, opts: Options, is_root: bool) bool {
        if (!is_root) {
            return true;
        }
        return !opts.ensure_mime_version or part.findHeader("MIME-Version", 0) != null;
    }

    fn useFastPathWholePart(part: *const doclib.Part, opts: Options, is_root: bool) bool {
        return !part.dirty and !opts.canonicalize and opts.line_ending == .preserve and part.raw_span.valid and mimeVersionSatisfied(part, opts, is_root);
    }

    fn canUseHeaderBlockFastPath(part: *const doclib.Part, resolved_boundary: []const u8, opts: Options, is_root: bool) bool {
        if (opts.canonicalize or opts.line_ending != .preserve or part.headers_dirty or !part.header_span.valid) {
            return false;
        }
        if (!mimeVersionSatisfied(part, opts, is_root)) {
            return false;
        }
        if (part.kind == .multipart) {
            return part.boundary.len > 0 and std.mem.eql(u8, resolved_boundary, part.boundary) and contentTypeHasExactBoundary(part, resolved_boundary);
        }
        return true;
    }

    fn canUseSingleHeaderFastPath(h: headerslib.Header, opts: Options) bool {
        return !opts.canonicalize and opts.line_ending == .preserve and !h.is_dirty and h.span.valid;
    }
};

// Streaming substring matcher used to detect `--<boundary>` across arbitrary
// write chunks with zero heap allocation. RFC 2046 caps boundaries at 70 bytes
// (`--<boundary>` <= 72), so retaining the last `needle.len - 1` bytes in `tail`
// (and stitching into `window[144]`) catches any split match.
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

test "Serializer writes leaf parts with CTE encoding, line endings, and ensure_mime_version" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "text/plain; charset=utf-8");
    try doc.root.setBodyDecoded("foobar", .cte_base64);

    // Default CRLF + ensure_mime_version
    var sink1 = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink1.deinit();
    var w1 = sink1.writer();
    try Serializer.writeDoc(doc, .{ .ensure_mime_version = true }, &w1);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=utf-8\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "MIME-Version: 1.0\r\n" ++
            "\r\n" ++
            "Zm9vYmFy",
        sink1.items(),
    );

    // LF line ending without ensure_mime_version
    var sink2 = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink2.deinit();
    var w2 = sink2.writer();
    try Serializer.writeDoc(doc, .{ .line_ending = .lf }, &w2);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=utf-8\n" ++
            "Content-Transfer-Encoding: base64\n" ++
            "\n" ++
            "Zm9vYmFy",
        sink2.items(),
    );
}

test "Serializer writes encapsulated message/rfc822 parts" {
    const doc = try doclib.Document.create(std.testing.allocator, .message);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "message/rfc822");

    const inner = try doc.createPart(.leaf);
    try inner.addHeader("Subject", "Inner");
    try inner.setBodyRaw("hello inner", .cte_7bit);
    try doc.root.insertChild(0, inner);

    var sink = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();
    try Serializer.writeDoc(doc, .{}, &w);
    try std.testing.expectEqualStrings(
        "Content-Type: message/rfc822\r\n" ++
            "\r\n" ++
            "Subject: Inner\r\n" ++
            "Content-Transfer-Encoding: 7bit\r\n" ++
            "\r\n" ++
            "hello inner",
        sink.items(),
    );
}

test "Serializer lossless span fast paths vs canonicalize" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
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
    var sink_clean = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_clean.deinit();
    var w_clean = sink_clean.writer();
    try Serializer.writeDoc(doc, .{}, &w_clean);
    try std.testing.expectEqualStrings(raw_source, sink_clean.items());

    // Mutate headers only -> preserves clean header span + clean body span verbatim
    try doc.root.addHeader("X-Added", "1");
    var sink_hdr = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_hdr.deinit();
    var w_hdr = sink_hdr.writer();
    try Serializer.writeDoc(doc, .{}, &w_hdr);
    try std.testing.expectEqualStrings("x-custom:   verbatim\r\nX-Added: 1\r\n\r\nRAW_BODY", sink_hdr.items());

    // Canonicalize ignores cached spans and formats cleanly
    var sink_canon = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_canon.deinit();
    var w_canon = sink_canon.writer();
    try Serializer.writeDoc(doc, .{ .canonicalize = true }, &w_canon);
    try std.testing.expectEqualStrings("x-custom: verbatim\r\nX-Added: 1\r\n\r\nRAW_BODY", sink_canon.items());
}

test "Serializer writes multipart with explicit boundary, preamble, epilogue, and nested children" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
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

    var sink = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();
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
        sink.items(),
    );
}

test "Serializer detects boundary collision, auto-regenerates when enabled, and validates pre-flight" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"collide\"");
    try doc.root.setBoundary("collide");

    const child = try doc.createPart(.leaf);
    try child.setBodyRaw("contains --collide inside body", .cte_7bit);
    try doc.root.insertChild(0, child);

    // Without regenerate_colliding_boundary -> fails pre-flight with 0 bytes written
    var sink_fail = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_fail.deinit();
    var w_fail = sink_fail.writer();
    try std.testing.expectError(Error.BoundaryCollision, Serializer.writeDoc(doc, .{}, &w_fail));
    try std.testing.expectEqual(@as(usize, 0), sink_fail.items().len);

    // With regenerate_colliding_boundary -> picks fresh boundary and updates Content-Type on the fly
    var sink_regen = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_regen.deinit();
    var w_regen = sink_regen.writer();
    try Serializer.writeDoc(doc, .{ .regenerate_colliding_boundary = true }, &w_regen);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.items(), "boundary=\"----=_Part_00000001\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.items(), "boundary=\"collide\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.items(), "----=_Part_00000001--") != null);

    // Illegal composite CTE (base64 on multipart) fails pre-flight with 0 bytes written
    try doc.root.setHeader("Content-Transfer-Encoding", "base64");
    var sink_cte = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_cte.deinit();
    var w_cte = sink_cte.writer();
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc, .{ .regenerate_colliding_boundary = true }, &w_cte));
    try std.testing.expectEqual(@as(usize, 0), sink_cte.items().len);
}

test "Serializer auto-generates distinct boundaries for nested multiparts" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    const inner = try doc.createPart(.multipart);
    try inner.addHeader("Content-Type", "multipart/alternative");

    const plain = try doc.createPart(.leaf);
    try plain.addHeader("Content-Type", "text/plain");
    try plain.setBodyRaw("hello", .cte_7bit);
    try inner.insertChild(0, plain);

    try doc.root.insertChild(0, inner);

    var sink = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();
    try Serializer.writeDoc(doc, .{}, &w);

    const out = sink.items();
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
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();
    try doc.root.setBoundary("prehit");
    try doc.root.setPreamble("oops --prehit in preamble");

    var sink = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();
    try std.testing.expectError(Error.BoundaryCollision, Serializer.writeDoc(doc, .{}, &w));
    try std.testing.expectEqual(@as(usize, 0), sink.items().len);
}

test "Serializer Content-Type boundary parameter edge cases" {
    // Unquoted, uppercase, quoted-fake, and trailing semicolon
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/related; type=\"a; boundary=fake\"; BOUNDARY=old_unquoted; charset=utf-8");
    try doc.root.setBoundary("new_b");

    var sink1 = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink1.deinit();
    var w1 = sink1.writer();
    try Serializer.writeDoc(doc, .{}, &w1);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/related; type=\"a; boundary=fake\"; boundary=\"new_b\"; charset=utf-8\r\n" ++
            "\r\n" ++
            "--new_b--",
        sink1.items(),
    );

    // Trailing semicolon does not produce double ';;'
    try doc.root.setHeader("Content-Type", "multipart/mixed; ");
    var sink2 = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink2.deinit();
    var w2 = sink2.writer();
    try Serializer.writeDoc(doc, .{}, &w2);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/mixed; boundary=\"new_b\"\r\n" ++
            "\r\n" ++
            "--new_b--",
        sink2.items(),
    );
}

test "Serializer validates leaf decoded CTE pre-flight and honors explicit line_ending over cached spans" {
    // 1. Leaf decoded 8-bit bytes with 7bit CTE fails pre-flight with 0 bytes written
    const doc1 = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc1.destroy();
    try doc1.root.addHeader("Subject", "Bad7Bit");
    doc1.root.body = .{ .decoded = "hello \x80 world" };

    var sink1 = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink1.deinit();
    var w1 = sink1.writer();
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc1, .{}, &w1));
    try std.testing.expectEqual(@as(usize, 0), sink1.items().len);

    // 2. Explicit line_ending = .lf overrides cached CRLF spans
    const doc2 = try doclib.Document.create(std.testing.allocator, .leaf);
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

    var sink2 = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink2.deinit();
    var w2 = sink2.writer();
    try Serializer.writeDoc(doc2, .{ .line_ending = .lf }, &w2);
    try std.testing.expectEqualStrings("Subject: Hi\n\n", sink2.items());
}

test "Serializer handles deep nested multiparts (depth=64) without exponential or factorial blowup" {
    const Helper = struct {
        fn buildNested(depth: usize, explicit_boundaries: bool) !*doclib.Document {
            const doc = try doclib.Document.create(std.testing.allocator, .multipart);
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
    var w_exp = writerlib.Writer.nullWriter();
    try Serializer.writeDoc(doc_exp, .{ .canonicalize = true }, &w_exp);

    const doc_auto = try Helper.buildNested(64, false);
    defer doc_auto.destroy();
    var w_auto = writerlib.Writer.nullWriter();
    try Serializer.writeDoc(doc_auto, .{}, &w_auto);
}

test "Serializer preserves multipart closing and empty preamble EOLs after edits" {
    const parserlib = @import("parser.zig");

    const raw =
        "Content-Type: multipart/mixed; boundary=b\r\n" ++
        "\r\n" ++
        "\r\n" ++
        "--b\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "\r\n" ++
        "hello\r\n" ++
        "--b--\r\n";

    const doc = try parserlib.parse(raw, .{}, false, std.testing.allocator);
    defer doc.destroy();

    const child = doc.root.children.items[0];
    try child.addHeader("X-Edit", "1");

    var sink = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink.deinit();
    var w = sink.writer();
    try Serializer.writeDoc(doc, .{}, &w);

    try std.testing.expectEqualStrings(
        "Content-Type: multipart/mixed; boundary=b\r\n" ++
            "\r\n" ++
            "\r\n" ++
            "--b\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "X-Edit: 1\r\n" ++
            "\r\n" ++
            "hello\r\n" ++
            "--b--\r\n",
        sink.items(),
    );
}

test "Serializer applies line_ending = .lf to encoded base64 and quoted-printable bodies" {
    // 1. Base64 > 57 bytes wraps with LF only and decodes identically
    const doc_b64 = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc_b64.destroy();
    const raw_b64: [100]u8 = @splat('A');
    try doc_b64.root.setBodyDecoded(&raw_b64, .cte_base64);

    var sink_b64 = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_b64.deinit();
    var w_b64 = sink_b64.writer();
    try Serializer.writeDoc(doc_b64, .{ .line_ending = .lf }, &w_b64);
    try std.testing.expect(std.mem.indexOfScalar(u8, sink_b64.items(), '\r') == null);

    const sep_b64 = std.mem.indexOf(u8, sink_b64.items(), "\n\n").?;
    const body_b64 = sink_b64.items()[sep_b64 + 2 ..];
    var dec_b64 = writerlib.ByteCollector.init(std.testing.allocator);
    defer dec_b64.deinit();
    var dw_b64 = dec_b64.writer();
    try ctelib.decode(.cte_base64, body_b64, &dw_b64);
    try std.testing.expectEqualSlices(u8, &raw_b64, dec_b64.items());

    // 2. Quoted-printable (>76 chars + embedded CRLF) wraps with LF only and decodes identically
    const doc_qp = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc_qp.destroy();
    var raw_qp_buf: [80 + 13]u8 = undefined;
    @memset(raw_qp_buf[0..80], 'a');
    @memcpy(raw_qp_buf[80..], "\r\nsecond line");
    const raw_qp: []const u8 = &raw_qp_buf;
    try doc_qp.root.setBodyDecoded(raw_qp, .cte_quoted_printable);

    var sink_qp = writerlib.ByteCollector.init(std.testing.allocator);
    defer sink_qp.deinit();
    var w_qp = sink_qp.writer();
    try Serializer.writeDoc(doc_qp, .{ .line_ending = .lf }, &w_qp);
    try std.testing.expect(std.mem.indexOfScalar(u8, sink_qp.items(), '\r') == null);

    const sep_qp = std.mem.indexOf(u8, sink_qp.items(), "\n\n").?;
    const body_qp = sink_qp.items()[sep_qp + 2 ..];
    var dec_qp = writerlib.ByteCollector.init(std.testing.allocator);
    defer dec_qp.deinit();
    var dw_qp = dec_qp.writer();
    try ctelib.decode(.cte_quoted_printable, body_qp, &dw_qp);
    try std.testing.expectEqualStrings(raw_qp, dec_qp.items());
}

test "Serializer composite CTE rules match validator for message/global and message/rfc822" {
    // 1. message/global allows base64 even on a .message part (RFC 6532 Section 3.5)
    const doc_global = try doclib.Document.create(std.testing.allocator, .message);
    defer doc_global.destroy();
    try doc_global.root.addHeader("Content-Type", "message/global");
    try doc_global.root.addHeader("Content-Transfer-Encoding", "base64");
    var nw1 = writerlib.Writer.nullWriter();
    try Serializer.writeDoc(doc_global, .{}, &nw1);

    // 2. message/rfc822 leaf with base64 is rejected with EncodingViolation (RFC 2045 Section 6.4)
    const doc_rfc822 = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc_rfc822.destroy();
    try doc_rfc822.root.addHeader("Content-Type", "message/rfc822");
    try doc_rfc822.root.setBodyRaw("YWJj", .cte_base64);
    var nw2 = writerlib.Writer.nullWriter();
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc_rfc822, .{}, &nw2));
}

test "Serializer BoundaryMap spillover uses document allocator" {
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

    // 40 child multiparts (> 32 inline BoundaryMap capacity) triggers heap spillover.
    for (0..40) |i| {
        const mp = try doc.createPart(.multipart);
        try doc.root.insertChild(i, mp);
    }

    const allocs_before = mock.allocs;
    const frees_before = mock.frees;
    var nw = writerlib.Writer.nullWriter();
    try Serializer.writeDoc(doc, .{}, &nw);

    try std.testing.expect(mock.allocs > allocs_before);
    try std.testing.expectEqual(mock.allocs - allocs_before, mock.frees - frees_before);
}
