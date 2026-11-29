const std = @import("std");
const doclib = @import("doc.zig");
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

pub const Serializer = struct {
    pub fn writeDoc(doc: *const doclib.Document, opts: Options, w: *writerlib.Writer) Error!void {
        return writePart(doc.root, opts, true, w);
    }

    pub fn writePart(part: *const doclib.Part, opts: Options, is_root: bool, w: *writerlib.Writer) Error!void {
        if (part.destroyed) {
            return Error.InvalidState;
        }

        if (useFastPathWholePart(part, opts, is_root)) {
            return w.writeAll(part.doc.source[part.raw_span.offset..][0..part.raw_span.len]);
        }

        // write headers
        if (useFastPathHeaders(part, opts, is_root)) {
            try w.writeAll(part.doc.source[part.header_span.offset..][0..part.header_span.len]);
        } else {
            // emit headers
            for (part.headers.items) |h| {
                if (!opts.canonicalize and !h.is_dirty and h.span.valid) {
                    try w.writeAll(part.doc.source[h.span.offset..][0..h.span.len]);
                } else {
                    // TODO consider buffering
                    try w.writeAll(h.name);
                    try w.writeAll(": ");
                    try w.writeAll(h.raw_value);
                    try w.writeAll(opts.eol());
                }
            }

            if (is_root and opts.ensure_mime_version and part.findHeader("MIME-Version", 0) == null) {
                try w.writeAll("MIME-Version: 1.0");
                try w.writeAll(opts.eol());
            }
        }

        // separate headers from the body
        try w.writeAll(opts.eol());

        // write body
        switch (part.kind) {
            .leaf => {
                if (!opts.canonicalize and part.body_dirty == false and part.body_span.valid) {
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
                    return try writePart(part.children.items[0], opts, false, w);
                }
                return Error.InvalidArgument;
            },
            .multipart => {
                // TODO implement
                return Error.InvalidArgument;
            },
            _ => return Error.InvalidState,
        }
    }

    fn useFastPathWholePart(part: *const doclib.Part, opts: Options, is_root: bool) bool {
        const use_fast = !part.dirty and !opts.canonicalize and part.raw_span.valid;
        if (!is_root) {
            return use_fast;
        }

        const mime_ok = !opts.ensure_mime_version or part.findHeader("MIME-Version", 0) != null;
        return use_fast and mime_ok;
    }

    fn useFastPathHeaders(part: *const doclib.Part, opts: Options, is_root: bool) bool {
        const use_fast = !opts.canonicalize and !part.headers_dirty and part.header_span.valid;
        if (!is_root) {
            return use_fast;
        }

        const mime_ok = !opts.ensure_mime_version or part.findHeader("MIME-Version", 0) != null;
        return use_fast and mime_ok;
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
