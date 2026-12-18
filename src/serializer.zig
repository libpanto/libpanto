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
const types = @import("types.zig");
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
    line_ending: types.LineEnding = .preserve,

    fn eol(self: Options) []const u8 {
        return switch (self.line_ending) {
            .preserve, .crlf => "\r\n",
            .lf => "\n",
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
    pub fn writeDoc(doc: *const doclib.Document, opts: Options, w: *std.Io.Writer) Error!void {
        var bmap = BoundaryMap{ .allocator = doc.backing };
        defer bmap.deinit();
        try validatePart(doc.root, opts, true, &bmap);
        return writePartInner(doc.root, opts, true, &bmap, w);
    }

    /// Serializes a single `part` subtree into `w` with the same pre-flight
    /// 0-bytes-on-error guarantee as `writeDoc()`. `is_root` controls whether
    /// `opts.ensure_mime_version` injects `MIME-Version: 1.0`.
    pub fn writePart(part: *const doclib.Part, opts: Options, is_root: bool, w: *std.Io.Writer) Error!void {
        var bmap = BoundaryMap{ .allocator = part.doc.backing };
        defer bmap.deinit();
        try validatePart(part, opts, is_root, &bmap);
        return writePartInner(part, opts, is_root, &bmap, w);
    }

    fn validatePart(part: *const doclib.Part, opts: Options, is_root: bool, bmap: *BoundaryMap) Error!void {
        if (part.destroyed) {
            return Error.InvalidState;
        }

        if (useFastPathWholePart(part, opts, is_root)) {
            return;
        }

        // Semantic RFC 2045 Section 6.4 + RFC 6532 Section 3.5 check:
        // `validateHeaders()` below only checks header syntax (not semantics), so
        // this is where we reject `base64`/`quoted-printable` on `multipart/*` and
        // `message/rfc822` containers (`message/global` permits any CTE).
        //
        // Follows the same lossless contract as `validateHeaders()`:
        // - Untouched pre-existing CTE header from lenient parsing in lossless mode
        //   (`canUseSingleHeaderFastPath` == true) -> preserved verbatim so callers
        //   can round-trip or make unrelated edits (e.g. adding a top-level header)
        //   on real-world mail without failing.
        // - Newly added/edited CTE header, or `canonicalize` / EOL rewrite ->
        //   rejected with `EncodingViolation` so libpanto never generates an invalid CTE.
        const is_restricted_composite = (part.kind == .multipart or part.kind == .message or part.isMessageRfc822()) and !part.isMessageGlobal();
        if (is_restricted_composite) {
            const cte = part.cte();
            if (cte == .base64 or cte == .quoted_printable) {
                const cte_preserved = if (part.findHeader("Content-Transfer-Encoding", 0)) |cte_idx|
                    canUseSingleHeaderFastPath(part.headers.items[cte_idx], opts)
                else
                    false;

                // For a `.leaf` part that is only restricted because its Content-Type
                // is `message/rfc822`, also ensure Content-Type wasn't just changed
                // from a valid leaf type (e.g. `text/plain`) to `message/rfc822`.
                var ct_preserved = true;
                if (part.kind == .leaf) {
                    if (part.findHeader("Content-Type", 0)) |ct_idx| {
                        ct_preserved = canUseSingleHeaderFastPath(part.headers.items[ct_idx], opts);
                    }
                }

                if (!cte_preserved or !ct_preserved) {
                    return Error.EncodingViolation;
                }
            }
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
                        var discarding: std.Io.Writer.Discarding = .init(&.{});
                        try ctelib.encode(part.cte(), bytes, &discarding.writer);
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
                        validateHeaderValueForWrite(h.raw_value[0..match.range.start], opts.line_ending) catch return Error.InvalidSyntax;
                        validateHeaderValueForWrite(h.raw_value[match.range.end..], opts.line_ending) catch return Error.InvalidSyntax;
                    } else {
                        headerslib.Header.validateName(h.name) catch return Error.InvalidSyntax;
                        const trimmed = std.mem.trimEnd(u8, h.raw_value, " \t\r\n");
                        validateHeaderValueForWrite(trimmed, opts.line_ending) catch return Error.InvalidSyntax;
                    }
                }
                continue;
            }

            if (canUseSingleHeaderFastPath(h, opts)) {
                continue;
            }

            headerslib.Header.validateName(h.name) catch return Error.InvalidSyntax;
            validateHeaderValueForWrite(h.raw_value, opts.line_ending) catch return Error.InvalidSyntax;
        }
    }

    fn writePartInner(
        part: *const doclib.Part,
        opts: Options,
        is_root: bool,
        bmap: ?*const BoundaryMap,
        w: *std.Io.Writer,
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
                const raw_bytes: ?[]const u8 = if (!opts.canonicalize and !part.body_dirty and part.body_span.valid)
                    part.doc.source[part.body_span.offset..][0..part.body_span.len]
                else switch (part.body) {
                    .empty => null,
                    .raw => |bytes| bytes,
                    .decoded => |bytes| return try ctelib.encodeWithEol(part.cte(), bytes, opts.eol(), w),
                };
                if (raw_bytes) |bytes| {
                    if (opts.line_ending != .preserve and shouldNormalizeRawBodyEol(part)) {
                        try writeNormalizedEol(bytes, opts.eol(), w);
                    } else {
                        try w.writeAll(bytes);
                    }
                }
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
        }
    }

    fn writeHeaders(
        part: *const doclib.Part,
        resolved_boundary: []const u8,
        opts: Options,
        is_root: bool,
        w: *std.Io.Writer,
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
                if (opts.line_ending == .preserve) {
                    try w.writeAll(h.raw_value);
                } else {
                    try writeNormalizedEol(h.raw_value, opts.eol(), w);
                }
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
            try writePartInner(child, opts, false, bmap, &scanner.interface);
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
        w: *std.Io.Writer,
    ) Error!void {
        const existing = findBoundaryParam(h.raw_value);
        if (existing) |match| {
            if (boundaryMatchEquals(match, boundary) and canUseSingleHeaderFastPath(h, opts)) {
                return w.writeAll(source[h.span.offset..][0..h.span.len]);
            }
            try w.writeAll(h.name);
            try w.writeAll(": ");
            if (opts.line_ending == .preserve) {
                try w.writeAll(h.raw_value[0..match.range.start]);
            } else {
                try writeNormalizedEol(h.raw_value[0..match.range.start], opts.eol(), w);
            }
            try w.writeAll("boundary=\"");
            try w.writeAll(boundary);
            try w.writeAll("\"");
            if (opts.line_ending == .preserve) {
                try w.writeAll(h.raw_value[match.range.end..]);
            } else {
                try writeNormalizedEol(h.raw_value[match.range.end..], opts.eol(), w);
            }
            try w.writeAll(opts.eol());
            return;
        }

        const trimmed = std.mem.trimEnd(u8, h.raw_value, " \t\r\n");
        try w.writeAll(h.name);
        try w.writeAll(": ");
        if (opts.line_ending == .preserve) {
            try w.writeAll(trimmed);
        } else {
            try writeNormalizedEol(trimmed, opts.eol(), w);
        }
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

    fn validateHeaderValueForWrite(value: []const u8, line_ending: types.LineEnding) headerslib.Error!void {
        return if (line_ending == .preserve)
            headerslib.Header.validateValue(value)
        else
            headerslib.Header.validateValueAllowLfFolding(value);
    }

    fn shouldNormalizeRawBodyEol(part: *const doclib.Part) bool {
        if (part.kind != .leaf) {
            return false;
        }
        const cte = part.cte();
        if (cte == .quoted_printable or cte == .base64) {
            return true;
        }
        return part.isEffectiveTextLeaf() and (cte == .seven_bit or cte == .eight_bit);
    }

    pub fn writeNormalizedEol(bytes: []const u8, eol: []const u8, w: *std.Io.Writer) Error!void {
        const want_crlf = std.mem.eql(u8, eol, "\r\n");
        var start: usize = 0;
        var i: usize = 0;
        while (i < bytes.len) {
            if (bytes[i] == '\r' and i + 1 < bytes.len and bytes[i + 1] == '\n') {
                if (want_crlf) {
                    i += 2;
                    continue;
                }
                if (i > start) {
                    try w.writeAll(bytes[start..i]);
                }
                try w.writeAll(eol);
                i += 2;
                start = i;
                continue;
            }
            if (bytes[i] == '\n') {
                if (!want_crlf) {
                    i += 1;
                    continue;
                }
                if (i > start) {
                    try w.writeAll(bytes[start..i]);
                }
                try w.writeAll(eol);
                i += 1;
                start = i;
                continue;
            }
            i += 1;
        }
        if (start < bytes.len) {
            try w.writeAll(bytes[start..]);
        }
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
    interface: std.Io.Writer = .{
        .vtable = &.{ .drain = drain },
        .buffer = &.{},
    },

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

    fn drain(io_w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *@This() = @fieldParentPtr("interface", io_w);
        var total: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            self.feed(slice);
            total += slice.len;
        }
        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            self.feed(pattern);
            total += pattern.len;
        }
        return total;
    }
};

test "Serializer writes leaf parts with CTE encoding, line endings, and ensure_mime_version" {
    const doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "text/plain; charset=utf-8");
    try doc.root.setBodyDecoded("foobar", .base64);

    // Default CRLF + ensure_mime_version
    var sink1: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink1.deinit();
    try Serializer.writeDoc(doc, .{ .ensure_mime_version = true }, &sink1.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=utf-8\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "MIME-Version: 1.0\r\n" ++
            "\r\n" ++
            "Zm9vYmFy",
        sink1.written(),
    );

    // LF line ending without ensure_mime_version
    var sink2: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink2.deinit();
    try Serializer.writeDoc(doc, .{ .line_ending = .lf }, &sink2.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=utf-8\n" ++
            "Content-Transfer-Encoding: base64\n" ++
            "\n" ++
            "Zm9vYmFy",
        sink2.written(),
    );
}

test "Serializer writes encapsulated message/rfc822 parts" {
    const doc = try doclib.Document.create(std.testing.allocator, .message);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "message/rfc822");

    const inner = try doc.createPart(.leaf);
    try inner.addHeader("Subject", "Inner");
    try inner.setBodyRaw("hello inner", .seven_bit);
    try doc.root.insertChild(0, inner);

    var sink: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink.deinit();
    try Serializer.writeDoc(doc, .{}, &sink.writer);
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
    var sink_clean: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_clean.deinit();
    try Serializer.writeDoc(doc, .{}, &sink_clean.writer);
    try std.testing.expectEqualStrings(raw_source, sink_clean.written());

    // Mutate headers only -> preserves clean header span + clean body span verbatim
    try doc.root.addHeader("X-Added", "1");
    var sink_hdr: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_hdr.deinit();
    try Serializer.writeDoc(doc, .{}, &sink_hdr.writer);
    try std.testing.expectEqualStrings("x-custom:   verbatim\r\nX-Added: 1\r\n\r\nRAW_BODY", sink_hdr.written());

    // Canonicalize ignores cached spans and formats cleanly
    var sink_canon: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_canon.deinit();
    try Serializer.writeDoc(doc, .{ .canonicalize = true }, &sink_canon.writer);
    try std.testing.expectEqualStrings("x-custom: verbatim\r\nX-Added: 1\r\n\r\nRAW_BODY", sink_canon.written());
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
    try p1.setBodyRaw("<p>hi</p>", .seven_bit);
    try doc.root.insertChild(0, p1);

    const p2 = try doc.createPart(.leaf);
    try p2.addHeader("Content-Type", "application/octet-stream");
    try p2.setBodyDecoded("abc", .base64);
    try doc.root.insertChild(1, p2);

    var sink: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink.deinit();
    try Serializer.writeDoc(doc, .{ .ensure_mime_version = true }, &sink.writer);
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
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/mixed; boundary=\"collide\"");
    try doc.root.setBoundary("collide");

    const child = try doc.createPart(.leaf);
    try child.setBodyRaw("contains --collide inside body", .seven_bit);
    try doc.root.insertChild(0, child);

    // Without regenerate_colliding_boundary -> fails pre-flight with 0 bytes written
    var sink_fail: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_fail.deinit();
    try std.testing.expectError(Error.BoundaryCollision, Serializer.writeDoc(doc, .{}, &sink_fail.writer));
    try std.testing.expectEqual(@as(usize, 0), sink_fail.written().len);

    // With regenerate_colliding_boundary -> picks fresh boundary and updates Content-Type on the fly
    var sink_regen: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_regen.deinit();
    try Serializer.writeDoc(doc, .{ .regenerate_colliding_boundary = true }, &sink_regen.writer);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.written(), "boundary=\"----=_Part_00000001\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.written(), "boundary=\"collide\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, sink_regen.written(), "----=_Part_00000001--") != null);

    // Illegal composite CTE (base64 on multipart) fails pre-flight with 0 bytes written
    try doc.root.setHeader("Content-Transfer-Encoding", "base64");
    var sink_cte: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_cte.deinit();
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc, .{ .regenerate_colliding_boundary = true }, &sink_cte.writer));
    try std.testing.expectEqual(@as(usize, 0), sink_cte.written().len);
}

test "Serializer auto-generates distinct boundaries for nested multiparts" {
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    const inner = try doc.createPart(.multipart);
    try inner.addHeader("Content-Type", "multipart/alternative");

    const plain = try doc.createPart(.leaf);
    try plain.addHeader("Content-Type", "text/plain");
    try plain.setBodyRaw("hello", .seven_bit);
    try inner.insertChild(0, plain);

    try doc.root.insertChild(0, inner);

    var sink: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink.deinit();
    try Serializer.writeDoc(doc, .{}, &sink.writer);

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
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();
    try doc.root.setBoundary("prehit");
    try doc.root.setPreamble("oops --prehit in preamble");

    var sink: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink.deinit();
    try std.testing.expectError(Error.BoundaryCollision, Serializer.writeDoc(doc, .{}, &sink.writer));
    try std.testing.expectEqual(@as(usize, 0), sink.written().len);
}

test "Serializer Content-Type boundary parameter edge cases" {
    // Unquoted, uppercase, quoted-fake, and trailing semicolon
    const doc = try doclib.Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "multipart/related; type=\"a; boundary=fake\"; BOUNDARY=old_unquoted; charset=utf-8");
    try doc.root.setBoundary("new_b");

    var sink1: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink1.deinit();
    try Serializer.writeDoc(doc, .{}, &sink1.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/related; type=\"a; boundary=fake\"; boundary=\"new_b\"; charset=utf-8\r\n" ++
            "\r\n" ++
            "--new_b--",
        sink1.written(),
    );

    // Trailing semicolon does not produce double ';;'
    try doc.root.setHeader("Content-Type", "multipart/mixed; ");
    var sink2: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink2.deinit();
    try Serializer.writeDoc(doc, .{}, &sink2.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/mixed; boundary=\"new_b\"\r\n" ++
            "\r\n" ++
            "--new_b--",
        sink2.written(),
    );
}

test "Serializer validates leaf decoded CTE pre-flight and honors explicit line_ending over cached spans" {
    // 1. Leaf decoded 8-bit bytes with 7bit CTE fails pre-flight with 0 bytes written
    const doc1 = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc1.destroy();
    try doc1.root.addHeader("Subject", "Bad7Bit");
    doc1.root.body = .{ .decoded = "hello \x80 world" };

    var sink1: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink1.deinit();
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc1, .{}, &sink1.writer));
    try std.testing.expectEqual(@as(usize, 0), sink1.written().len);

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

    var sink2: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink2.deinit();
    try Serializer.writeDoc(doc2, .{ .line_ending = .lf }, &sink2.writer);
    try std.testing.expectEqualStrings("Subject: Hi\n\n", sink2.written());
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
                    try leaf.setBodyRaw("hello world", .seven_bit);
                    try cur.insertChild(0, leaf);
                }
            }
            return doc;
        }
    };

    // Depth 64 exercises both the 32-entry inline BoundaryMap and heap hash-map spillover.
    const doc_exp = try Helper.buildNested(64, true);
    defer doc_exp.destroy();
    var disc_exp: std.Io.Writer.Discarding = .init(&.{});
    try Serializer.writeDoc(doc_exp, .{ .canonicalize = true }, &disc_exp.writer);

    const doc_auto = try Helper.buildNested(64, false);
    defer doc_auto.destroy();
    var disc_auto: std.Io.Writer.Discarding = .init(&.{});
    try Serializer.writeDoc(doc_auto, .{}, &disc_auto.writer);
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

    var sink: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink.deinit();
    try Serializer.writeDoc(doc, .{}, &sink.writer);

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
        sink.written(),
    );
}

test "Serializer applies line_ending = .lf to encoded base64 and quoted-printable bodies" {
    // 1. Base64 > 57 bytes wraps with LF only and decodes identically
    const doc_b64 = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc_b64.destroy();
    const raw_b64: [100]u8 = @splat('A');
    try doc_b64.root.setBodyDecoded(&raw_b64, .base64);

    var sink_b64: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_b64.deinit();
    try Serializer.writeDoc(doc_b64, .{ .line_ending = .lf }, &sink_b64.writer);
    try std.testing.expect(std.mem.indexOfScalar(u8, sink_b64.written(), '\r') == null);

    const sep_b64 = std.mem.indexOf(u8, sink_b64.written(), "\n\n").?;
    const body_b64 = sink_b64.written()[sep_b64 + 2 ..];
    var dec_b64: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer dec_b64.deinit();
    try ctelib.decode(.base64, body_b64, &dec_b64.writer);
    try std.testing.expectEqualSlices(u8, &raw_b64, dec_b64.written());

    // 2. Quoted-printable (>76 chars + embedded CRLF) wraps with LF only and decodes identically
    const doc_qp = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc_qp.destroy();
    var raw_qp_buf: [80 + 13]u8 = undefined;
    @memset(raw_qp_buf[0..80], 'a');
    @memcpy(raw_qp_buf[80..], "\r\nsecond line");
    const raw_qp: []const u8 = &raw_qp_buf;
    try doc_qp.root.setBodyDecoded(raw_qp, .quoted_printable);

    var sink_qp: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_qp.deinit();
    try Serializer.writeDoc(doc_qp, .{ .line_ending = .lf }, &sink_qp.writer);
    try std.testing.expect(std.mem.indexOfScalar(u8, sink_qp.written(), '\r') == null);

    const sep_qp = std.mem.indexOf(u8, sink_qp.written(), "\n\n").?;
    const body_qp = sink_qp.written()[sep_qp + 2 ..];
    var dec_qp: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer dec_qp.deinit();
    try ctelib.decode(.quoted_printable, body_qp, &dec_qp.writer);
    try std.testing.expectEqualStrings(raw_qp, dec_qp.written());
}

test "Serializer composite CTE rules match validator for message/global and message/rfc822" {
    // 1. message/global allows base64 even on a .message part (RFC 6532 Section 3.5)
    const doc_global = try doclib.Document.create(std.testing.allocator, .message);
    defer doc_global.destroy();
    try doc_global.root.addHeader("Content-Type", "message/global");
    try doc_global.root.addHeader("Content-Transfer-Encoding", "base64");
    var disc1: std.Io.Writer.Discarding = .init(&.{});
    try Serializer.writeDoc(doc_global, .{}, &disc1.writer);

    // 2. message/rfc822 leaf with base64 is rejected with EncodingViolation (RFC 2045 Section 6.4)
    const doc_rfc822 = try doclib.Document.create(std.testing.allocator, .leaf);
    defer doc_rfc822.destroy();
    try doc_rfc822.root.addHeader("Content-Type", "message/rfc822");
    try doc_rfc822.root.setBodyRaw("YWJj", .base64);
    var disc2: std.Io.Writer.Discarding = .init(&.{});
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc_rfc822, .{}, &disc2.writer));
}

test "Issue #6: lossless write preserves untouched composite CTE violations but rejects canonicalize and edited CTE" {
    const parserlib = @import("parser.zig");
    const validatelib = @import("validate.zig");

    const samples = [_][]const u8{
        "MIME-Version: 1.0\r\n" ++
            "Subject: Original\r\n" ++
            "Content-Type: multipart/mixed; boundary=\"b1\"\r\n" ++
            "Content-Transfer-Encoding: quoted-printable\r\n" ++
            "\r\n" ++
            "--b1\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "\r\n" ++
            "hello\r\n" ++
            "--b1--\r\n",
        "MIME-Version: 1.0\r\n" ++
            "Subject: Original\r\n" ++
            "Content-Type: multipart/alternative; boundary=\"b2\"\r\n" ++
            "Content-Transfer-Encoding: base64\r\n" ++
            "\r\n" ++
            "--b2\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "\r\n" ++
            "hello\r\n" ++
            "--b2--\r\n",
    };

    for (samples) |raw| {
        const doc = try parserlib.parse(raw, .{ .mode = .lenient }, false, std.testing.allocator);
        defer doc.destroy();

        // 1. Untouched document round-trips byte-for-byte in lossless mode
        var sink_lossless: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink_lossless.deinit();
        try Serializer.writeDoc(doc, .{}, &sink_lossless.writer);
        try std.testing.expectEqualStrings(raw, sink_lossless.written());

        // 2. Explicit validation still flags the pre-existing composite CTE violation
        try std.testing.expectEqual(
            @as(?validatelib.Error, validatelib.Error.EncodingViolation),
            validatelib.validateDoc(doc, null, null).err,
        );

        // 3. Canonicalize and line-ending conversion still reject pre-flight with 0 bytes written
        var sink_canon: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink_canon.deinit();
        try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc, .{ .canonicalize = true }, &sink_canon.writer));
        try std.testing.expectEqual(@as(usize, 0), sink_canon.written().len);

        var sink_lf: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink_lf.deinit();
        try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc, .{ .line_ending = .lf }, &sink_lf.writer));
        try std.testing.expectEqual(@as(usize, 0), sink_lf.written().len);

        // 4. Adding a header, editing an existing header, and editing a child part all succeed in lossless mode
        try doc.root.addHeader("X-Processed-By", "libpanto");
        try doc.root.setHeader("Subject", "Updated");
        try doc.root.children.items[0].setBodyRaw("updated child body", .seven_bit);

        var sink_edited: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink_edited.deinit();
        try Serializer.writeDoc(doc, .{}, &sink_edited.writer);
        try std.testing.expect(std.mem.indexOf(u8, sink_edited.written(), "X-Processed-By: libpanto\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, sink_edited.written(), "Subject: Updated\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, sink_edited.written(), "updated child body") != null);

        // 5. Modifying Content-Transfer-Encoding to an illegal composite CTE is rejected even in lossless mode
        try doc.root.setHeader("Content-Transfer-Encoding", "base64");
        var sink_dirty_cte: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink_dirty_cte.deinit();
        try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc, .{}, &sink_dirty_cte.writer));
        try std.testing.expectEqual(@as(usize, 0), sink_dirty_cte.written().len);

        // 6. Removing the illegal CTE header allows canonicalize to succeed
        try doc.root.removeAllHeaders("Content-Transfer-Encoding");
        var sink_fixed: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink_fixed.deinit();
        try Serializer.writeDoc(doc, .{ .canonicalize = true }, &sink_fixed.writer);
        try std.testing.expect(sink_fixed.written().len > 0);
    }

    // 7. message/rfc822 with pre-existing base64 CTE (both recursive and non-recursive)
    const rfc822_raw =
        "MIME-Version: 1.0\r\n" ++
        "Subject: Outer\r\n" ++
        "Content-Type: message/rfc822\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "Subject: Inner\r\n" ++
        "\r\n" ++
        "inner body";

    for ([_]bool{ false, true }) |recursive| {
        const doc = try parserlib.parse(rfc822_raw, .{ .mode = .lenient, .recursive_message = recursive }, false, std.testing.allocator);
        defer doc.destroy();

        var sink1: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink1.deinit();
        try Serializer.writeDoc(doc, .{}, &sink1.writer);
        try std.testing.expectEqualStrings(rfc822_raw, sink1.written());

        // Editing an unrelated header still serializes losslessly
        try doc.root.setHeader("Subject", "Outer Edited");
        var sink2: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer sink2.deinit();
        try Serializer.writeDoc(doc, .{}, &sink2.writer);
        try std.testing.expect(std.mem.indexOf(u8, sink2.written(), "Subject: Outer Edited\r\n") != null);

        // Canonicalize still rejects
        var disc: std.Io.Writer.Discarding = .init(&.{});
        try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc, .{ .canonicalize = true }, &disc.writer));
    }

    // 8. Changing Content-Type on a valid base64 text/plain leaf to message/rfc822 is rejected even in lossless mode
    const valid_leaf =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        "YWJj";
    const doc_leaf = try parserlib.parse(valid_leaf, .{ .mode = .strict }, false, std.testing.allocator);
    defer doc_leaf.destroy();
    try doc_leaf.root.setHeader("Content-Type", "message/rfc822");
    var sink_mut_ct: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_mut_ct.deinit();
    try std.testing.expectError(Error.EncodingViolation, Serializer.writeDoc(doc_leaf, .{}, &sink_mut_ct.writer));
    try std.testing.expectEqual(@as(usize, 0), sink_mut_ct.written().len);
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
    var discarding: std.Io.Writer.Discarding = .init(&.{});
    try Serializer.writeDoc(doc, .{}, &discarding.writer);

    try std.testing.expect(mock.allocs > allocs_before);
    try std.testing.expectEqual(mock.allocs - allocs_before, mock.frees - frees_before);
}

test "Serializer normalizes folded header and text raw body EOLs when line_ending is explicit" {
    const parserlib = @import("parser.zig");

    // 1. LF-only message with LF-folded header and mixed LF/CRLF body
    const lf_raw =
        "Content-Type: text/plain;\n" ++
        " charset=\"utf-8\"\n" ++
        "\n" ++
        "line1\nline2\r\nline3\n";
    const doc_lf = try parserlib.parse(lf_raw, .{ .mode = .strict, .allow_bare_lf = true }, true, std.testing.allocator);
    defer doc_lf.destroy();

    // Lossless preserve reproduces exact input
    var sink_preserve: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_preserve.deinit();
    try Serializer.writeDoc(doc_lf, .{}, &sink_preserve.writer);
    try std.testing.expectEqualStrings(lf_raw, sink_preserve.written());

    // Explicit .crlf normalizes folded header and text/* body without doubling \r\n
    var sink_crlf: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_crlf.deinit();
    try Serializer.writePart(doc_lf.root, .{ .line_ending = .crlf }, false, &sink_crlf.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain;\r\n" ++
            " charset=\"utf-8\"\r\n" ++
            "\r\n" ++
            "line1\r\nline2\r\nline3\r\n",
        sink_crlf.written(),
    );

    // 2. Explicit .lf normalizes CRLF-folded header and CRLF text/* body to LF
    const crlf_raw =
        "Content-Type: text/plain;\r\n" ++
        " charset=\"utf-8\"\r\n" ++
        "\r\n" ++
        "line1\r\nline2\r\n";
    const doc_crlf = try parserlib.parse(crlf_raw, .{ .mode = .strict }, true, std.testing.allocator);
    defer doc_crlf.destroy();

    var sink_to_lf: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_to_lf.deinit();
    try Serializer.writeDoc(doc_crlf, .{ .line_ending = .lf }, &sink_to_lf.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain;\n" ++
            " charset=\"utf-8\"\n" ++
            "\n" ++
            "line1\nline2\n",
        sink_to_lf.written(),
    );

    // 3. Non-text/* (application/octet-stream) binary/8bit raw bodies stay untouched under .crlf,
    // while quoted-printable and base64 wire EOLs normalize with explicit line_ending.
    const bin_doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer bin_doc.destroy();
    try bin_doc.root.addHeader("Content-Type", "application/octet-stream");
    try bin_doc.root.setBodyRaw("a\nb\nc", .binary);

    var sink_bin: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_bin.deinit();
    try Serializer.writeDoc(bin_doc, .{ .line_ending = .crlf }, &sink_bin.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\na\nb\nc",
        sink_bin.written(),
    );

    const octets_8bit_doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer octets_8bit_doc.destroy();
    try octets_8bit_doc.root.addHeader("Content-Type", "application/octet-stream");
    try octets_8bit_doc.root.setBodyRaw("a\nb\r\nc", .eight_bit);

    var sink_octets_8bit: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_octets_8bit.deinit();
    try Serializer.writeDoc(octets_8bit_doc, .{ .line_ending = .crlf }, &sink_octets_8bit.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: 8bit\r\n\r\na\nb\r\nc",
        sink_octets_8bit.written(),
    );

    const b64_doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer b64_doc.destroy();
    try b64_doc.root.addHeader("Content-Type", "application/octet-stream");
    try b64_doc.root.setBodyRaw("YWJj\nZGVm\n", .base64);

    var sink_b64_crlf: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_b64_crlf.deinit();
    try Serializer.writeDoc(b64_doc, .{ .line_ending = .crlf }, &sink_b64_crlf.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj\r\nZGVm\r\n",
        sink_b64_crlf.written(),
    );

    try b64_doc.root.setBodyRaw("YWJj\r\nZGVm\r\n", .base64);
    var sink_b64_lf: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_b64_lf.deinit();
    try Serializer.writeDoc(b64_doc, .{ .line_ending = .lf }, &sink_b64_lf.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\nYWJj\nZGVm\n",
        sink_b64_lf.written(),
    );

    const qp_doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer qp_doc.destroy();
    try qp_doc.root.addHeader("Content-Type", "text/plain; charset=\"utf-8\"");
    try qp_doc.root.setBodyRaw("Hello caf=C3=A9=\n world!\n", .quoted_printable);

    var sink_qp_preserve: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_qp_preserve.deinit();
    try Serializer.writeDoc(qp_doc, .{ .line_ending = .preserve }, &sink_qp_preserve.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHello caf=C3=A9=\n world!\n",
        sink_qp_preserve.written(),
    );

    var sink_qp_crlf: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_qp_crlf.deinit();
    try Serializer.writeDoc(qp_doc, .{ .line_ending = .crlf }, &sink_qp_crlf.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHello caf=C3=A9=\r\n world!\r\n",
        sink_qp_crlf.written(),
    );

    // 4. LF-folded multipart/mixed header + text child normalize under .crlf
    const mp_lf =
        "Content-Type: multipart/mixed;\n" ++
        " boundary=\"b1\"\n" ++
        "\n" ++
        "--b1\n" ++
        "Content-Type: text/plain\n" ++
        "\n" ++
        "hi\n" ++
        "\n" ++
        "--b1--";
    const doc_mp = try parserlib.parse(mp_lf, .{ .mode = .strict, .allow_bare_lf = true }, true, std.testing.allocator);
    defer doc_mp.destroy();

    var sink_mp: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink_mp.deinit();
    try Serializer.writeDoc(doc_mp, .{ .line_ending = .crlf }, &sink_mp.writer);
    try std.testing.expectEqualStrings(
        "Content-Type: multipart/mixed;\r\n" ++
            " boundary=\"b1\"\r\n" ++
            "\r\n" ++
            "--b1\r\n" ++
            "Content-Type: text/plain\r\n" ++
            "\r\n" ++
            "hi\r\n" ++
            "\r\n" ++
            "--b1--",
        sink_mp.written(),
    );

    // 5. Non-folding bare LF header injection is still rejected under .crlf and .lf
    const inj_doc = try doclib.Document.create(std.testing.allocator, .leaf);
    defer inj_doc.destroy();
    try inj_doc.root.addHeader("Subject", "ok");
    inj_doc.root.headers.items[0].raw_value = "ok\nEvil: 1";
    var disc: std.Io.Writer.Discarding = .init(&.{});
    try std.testing.expectError(Error.InvalidSyntax, Serializer.writeDoc(inj_doc, .{ .line_ending = .crlf }, &disc.writer));
    try std.testing.expectError(Error.InvalidSyntax, Serializer.writeDoc(inj_doc, .{ .line_ending = .lf }, &disc.writer));
}
