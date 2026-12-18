//! Core MIME tree model (`Document`, `Part`, `Body`, `Diagnostic`).
//!
//! Lifetime model:
//! - Every `Part`, header copy, body copy, and diagnostic lives in `Document.arena`
//!   and is freed all at once in `Document.destroy()`.
//! - Removing or destroying a `Part` sets `destroyed = true` (tombstone) rather
//!   than freeing memory early, so stale C handles return `InvalidState` instead
//!   of use-after-free.
//! - `Document.source` is a non-owning view of the parsed input buffer (empty for
//!   newly created documents); untouched parsed parts and headers point into it,
//!   so callers must keep that buffer alive until `Document.destroy()`.

const types = @import("types.zig");
const std = @import("std");
const headers = @import("headers.zig");
const ctelib = @import("cte.zig");
const serializerlib = @import("serializer.zig");
const validatelib = @import("validate.zig");

pub const Error = error{
    InvalidArgument,
    InvalidState,
    InvalidHeader,
    NotFound,
    OutOfRange,
    OutOfMemory,
    UnsupportedEncoding,
    EncodingViolation,
    InvalidSyntax,
    WriteFailed,
};

pub const Diagnostic = struct {
    code: types.DiagCode,
    severity: types.DiagSeverity,
    span: types.Span,
    message: []const u8,
    part: ?*const Part,
};

pub const Document = struct {
    backing: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    root: *Part,
    source: []const u8,
    diagnostics: std.ArrayList(Diagnostic),

    pub fn create(allocator: std.mem.Allocator, root_kind: types.PartKind) Error!*Document {
        const doc = try allocator.create(Document);
        doc.backing = allocator;
        doc.source = "";
        doc.diagnostics = .empty;

        errdefer allocator.destroy(doc);

        doc.arena = std.heap.ArenaAllocator.init(doc.backing);
        errdefer doc.arena.deinit();

        const root = try doc.createPart(root_kind);
        doc.root = root;

        return doc;
    }

    pub fn destroy(self: *Document) void {
        self.arena.deinit();
        // Copy `backing` onto the stack before freeing `self`, since
        // `destroy(self)` invalidates `self.backing`.
        const backing = self.backing;
        backing.destroy(self);
    }

    pub fn deinit(self: *Document) void {
        self.destroy();
    }

    pub fn write(self: *const Document, opts: serializerlib.Options, w: *std.Io.Writer) serializerlib.Error!void {
        return serializerlib.Serializer.writeDoc(self, opts, w);
    }

    pub fn toOwnedSlice(self: *const Document, allocator: std.mem.Allocator, opts: serializerlib.Options) serializerlib.Error![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        serializerlib.Serializer.writeDoc(self, opts, &out.writer) catch |e| {
            if (e == error.WriteFailed) {
                return error.OutOfMemory;
            }
            return e;
        };
        return try out.toOwnedSlice();
    }

    pub fn validate(self: *const Document, cb: ?validatelib.Callback, ctx: ?*anyopaque) validatelib.Result {
        return validatelib.validateDoc(self, cb, ctx);
    }

    pub fn addDiagnostic(self: *Document, diag: Diagnostic) Error!void {
        return self.diagnostics.append(self.arena.allocator(), diag);
    }

    pub fn createPart(self: *Document, kind: types.PartKind) Error!*Part {
        const new_part = try self.arena.allocator().create(Part);
        new_part.* = .{
            .doc = self,
            .kind = kind,
        };

        return new_part;
    }

    /// Replaces `self.root` with a detached part from the same document and
    /// returns the previous root. The previous root becomes detached (not
    /// destroyed) so callers can re-attach it elsewhere or call `destroyDetached()`.
    pub fn setRoot(self: *Document, new_root: *Part) Error!*Part {
        if (new_root.doc != self) {
            return Error.InvalidArgument;
        }

        if (new_root.destroyed or new_root.parent != null or self.root == new_root) {
            return Error.InvalidState;
        }

        const old_root = self.root;
        self.root = new_root;
        return old_root;
    }
};

/// Leaf part body storage.
/// `.raw` holds already transfer-encoded bytes (either a zero-copy view into
/// `doc.source` from parsing, or an arena copy from `setBodyRaw()`).
/// `.decoded` holds unencoded payload bytes from `setBodyDecoded()`; transfer
/// encoding is deferred until serialization so callers can inspect or edit the
/// part without paying for intermediate encoding passes.
pub const Body = union(enum) {
    empty,
    raw: []const u8,
    decoded: []const u8,
};

/// A node in the MIME tree (`.leaf`, `.multipart`, or `.message`).
/// Dirty flags control serializer fast paths: `dirty` bubbles up to all
/// ancestors via `markDirty()` so untouched subtrees can be copied verbatim
/// from `raw_span`, while granular flags (`headers_dirty`, `body_dirty`) allow
/// reusing untouched sections of a modified part.
/// Defaults (`dirty = true`, spans invalid) assume a newly created part; the
/// parser clears `dirty` and populates spans for untouched parsed parts.
pub const Part = struct {
    doc: *Document,
    kind: types.PartKind,
    parent: ?*Part = null,
    children: std.ArrayList(*Part) = .empty,
    dirty: bool = true,
    destroyed: bool = false,
    raw_span: types.Span = .invalid,
    header_span: types.Span = .invalid,
    body_span: types.Span = .invalid,
    headers: std.ArrayList(headers.Header) = .empty,
    headers_dirty: bool = false,

    boundary: []const u8 = "",
    preamble: []const u8 = "",
    epilogue: []const u8 = "",
    // Preserves framing line endings across edits when preamble or epilogue is empty
    // (e.g. a blank line before the first `--boundary` or trailing CRLF after `--boundary--`).
    has_preamble_eol: bool = false,
    closing_eol: []const u8 = "",

    body: Body = .empty,
    body_dirty: bool = false,

    /// Inserts a detached `child` from the same document at `idx`.
    /// Reparenting an attached part requires calling `detachChild()` first.
    /// Enforces arity (`.leaf` = 0 children, `.message` = 0..1) and rejects cycles.
    pub fn insertChild(self: *Part, idx: usize, child: *Part) Error!void {
        if (child.doc != self.doc) {
            return Error.InvalidArgument;
        }

        // no children for leaf parts.
        if (self.kind == types.PartKind.leaf) {
            return Error.InvalidState;
        }

        // message only allows 0 or 1 children.
        if (self.kind == types.PartKind.message and self.children.items.len > 0) {
            return Error.InvalidState;
        }

        if (self.destroyed or child.destroyed or !child.isDetached()) {
            return Error.InvalidState;
        }

        if (idx > self.children.items.len) {
            return Error.OutOfRange;
        }

        // check for cycles before inserting.
        var cur: ?*Part = self;
        while (cur) |node| {
            if (node == child) {
                return Error.InvalidState;
            }
            cur = node.parent;
        }

        try self.children.insert(self.doc.arena.allocator(), idx, child);
        child.parent = self;
        self.markDirty();
    }

    pub fn detachChild(self: *Part, idx: usize) Error!*Part {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        if (idx >= self.children.items.len) {
            return Error.OutOfRange;
        }

        const part = self.children.orderedRemove(idx);
        part.parent = null;
        self.markDirty();
        return part;
    }

    pub fn removeChild(self: *Part, idx: usize) Error!void {
        const child = try self.detachChild(idx);
        child.markDestroyedSubtree();
        // Memory is intentionally retained in `Document.arena` until `Document.destroy()`
        // so the `destroyed` tombstone stays readable if a stale handle is used.
    }

    pub fn moveChild(self: *Part, from_idx: usize, to_idx: usize) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        if (self.kind != types.PartKind.multipart) {
            return Error.InvalidState;
        }

        if (from_idx >= self.children.items.len or to_idx >= self.children.items.len) {
            return Error.OutOfRange;
        }

        if (from_idx == to_idx) {
            return;
        }

        // directly modify children, no OOM and parent stays the same. no need for detachChild here.
        const child = self.children.orderedRemove(from_idx);
        self.children.insertAssumeCapacity(to_idx, child);

        self.markDirty();
    }

    pub fn destroyDetached(self: *Part) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        if (!self.isDetached()) {
            return Error.InvalidState;
        }

        self.markDestroyedSubtree();
    }

    pub fn isDetached(self: *const Part) bool {
        return self.parent == null and self.doc.root != self;
    }

    fn markDirty(self: *Part) void {
        var cur: ?*Part = self;
        while (cur) |node| {
            node.dirty = true;
            cur = node.parent;
        }
    }

    pub fn markDestroyedSubtree(self: *Part) void {
        self.destroyed = true;
        self.parent = null;
        for (self.children.items) |c| {
            c.markDestroyedSubtree();
        }
    }

    pub fn findHeader(self: *const Part, name_ci: []const u8, start_idx: usize) ?usize {
        var i = start_idx;
        while (i < self.headers.items.len) {
            const h = self.headers.items[i];
            if (headers.Header.eqlIgnoreCase(h.name, name_ci)) {
                return i;
            }
            i += 1;
        }

        return null;
    }

    pub fn addHeader(self: *Part, name: []const u8, value: []const u8) Error!void {
        return self.insertHeader(self.headers.items.len, name, value);
    }

    pub fn insertHeader(self: *Part, idx: usize, name: []const u8, value: []const u8) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        if (idx > self.headers.items.len) {
            return Error.OutOfRange;
        }

        try headers.Header.validateName(name);
        try headers.Header.validateValue(value);

        const arena = self.doc.arena.allocator();
        const name_copy = try arena.dupe(u8, name);
        const raw_copy = try arena.dupe(u8, value);
        const unfolded = try headers.Header.unfold(arena, raw_copy);

        try self.headers.insert(arena, idx, .{
            .name = name_copy,
            .raw_value = raw_copy,
            .value = unfolded,
            .is_dirty = true,
        });
        self.headers_dirty = true;
        self.markDirty();
    }

    /// Replaces the first case-insensitive match for `name` in place (preserving
    /// its original name casing and position) and removes any later duplicates.
    /// Appends a new header if `name` is not present.
    pub fn setHeader(self: *Part, name: []const u8, value: []const u8) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        try headers.Header.validateName(name);
        try headers.Header.validateValue(value);

        const first_idx = self.findHeader(name, 0) orelse {
            return self.insertHeader(self.headers.items.len, name, value);
        };

        const arena = self.doc.arena.allocator();
        const raw_copy = try arena.dupe(u8, value);
        const unfolded = try headers.Header.unfold(arena, raw_copy);

        const h = &self.headers.items[first_idx];
        h.raw_value = raw_copy;
        h.value = unfolded;
        h.span = .{ .offset = 0, .len = 0, .valid = false };
        h.is_dirty = true;

        // Remove any subsequent duplicate occurrences.
        var i = first_idx + 1;
        while (i < self.headers.items.len) {
            if (headers.Header.eqlIgnoreCase(self.headers.items[i].name, name)) {
                _ = self.headers.orderedRemove(i);
            } else {
                i += 1;
            }
        }

        self.headers_dirty = true;
        self.markDirty();
    }

    pub fn setHeaderAt(self: *Part, idx: usize, value: []const u8) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        if (idx >= self.headers.items.len) {
            return Error.OutOfRange;
        }

        try headers.Header.validateValue(value);

        const arena = self.doc.arena.allocator();
        const raw_copy = try arena.dupe(u8, value);
        const unfolded = try headers.Header.unfold(arena, raw_copy);

        const h = &self.headers.items[idx];
        h.raw_value = raw_copy;
        h.value = unfolded;
        h.span = .{ .offset = 0, .len = 0, .valid = false };
        h.is_dirty = true;
        self.headers_dirty = true;
        self.markDirty();
    }

    pub fn removeHeaderAt(self: *Part, idx: usize) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        if (idx >= self.headers.items.len) {
            return Error.OutOfRange;
        }

        _ = self.headers.orderedRemove(idx);
        self.headers_dirty = true;
        self.markDirty();
    }

    pub fn removeAllHeaders(self: *Part, name: []const u8) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        var removed = false;
        var i: usize = 0;
        while (i < self.headers.items.len) {
            if (headers.Header.eqlIgnoreCase(self.headers.items[i].name, name)) {
                _ = self.headers.orderedRemove(i);
                removed = true;
            } else {
                i += 1;
            }
        }

        if (removed) {
            self.headers_dirty = true;
            self.markDirty();
        }
    }

    /// Sets an explicit RFC 2046 boundary for a `.multipart` part.
    /// Passing `""` clears the explicit boundary so the serializer will
    /// auto-generate a collision-free one.
    pub fn setBoundary(self: *Part, boundary: []const u8) Error!void {
        if (self.kind != types.PartKind.multipart or self.destroyed) {
            return Error.InvalidState;
        }

        if (boundary.len > 0 and !isValidBoundary(boundary)) {
            return Error.InvalidArgument;
        }

        if (boundary.len == 0) {
            self.boundary = "";
        } else {
            self.boundary = try self.doc.arena.allocator().dupe(u8, boundary);
        }

        self.markDirty();
    }

    pub fn setPreamble(self: *Part, preamble: []const u8) Error!void {
        if (self.kind != types.PartKind.multipart or self.destroyed) {
            return Error.InvalidState;
        }

        if (preamble.len > 0) {
            self.preamble = try self.doc.arena.allocator().dupe(u8, preamble);
        } else {
            self.preamble = "";
            self.has_preamble_eol = false;
        }

        self.markDirty();
    }

    pub fn setEpilogue(self: *Part, epilogue: []const u8) Error!void {
        if (self.kind != types.PartKind.multipart or self.destroyed) {
            return Error.InvalidState;
        }

        if (epilogue.len > 0) {
            self.epilogue = try self.doc.arena.allocator().dupe(u8, epilogue);
        } else {
            self.epilogue = "";
            self.closing_eol = "";
        }

        self.markDirty();
    }

    /// Validates RFC 2046 Section 5.1.1 boundary BNF: 0*69<bchars> bcharsnospace.
    pub fn isValidBoundary(boundary: []const u8) bool {
        if (boundary.len == 0 or boundary.len > 70) {
            return false;
        }
        if (!isBcharNoSpace(boundary[boundary.len - 1])) {
            return false;
        }
        for (boundary[0 .. boundary.len - 1]) |c| {
            if (c != ' ' and !isBcharNoSpace(c)) {
                return false;
            }
        }
        return true;
    }

    fn isBcharNoSpace(c: u8) bool {
        return switch (c) {
            '0'...'9',
            'A'...'Z',
            'a'...'z',
            '\'',
            '(',
            ')',
            '+',
            '_',
            ',',
            '-',
            '.',
            '/',
            ':',
            '=',
            '?',
            => true,
            else => false,
        };
    }

    pub fn isMultipartDigest(self: *const Part) bool {
        const idx = self.findHeader("Content-Type", 0) orelse return false;
        return headers.Header.isMultipartDigest(self.headers.items[idx].value);
    }

    pub fn isMultipartSigned(self: *const Part) bool {
        if (self.findHeader("Content-Type", 0)) |idx| {
            return headers.Header.isMultipartSigned(self.headers.items[idx].value);
        }
        return false;
    }

    pub fn isMultipartEncrypted(self: *const Part) bool {
        if (self.findHeader("Content-Type", 0)) |idx| {
            return headers.Header.isMultipartEncrypted(self.headers.items[idx].value);
        }
        return false;
    }

    pub fn isMessageRfc822(self: *const Part) bool {
        if (self.findHeader("Content-Type", 0)) |idx| {
            return headers.Header.isMessageRfc822(self.headers.items[idx].value);
        }
        // RFC 2046 Section 5.1.5: untyped child of multipart/digest defaults to message/rfc822.
        if (self.parent) |p| {
            return p.isMultipartDigest();
        }
        return false;
    }

    pub fn isMessageGlobal(self: *const Part) bool {
        const idx = self.findHeader("Content-Type", 0) orelse return false;
        return headers.Header.isMessageGlobal(self.headers.items[idx].value);
    }

    pub fn matchesMediaType(self: *const Part, expected_typ: []const u8, expected_sub: []const u8) bool {
        const idx = self.findHeader("Content-Type", 0) orelse return false;
        return headers.Header.hasMediaType(self.headers.items[idx].value, expected_typ, expected_sub);
    }

    /// Returns true if this part is a `.leaf` whose effective media type is `text/*`
    /// (explicit `text/*` or untyped leaf outside `multipart/digest` per RFC 2045 Section 5.2).
    pub fn isEffectiveTextLeaf(self: *const Part) bool {
        if (self.kind != .leaf) {
            return false;
        }
        if (self.findHeader("Content-Type", 0)) |ct_idx| {
            return headers.Header.isTextMediaType(self.headers.items[ct_idx].value);
        }
        if (self.parent) |p| {
            return !p.isMultipartDigest();
        }
        return true;
    }

    pub fn cteRaw(self: *const Part) []const u8 {
        const idx = self.findHeader("Content-Transfer-Encoding", 0) orelse return "";
        return self.headers.items[idx].value;
    }

    pub fn cte(self: *const Part) types.CTE {
        const v = headers.Header.singleToken(self.cteRaw()) orelse {
            return .unknown;
        };

        if (v.len == 0) {
            // default per RFC 2045 6.1
            return .seven_bit;
        }

        if (std.ascii.eqlIgnoreCase(v, "7bit")) {
            return .seven_bit;
        }
        if (std.ascii.eqlIgnoreCase(v, "8bit")) {
            return .eight_bit;
        }

        if (std.ascii.eqlIgnoreCase(v, "base64")) {
            return .base64;
        }

        if (std.ascii.eqlIgnoreCase(v, "binary")) {
            return .binary;
        }

        if (std.ascii.eqlIgnoreCase(v, "quoted-printable")) {
            return .quoted_printable;
        }

        return .unknown;
    }

    /// Returns raw transfer-encoded bytes for a `.leaf` part, or `""` if the
    /// part is non-leaf, empty, or holds a `.decoded` body (whose encoding is
    /// deferred until serialization).
    pub fn bodyRaw(self: *const Part) []const u8 {
        if (self.kind != .leaf) {
            return "";
        }

        return switch (self.body) {
            .raw => |bytes| bytes,
            .empty, .decoded => "",
        };
    }

    fn cteName(value: types.CTE) []const u8 {
        return switch (value) {
            .seven_bit => "7bit",
            .eight_bit => "8bit",
            .base64 => "base64",
            .quoted_printable => "quoted-printable",
            .binary => "binary",
            .auto, .unknown => unreachable,
        };
    }

    /// Stores unencoded payload bytes on a `.leaf` part (copied into the
    /// document arena) and updates `Content-Transfer-Encoding`.
    /// `.auto` is resolved immediately via `ctelib.selectAuto()`; actual
    /// encoding happens during serialization.
    pub fn setBodyDecoded(self: *Part, decoded_bytes: []const u8, target_cte: types.CTE) Error!void {
        if (self.kind != .leaf or self.destroyed) {
            return Error.InvalidState;
        }

        const resolved_cte: types.CTE = switch (target_cte) {
            .auto => ctelib.selectAuto(decoded_bytes),
            .seven_bit, .eight_bit, .binary, .quoted_printable, .base64 => target_cte,
            .unknown => return Error.UnsupportedEncoding,
        };

        const dup = if (decoded_bytes.len == 0) "" else try self.doc.arena.allocator().dupe(u8, decoded_bytes);
        try self.setHeader("Content-Transfer-Encoding", cteName(resolved_cte));

        self.body = .{ .decoded = dup };
        self.body_span = .invalid;
        self.body_dirty = true;
        self.markDirty();
    }

    /// Stores already transfer-encoded bytes on a `.leaf` part (copied into the
    /// document arena). Updates `Content-Transfer-Encoding` for standard CTEs,
    /// or leaves the existing header untouched for `.auto`/`.unknown`
    /// so custom `x-` encodings can be preserved.
    pub fn setBodyRaw(self: *Part, encoded_bytes: []const u8, encoding: types.CTE) Error!void {
        if (self.kind != .leaf or self.destroyed) {
            return Error.InvalidState;
        }

        switch (encoding) {
            .seven_bit, .eight_bit, .binary, .quoted_printable, .base64 => {
                try self.setHeader("Content-Transfer-Encoding", cteName(encoding));
            },
            .auto, .unknown => {
                // Leave any existing Content-Transfer-Encoding header untouched (useful for custom/x-token CTEs).
            },
        }

        const dup = if (encoded_bytes.len == 0) "" else try self.doc.arena.allocator().dupe(u8, encoded_bytes);
        self.body = .{ .raw = dup };
        self.body_span = .invalid;
        self.body_dirty = true;
        self.markDirty();
    }

    pub fn decodeBodyToWriter(self: *const Part, w: *std.Io.Writer) Error!void {
        if (self.kind != .leaf or self.destroyed) {
            return Error.InvalidState;
        }

        switch (self.body) {
            .empty => {},
            .decoded => |bytes| {
                try w.writeAll(bytes);
            },
            .raw => |bytes| {
                const encoding = self.cte();
                if (encoding == .unknown) {
                    return Error.UnsupportedEncoding;
                }
                try ctelib.decode(encoding, bytes, w);
            },
        }
    }

    pub fn decodeBodyAlloc(self: *const Part, allocator: std.mem.Allocator) Error![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        self.decodeBodyToWriter(&out.writer) catch |e| {
            if (e == error.WriteFailed) {
                return error.OutOfMemory;
            }
            return e;
        };
        return try out.toOwnedSlice();
    }
};

test "Document.create and destroy" {
    const doc = try Document.create(std.testing.allocator, .leaf);
    defer doc.destroy();

    try std.testing.expectEqual(types.PartKind.leaf, doc.root.kind);
    try std.testing.expectEqual(doc, doc.root.doc);
    try std.testing.expect(doc.root.parent == null);
    try std.testing.expect(doc.root.dirty);
    try std.testing.expect(!doc.root.destroyed);
    try std.testing.expectEqual(@as(usize, 0), doc.root.children.items.len);

    const mp_doc = try Document.create(std.testing.allocator, .multipart);
    try std.testing.expectEqual(types.PartKind.multipart, mp_doc.root.kind);
    mp_doc.destroy();
}

test "Document.createPart and setRoot" {
    const doc1 = try Document.create(std.testing.allocator, .leaf);
    defer doc1.destroy();

    const doc2 = try Document.create(std.testing.allocator, .leaf);
    defer doc2.destroy();

    const orig_root = doc1.root;

    // Create a detached multipart node in doc1
    const new_root = try doc1.createPart(.multipart);
    try std.testing.expectEqual(doc1, new_root.doc);
    try std.testing.expectEqual(types.PartKind.multipart, new_root.kind);
    try std.testing.expect(new_root.parent == null);

    // Setting root to current root -> InvalidState
    try std.testing.expectError(Error.InvalidState, doc1.setRoot(orig_root));

    // Cross-document setRoot -> InvalidArgument
    const foreign = try doc2.createPart(.leaf);
    try std.testing.expectError(Error.InvalidArgument, doc1.setRoot(foreign));

    // Destroyed part -> InvalidState
    const dead = try doc1.createPart(.leaf);
    dead.destroyed = true;
    try std.testing.expectError(Error.InvalidState, doc1.setRoot(dead));

    // Valid swap returns old root (now detached)
    const old_root = try doc1.setRoot(new_root);
    try std.testing.expectEqual(orig_root, old_root);
    try std.testing.expectEqual(new_root, doc1.root);
}

test "Part tree operations: insert, detach, reparent, move, remove, destroy, dirty bubbling" {
    const doc = try Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    const other_doc = try Document.create(std.testing.allocator, .leaf);
    defer other_doc.destroy();

    const a = try doc.createPart(.leaf);
    const b = try doc.createPart(.leaf);
    const c = try doc.createPart(.multipart);
    const msg = try doc.createPart(.message);
    const inner = try doc.createPart(.leaf);

    try std.testing.expect(!doc.root.isDetached());
    try std.testing.expect(a.isDetached());

    // Insert a, c, then b in the middle -> [a, b, c]
    try doc.root.insertChild(0, a);
    try doc.root.insertChild(1, c);
    try doc.root.insertChild(1, b);
    try std.testing.expectEqual(@as(usize, 3), doc.root.children.items.len);
    try std.testing.expectEqual(a, doc.root.children.items[0]);
    try std.testing.expectEqual(b, doc.root.children.items[1]);
    try std.testing.expectEqual(c, doc.root.children.items[2]);
    try std.testing.expectEqual(doc.root, a.parent);
    try std.testing.expect(!a.isDetached());

    // Leaf rejects children; out-of-range insert fails; already-attached child fails; cross-doc fails
    try std.testing.expectError(Error.InvalidState, a.insertChild(0, msg));
    try std.testing.expectError(Error.OutOfRange, doc.root.insertChild(99, msg));
    try std.testing.expectError(Error.InvalidState, doc.root.insertChild(0, a));
    try std.testing.expectError(Error.InvalidArgument, doc.root.insertChild(0, other_doc.root));

    // Message allows 0..1 child only
    try msg.insertChild(0, inner);
    const extra = try doc.createPart(.leaf);
    try std.testing.expectError(Error.InvalidState, msg.insertChild(1, extra));
    try c.insertChild(0, msg);

    // Cycle check: cannot insert detached ancestor into its own descendant or self
    const sub = try doc.createPart(.multipart);
    const sub_child = try doc.createPart(.multipart);
    try sub.insertChild(0, sub_child);
    try std.testing.expectError(Error.InvalidState, sub.insertChild(0, sub));
    try std.testing.expectError(Error.InvalidState, sub_child.insertChild(0, sub));

    // Dirty bubbling: clear dirty flags, mutate deep node, verify ancestors become dirty but siblings stay clean
    doc.root.dirty = false;
    a.dirty = false;
    b.dirty = false;
    c.dirty = false;
    msg.dirty = false;
    inner.dirty = false;
    inner.markDirty();
    try std.testing.expect(inner.dirty);
    try std.testing.expect(msg.dirty);
    try std.testing.expect(c.dirty);
    try std.testing.expect(doc.root.dirty);
    try std.testing.expect(!a.dirty);
    try std.testing.expect(!b.dirty);

    // Move child: [a, b, c] -> move 2 to 0 -> [c, a, b]; no-op move 1->1 succeeds
    try doc.root.moveChild(2, 0);
    try std.testing.expectEqual(c, doc.root.children.items[0]);
    try std.testing.expectEqual(a, doc.root.children.items[1]);
    try std.testing.expectEqual(b, doc.root.children.items[2]);
    try doc.root.moveChild(1, 1);
    try std.testing.expectError(Error.OutOfRange, doc.root.moveChild(0, 5));
    try std.testing.expectError(Error.InvalidState, msg.moveChild(0, 0));

    // Detach and reparent: detach `b` from root and insert into `c`
    const detached_b = try doc.root.detachChild(2);
    try std.testing.expectEqual(b, detached_b);
    try std.testing.expect(detached_b.isDetached());
    try std.testing.expect(detached_b.parent == null);
    try c.insertChild(1, detached_b);
    try std.testing.expectEqual(c, detached_b.parent);
    try std.testing.expectError(Error.OutOfRange, doc.root.detachChild(10));

    // Destroy detached subtree vs. rejecting attached/root destroy
    try std.testing.expectError(Error.InvalidState, doc.root.destroyDetached());
    try std.testing.expectError(Error.InvalidState, a.destroyDetached());
    try sub.destroyDetached();
    try std.testing.expect(sub.destroyed);
    try std.testing.expect(sub_child.destroyed);
    try std.testing.expectError(Error.InvalidState, sub.destroyDetached());

    // Remove child destroys child and its entire subtree
    try doc.root.removeChild(0); // removes `c` (which holds `msg` -> `inner` and `b`)
    try std.testing.expect(c.destroyed);
    try std.testing.expect(msg.destroyed);
    try std.testing.expect(inner.destroyed);
    try std.testing.expect(b.destroyed);
    try std.testing.expectEqual(@as(usize, 1), doc.root.children.items.len);
    try std.testing.expectEqual(a, doc.root.children.items[0]);
}

test "Part header operations: add, insert, find, set, setAt, removeAt, removeAll, and dirty bubbling" {
    const doc = try Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    const child = try doc.createPart(.leaf);
    try doc.root.insertChild(0, child);
    doc.root.dirty = false;
    child.dirty = false;

    // Add headers (including folded value and repeatable Received headers)
    try child.addHeader("Content-Type", "text/plain;\r\n charset=utf-8");
    try child.addHeader("Received", "from a");
    try child.addHeader("Received", "from b");
    try child.insertHeader(0, "MIME-Version", "1.0");

    try std.testing.expect(child.headers_dirty);
    try std.testing.expect(child.dirty);
    try std.testing.expect(doc.root.dirty);

    try std.testing.expectEqual(@as(usize, 4), child.headers.items.len);
    try std.testing.expectEqualStrings("MIME-Version", child.headers.items[0].name);
    try std.testing.expectEqualStrings("text/plain;\r\n charset=utf-8", child.headers.items[1].raw_value);
    try std.testing.expectEqualStrings("text/plain; charset=utf-8", child.headers.items[1].value);

    // Case-insensitive find + iterating repeatable headers
    try std.testing.expectEqual(@as(?usize, 1), child.findHeader("content-type", 0));
    const first_rcv = child.findHeader("RECEIVED", 0).?;
    try std.testing.expectEqual(@as(usize, 2), first_rcv);
    try std.testing.expectEqual(@as(?usize, 3), child.findHeader("received", first_rcv + 1));
    try std.testing.expect(child.findHeader("received", 4) == null);

    // setHeader replaces first match in-place (preserving position & original name) and removes duplicates
    try child.setHeader("received", "from merged");
    try std.testing.expectEqual(@as(usize, 3), child.headers.items.len);
    try std.testing.expectEqualStrings("Received", child.headers.items[2].name);
    try std.testing.expectEqualStrings("from merged", child.headers.items[2].value);

    // setHeader appends when no match exists
    try child.setHeader("Subject", "This\r\n is a test");
    try std.testing.expectEqual(@as(usize, 4), child.headers.items.len);
    try std.testing.expectEqualStrings("This is a test", child.headers.items[3].value);

    // setHeaderAt preserves name & position
    try child.setHeaderAt(3, "Updated subject");
    try std.testing.expectEqualStrings("Subject", child.headers.items[3].name);
    try std.testing.expectEqualStrings("Updated subject", child.headers.items[3].value);

    // Validation & bounds errors
    try std.testing.expectError(Error.InvalidHeader, child.addHeader("Bad:Name", "val"));
    try std.testing.expectError(Error.InvalidHeader, child.addHeader("X-Test", "bad\r\nInjected: 1"));
    try std.testing.expectError(Error.OutOfRange, child.insertHeader(99, "X-Test", "val"));
    try std.testing.expectError(Error.OutOfRange, child.setHeaderAt(99, "val"));
    try std.testing.expectError(Error.OutOfRange, child.removeHeaderAt(99));

    // removeHeaderAt and removeAllHeaders
    try child.removeHeaderAt(0); // removes MIME-Version
    try std.testing.expectEqual(@as(usize, 3), child.headers.items.len);
    try child.addHeader("X-Tag", "1");
    try child.addHeader("x-tag", "2");
    try child.removeAllHeaders("X-TAG");
    try std.testing.expectEqual(@as(usize, 3), child.headers.items.len);
    try std.testing.expect(child.findHeader("x-tag", 0) == null);
}

test "Part multipart framing metadata: boundary, preamble, epilogue" {
    const doc = try Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    const leaf = try doc.createPart(.leaf);
    try doc.root.insertChild(0, leaf);

    // Non-multipart rejects setBoundary/setPreamble/setEpilogue
    try std.testing.expectError(Error.InvalidState, leaf.setBoundary("abc"));
    try std.testing.expectError(Error.InvalidState, leaf.setPreamble("pre"));
    try std.testing.expectError(Error.InvalidState, leaf.setEpilogue("epi"));

    // Valid RFC 2046 boundaries (including inner space and max 70 chars)
    doc.root.dirty = false;
    try doc.root.setBoundary("----=_Part 001'()+,-./:=?");
    try std.testing.expectEqualStrings("----=_Part 001'()+,-./:=?", doc.root.boundary);
    try std.testing.expect(doc.root.dirty);

    const exact70: [70]u8 = @splat('b');
    try doc.root.setBoundary(&exact70);
    try std.testing.expectEqualStrings(&exact70, doc.root.boundary);

    // Empty slice clears explicit boundary
    try doc.root.setBoundary("");
    try std.testing.expectEqualStrings("", doc.root.boundary);

    // Invalid boundaries: >70 chars, trailing space, illegal char
    const over70: [71]u8 = @splat('b');
    try std.testing.expectError(Error.InvalidArgument, doc.root.setBoundary(&over70));
    try std.testing.expectError(Error.InvalidArgument, doc.root.setBoundary("trailing "));
    try std.testing.expectError(Error.InvalidArgument, doc.root.setBoundary("bad;char"));

    // Preamble and epilogue
    try doc.root.setPreamble("This is a multi-part message in MIME format.\r\n");
    try doc.root.setEpilogue("Trailing epilogue\r\n");
    try std.testing.expectEqualStrings("This is a multi-part message in MIME format.\r\n", doc.root.preamble);
    try std.testing.expectEqualStrings("Trailing epilogue\r\n", doc.root.epilogue);
}

test "Part leaf body and CTE: cte, bodyRaw, setBodyDecoded, setBodyRaw, decodeBodyToWriter" {
    const doc = try Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    const leaf = try doc.createPart(.leaf);
    try doc.root.insertChild(0, leaf);

    // Default CTE is 7bit when no header is present
    try std.testing.expectEqual(types.CTE.seven_bit, leaf.cte());
    try std.testing.expectEqualStrings("", leaf.cteRaw());
    try std.testing.expectEqualStrings("", leaf.bodyRaw());

    // setBodyDecoded with .auto picks base64 for binary with NUL and sets header
    const bin_payload = "\x89PNG\r\n\x1a\n\x00";
    try leaf.setBodyDecoded(bin_payload, .auto);
    try std.testing.expectEqual(types.CTE.base64, leaf.cte());
    try std.testing.expectEqualStrings("base64", leaf.cteRaw());
    try std.testing.expectEqualStrings("", leaf.bodyRaw()); // decoded body is not raw-resident

    var sink1: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink1.deinit();
    try leaf.decodeBodyToWriter(&sink1.writer);
    try std.testing.expectEqualSlices(u8, bin_payload, sink1.written());

    // setBodyRaw stores pre-encoded base64 and decodeBodyToWriter decodes it
    try leaf.setBodyRaw("Zm9v\r\nYmFy", .base64);
    try std.testing.expectEqualStrings("Zm9v\r\nYmFy", leaf.bodyRaw());
    try std.testing.expectEqual(types.CTE.base64, leaf.cte());

    var sink2: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink2.deinit();
    try leaf.decodeBodyToWriter(&sink2.writer);
    try std.testing.expectEqualStrings("foobar", sink2.written());

    // Custom/unknown CTE preserves raw bytes and decodeBodyToWriter returns UnsupportedEncoding
    try leaf.setHeader("Content-Transfer-Encoding", "x-custom-cte");
    try leaf.setBodyRaw("custom-bytes", .unknown);
    try std.testing.expectEqual(types.CTE.unknown, leaf.cte());
    try std.testing.expectEqualStrings("x-custom-cte", leaf.cteRaw());
    try std.testing.expectEqualStrings("custom-bytes", leaf.bodyRaw());

    var discarding: std.Io.Writer.Discarding = .init(&.{});
    try std.testing.expectError(Error.UnsupportedEncoding, leaf.decodeBodyToWriter(&discarding.writer));

    // Non-leaf rejects body setters & decoder
    try std.testing.expectError(Error.InvalidState, doc.root.setBodyDecoded("x", .seven_bit));
    try std.testing.expectError(Error.InvalidState, doc.root.setBodyRaw("x", .seven_bit));
    try std.testing.expectError(Error.InvalidState, doc.root.decodeBodyToWriter(&discarding.writer));
}

test "Part.matchesMediaType and isEffectiveTextLeaf" {
    const doc = try Document.create(std.testing.allocator, .multipart);
    defer doc.destroy();

    try doc.root.addHeader("Content-Type", "MULTIPART/ALTERNATIVE; boundary=\"b\"");
    try std.testing.expect(doc.root.matchesMediaType("multipart", "alternative"));
    try std.testing.expect(!doc.root.matchesMediaType("multipart", "mixed"));
    try std.testing.expect(!doc.root.isEffectiveTextLeaf());

    const msg_part = try doc.createPart(.message);
    try std.testing.expect(!msg_part.matchesMediaType("message", "rfc822"));
    try std.testing.expect(!msg_part.isEffectiveTextLeaf());
    try msg_part.destroyDetached();

    // Untyped leaf at root defaults to text/plain
    const root_leaf_doc = try Document.create(std.testing.allocator, .leaf);
    defer root_leaf_doc.destroy();
    try std.testing.expect(root_leaf_doc.root.isEffectiveTextLeaf());

    // Untyped leaf under multipart/mixed defaults to text/plain; explicit text/* is also text leaf
    const mixed = try doc.createPart(.multipart);
    try mixed.addHeader("Content-Type", "multipart/mixed; boundary=\"m\"");
    try doc.root.insertChild(0, mixed);

    const untyped_mixed = try doc.createPart(.leaf);
    try mixed.insertChild(0, untyped_mixed);
    try std.testing.expect(untyped_mixed.isEffectiveTextLeaf());

    const text_plain = try doc.createPart(.leaf);
    try text_plain.addHeader("Content-Type", "TEXT/PLAIN; charset=utf-8");
    try mixed.insertChild(1, text_plain);
    try std.testing.expect(text_plain.isEffectiveTextLeaf());

    const text_html = try doc.createPart(.leaf);
    try text_html.addHeader("Content-Type", "text/html");
    try mixed.insertChild(2, text_html);
    try std.testing.expect(text_html.isEffectiveTextLeaf());

    const octets = try doc.createPart(.leaf);
    try octets.addHeader("Content-Type", "application/octet-stream");
    try mixed.insertChild(3, octets);
    try std.testing.expect(!octets.isEffectiveTextLeaf());

    // Untyped leaf under multipart/digest defaults to message/rfc822, not text/*
    const digest = try doc.createPart(.multipart);
    try digest.addHeader("Content-Type", "multipart/digest; boundary=\"d\"");
    try doc.root.insertChild(1, digest);

    const digest_child = try doc.createPart(.leaf);
    try digest.insertChild(0, digest_child);
    try std.testing.expect(!digest_child.isEffectiveTextLeaf());
}
