const alloc = @import("allocator.zig");
const abi_types = @import("abi_types.zig");
const std = @import("std");
const headers = @import("headers.zig");

pub const Error = error{
    AbiMismatch,
    InvalidArgument,
    InvalidState,
    InvalidHeader,
    NotFound,
    OutOfRange,
    OutOfMemory,
};

pub const Document = struct {
    backing: alloc.BackingAllocator,
    arena: std.heap.ArenaAllocator,
    root: *Part,

    pub fn create(raw_allocator: ?*const abi_types.PantoAllocator, root_kind: abi_types.PantoPartKind) Error!*Document {
        try validateKind(root_kind);

        var backing = try alloc.BackingAllocator.init(raw_allocator);

        const doc = try backing.allocator().create(Document);
        doc.backing = backing;

        errdefer {
            var b = doc.backing;
            b.allocator().destroy(doc);
        }

        doc.arena = std.heap.ArenaAllocator.init(doc.backing.allocator());
        errdefer doc.arena.deinit();

        const root = try doc.createPart(root_kind);
        doc.root = root;

        return doc;
    }

    pub fn destroy(self: *Document) void {
        self.arena.deinit();
        var backing = self.backing;
        backing.allocator().destroy(self);
    }

    pub fn toOpaque(self: *Document) *abi_types.PantoDoc {
        return @ptrCast(self);
    }

    pub fn toOpaqueConst(self: *const Document) *const abi_types.PantoDoc {
        return @ptrCast(self);
    }

    pub fn fromOpaque(ptr: *abi_types.PantoDoc) *Document {
        return @ptrCast(@alignCast(ptr));
    }

    pub fn fromOpaqueConst(ptr: *const abi_types.PantoDoc) *const Document {
        return @ptrCast(@alignCast(ptr));
    }

    pub fn createPart(self: *Document, kind: abi_types.PantoPartKind) Error!*Part {
        try validateKind(kind);

        const new_part = try self.arena.allocator().create(Part);
        new_part.* = .{
            .doc = self,
            .kind = kind,
        };

        return new_part;
    }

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

    fn validateKind(kind: abi_types.PantoPartKind) Error!void {
        switch (kind) {
            .leaf, .multipart, .message => {},
            _ => return Error.InvalidArgument,
        }
    }
};

pub const Part = struct {
    doc: *Document,
    kind: abi_types.PantoPartKind,
    parent: ?*Part = null,
    children: std.ArrayList(*Part) = .empty,
    dirty: bool = true,
    destroyed: bool = false,
    raw_span: abi_types.PantoSpan = .{ .offset = 0, .len = 0, .valid = false },
    header_span: abi_types.PantoSpan = .{ .offset = 0, .len = 0, .valid = false },
    body_span: abi_types.PantoSpan = .{ .offset = 0, .len = 0, .valid = false },
    headers: std.ArrayList(headers.Header) = .empty,
    headers_dirty: bool = false,

    pub fn insertChild(self: *Part, idx: usize, child: *Part) Error!void {
        if (child.doc != self.doc) {
            return Error.InvalidArgument;
        }

        // no children for leaf parts.
        if (self.kind == abi_types.PantoPartKind.leaf) {
            return Error.InvalidState;
        }

        // message only allows 0 or 1 children.
        if (self.kind == abi_types.PantoPartKind.message and self.children.items.len > 0) {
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
        // TODO should we free memory here?
    }

    pub fn moveChild(self: *Part, from_idx: usize, to_idx: usize) Error!void {
        if (self.destroyed) {
            return Error.InvalidState;
        }

        if (self.kind != abi_types.PantoPartKind.multipart) {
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

    pub fn markDirty(self: *Part) void {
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

    pub fn toOpaque(self: *Part) *abi_types.PantoPart {
        return @ptrCast(self);
    }

    pub fn toOpaqueConst(self: *const Part) *const abi_types.PantoPart {
        return @ptrCast(self);
    }

    pub fn fromOpaque(ptr: *abi_types.PantoPart) *Part {
        return @ptrCast(@alignCast(ptr));
    }

    pub fn fromOpaqueConst(ptr: *const abi_types.PantoPart) *const Part {
        return @ptrCast(@alignCast(ptr));
    }
};

test "Document.create and destroy with default and custom allocators" {
    // Default allocator (null)
    const doc = try Document.create(null, .leaf);
    defer doc.destroy();

    try std.testing.expectEqual(abi_types.PantoPartKind.leaf, doc.root.kind);
    try std.testing.expectEqual(doc, doc.root.doc);
    try std.testing.expect(doc.root.parent == null);
    try std.testing.expect(doc.root.dirty);
    try std.testing.expect(!doc.root.destroyed);
    try std.testing.expectEqual(@as(usize, 0), doc.root.children.items.len);

    // Invalid root_kind -> InvalidArgument
    const bad_kind: abi_types.PantoPartKind = @fromBackingInt(@intCast(99));
    try std.testing.expectError(error.InvalidArgument, Document.create(null, bad_kind));

    // Custom allocator backed by std.testing.allocator verifies zero leaks on destroy
    const MockAlloc = struct {
        backing: std.mem.Allocator,
        allocs: usize = 0,
        frees: usize = 0,

        const Meta = struct {
            total: usize,
        };

        fn allocCb(ctx: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const total = @sizeOf(Meta) + size;
            const mem = self.backing.alignedAlloc(u8, .fromByteUnits(@alignOf(Meta)), total) catch {
                return null;
            };
            const meta: *Meta = @ptrCast(@alignCast(mem.ptr));
            meta.total = total;
            self.allocs += 1;
            return @ptrCast(mem.ptr + @sizeOf(Meta));
        }

        fn freeCb(ctx: ?*anyopaque, ptr: ?*anyopaque) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const p: [*]u8 = @ptrCast(ptr orelse return);
            const base: [*]align(@alignOf(Meta)) u8 = @alignCast(p - @sizeOf(Meta));
            const meta: *const Meta = @ptrCast(base);
            self.backing.free(base[0..meta.total]);
            self.frees += 1;
        }
    };

    var mock: MockAlloc = .{ .backing = std.testing.allocator };
    const custom: abi_types.PantoAllocator = .{
        .struct_size = @sizeOf(abi_types.PantoAllocator),
        .ctx = &mock,
        .alloc = &MockAlloc.allocCb,
        .realloc = null,
        .free = &MockAlloc.freeCb,
    };

    const custom_doc = try Document.create(&custom, .multipart);
    try std.testing.expectEqual(abi_types.PantoPartKind.multipart, custom_doc.root.kind);
    custom_doc.destroy();

    try std.testing.expect(mock.allocs > 0);
    try std.testing.expectEqual(mock.allocs, mock.frees);
}

test "Document.createPart and setRoot" {
    const doc1 = try Document.create(null, .leaf);
    defer doc1.destroy();

    const doc2 = try Document.create(null, .leaf);
    defer doc2.destroy();

    const orig_root = doc1.root;

    // Invalid kind -> InvalidArgument
    const bad_kind: abi_types.PantoPartKind = @fromBackingInt(@intCast(42));
    try std.testing.expectError(Error.InvalidArgument, doc1.createPart(bad_kind));

    // Create a detached multipart node in doc1
    const new_root = try doc1.createPart(.multipart);
    try std.testing.expectEqual(doc1, new_root.doc);
    try std.testing.expectEqual(abi_types.PantoPartKind.multipart, new_root.kind);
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
    const doc = try Document.create(null, .multipart);
    defer doc.destroy();

    const other_doc = try Document.create(null, .leaf);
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
    const doc = try Document.create(null, .multipart);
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
