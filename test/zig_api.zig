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
