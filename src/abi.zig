//! C ABI exported functions and types; every signature and struct layout here
//! must match `include/panto.h`.
//!
//! Boundary conventions:
//! - Fallible entrypoints call `prepareError(err)` first (validating
//!   `struct_size` and clearing stale error fields) and zero `out_*` pointers
//!   before validating inputs.
//! - Read-only `panto_part_*` getters route through `livePart`/`livePartConst`
//!   so `null` or destroyed handles return safe defaults instead of stale state.
//! - All internal Zig errors are translated to `PantoStatus` + `PantoError`.
const std = @import("std");
const build_options = @import("build_options");
const types = @import("abi_types.zig");
const alloclib = @import("allocator.zig");
const ctelib = @import("cte.zig");
const doclib = @import("doc.zig");
const parserlib = @import("parser.zig");
const serializerlib = @import("serializer.zig");
const smimelib = @import("smime.zig");
const hplib = @import("hp.zig");
const validatelib = @import("validate.zig");
const writerlib = @import("writer.zig");

pub const PantoStatus = types.PantoStatus;
pub const PantoCTE = types.PantoCTE;
pub const PantoPartKind = types.PantoPartKind;
pub const PantoLineEnding = types.PantoLineEnding;
pub const PantoParseMode = types.PantoParseMode;
pub const PantoDiagSeverity = types.PantoDiagSeverity;
pub const PantoDiagCode = types.PantoDiagCode;
pub const PantoSmimeKind = types.PantoSmimeKind;
pub const PantoSmimeType = types.PantoSmimeType;
pub const PantoSignedBytesMode = types.PantoSignedBytesMode;
pub const PantoHpMode = types.PantoHpMode;
pub const PantoHpState = types.PantoHpState;
pub const PantoParseFlags = types.PantoParseFlags;
pub const PantoParseOptions = types.PantoParseOptions;
pub const PantoWriteFlags = types.PantoWriteFlags;
pub const PantoWriteOptions = types.PantoWriteOptions;
pub const PantoDiagnostic = types.PantoDiagnostic;
pub const PantoDiagCallback = types.PantoDiagCallback;
pub const PantoDoc = types.PantoDoc;
pub const PantoPart = types.PantoPart;
pub const PantoHeader = types.PantoHeader;
pub const PantoSlice = types.PantoSlice;
pub const PantoBytes = types.PantoBytes;
pub const PantoSpan = types.PantoSpan;
pub const PantoError = types.PantoError;
pub const PantoAllocator = types.PantoAllocator;
pub const PantoWriter = types.PantoWriter;
pub const PantoSmimeInfo = types.PantoSmimeInfo;
pub const PantoSigningPrepOptions = types.PantoSigningPrepOptions;
pub const PantoWrapSignedOptions = types.PantoWrapSignedOptions;
pub const PantoWrapPkcs7Options = types.PantoWrapPkcs7Options;
pub const PantoWrapEncryptedOptions = types.PantoWrapEncryptedOptions;
pub const PantoHpInfo = types.PantoHpInfo;
pub const PantoHpHeader = types.PantoHpHeader;
pub const PantoHpComposeOptions = types.PantoHpComposeOptions;

fn docToOpaque(d: *doclib.Document) *PantoDoc {
    return @ptrCast(d);
}

fn docToOpaqueConst(d: *const doclib.Document) *const PantoDoc {
    return @ptrCast(d);
}

fn docFromOpaque(ptr: *PantoDoc) *doclib.Document {
    return @ptrCast(@alignCast(ptr));
}

fn docFromOpaqueConst(ptr: *const PantoDoc) *const doclib.Document {
    return @ptrCast(@alignCast(ptr));
}

fn partToOpaque(p: *doclib.Part) *PantoPart {
    return @ptrCast(p);
}

fn partToOpaqueConst(p: *const doclib.Part) *const PantoPart {
    return @ptrCast(p);
}

fn partFromOpaque(ptr: *PantoPart) *doclib.Part {
    return @ptrCast(@alignCast(ptr));
}

fn partFromOpaqueConst(ptr: *const PantoPart) *const doclib.Part {
    return @ptrCast(@alignCast(ptr));
}

fn mapAllocError(err: ?*PantoError, e: alloclib.InitError) PantoStatus {
    return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid allocator struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "allocator missing alloc/free callback"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
    };
}

export fn panto_version() [*:0]const u8 {
    return build_options.version_string.ptr;
}

export fn panto_version_numbers(major: ?*u32, minor: ?*u32, patch: ?*u32) void {
    if (major) |m| m.* = build_options.version_major;
    if (minor) |m| m.* = build_options.version_minor;
    if (patch) |p| p.* = build_options.version_patch;
}

export fn panto_error_init(err: ?*PantoError) void {
    const e = err orelse return;

    e.* = PantoError{
        .struct_size = @sizeOf(PantoError),
        .code = .ok,
        // no offset, usize is unsigned and 0 technically is a valid offset.
        .byte_offset = std.math.maxInt(usize),
        .column = 0,
        .line = 0,
        .message = @splat(0),
    };
}

export fn panto_status_string(code: PantoStatus) [*:0]const u8 {
    return switch (code) {
        .ok => "ok",
        .err_invalid_arg => "invalid argument",
        .err_abi_mismatch => "ABI mismatch: invalid or unsupported struct_size",
        .err_oom => "out of memory",
        .err_syntax => "MIME syntax error",
        .err_limit_exceeded => "configured parse limit exceeded",
        .err_unsupported_encoding => "unsupported Content-Transfer-Encoding",
        .err_invalid_header => "invalid header name or value",
        .err_invalid_state => "invalid entity or tree state",
        .err_not_found => "not found",
        .err_out_of_range => "index out of range",
        .err_boundary_collision => "multipart boundary collision",
        .err_encoding_violation => "Content-Transfer-Encoding violation",
        .err_io => "I/O callback error",
        _ => "unknown status",
    };
}

export fn panto_parse_options_init(opts: ?*PantoParseOptions) void {
    const o = opts orelse return;
    o.* = .{
        .struct_size = @sizeOf(PantoParseOptions),
        .allocator = null,
        .mode = .lenient,
        .flags = PantoParseFlags.none,
        .max_depth = 64,
        .max_parts = 10_000,
        .max_headers_per_part = 1_000,
        .max_header_bytes = 1024 * 1024,
        .max_line_bytes = 0,
        .max_total_bytes = 256 * 1024 * 1024,
    };
}

export fn panto_write_options_init(opts: ?*PantoWriteOptions) void {
    const o = opts orelse return;
    o.* = .{
        .struct_size = @sizeOf(PantoWriteOptions),
        .flags = PantoWriteFlags.lossless,
        .line_ending = .preserve,
    };
}

export fn panto_smime_info_init(info: ?*PantoSmimeInfo) void {
    const out = info orelse return;
    out.* = .{
        .struct_size = @sizeOf(PantoSmimeInfo),
        .kind = .none,
        .smime_type = .none,
        .smime_type_raw = PantoSlice.empty,
        .protocol = PantoSlice.empty,
        .micalg_raw = PantoSlice.empty,
        .filename = PantoSlice.empty,
        .is_legacy_media_type = false,
        .detected_by_filename = false,
        .signed_part = null,
        .control_part = null,
        .payload_part = null,
    };
}

export fn panto_signing_prep_options_init(opts: ?*PantoSigningPrepOptions) void {
    const o = opts orelse return;
    o.* = .{
        .struct_size = @sizeOf(PantoSigningPrepOptions),
        .require_7bit = true,
        .protect_mta_mangling = true,
    };
}

export fn panto_wrap_signed_options_init(opts: ?*PantoWrapSignedOptions) void {
    const o = opts orelse return;
    o.* = .{
        .struct_size = @sizeOf(PantoWrapSignedOptions),
        .micalg = PantoSlice.empty,
        .protocol = PantoSlice.fromSlice("application/pkcs7-signature"),
        .sig_filename = PantoSlice.fromSlice("smime.p7s"),
        .boundary = PantoSlice.empty,
    };
}

export fn panto_wrap_pkcs7_options_init(opts: ?*PantoWrapPkcs7Options) void {
    const o = opts orelse return;
    o.* = .{
        .struct_size = @sizeOf(PantoWrapPkcs7Options),
        .smime_type = .none,
        .filename = PantoSlice.empty,
    };
}

export fn panto_wrap_encrypted_options_init(opts: ?*PantoWrapEncryptedOptions) void {
    const o = opts orelse return;
    o.* = .{
        .struct_size = @sizeOf(PantoWrapEncryptedOptions),
        .protocol = PantoSlice.empty,
        .boundary = PantoSlice.empty,
    };
}

export fn panto_hp_info_init(info: ?*PantoHpInfo) void {
    const out = info orelse return;
    out.* = .{
        .struct_size = @sizeOf(PantoHpInfo),
        .mode = .none,
        .protected_headers_part = null,
        .body_part = null,
        .has_hp_outer = false,
    };
}

export fn panto_hp_compose_options_init(opts: ?*PantoHpComposeOptions) void {
    const o = opts orelse return;
    o.* = .{
        .struct_size = @sizeOf(PantoHpComposeOptions),
        .is_encrypted = false,
        .orig_headers = null,
        .orig_header_count = 0,
        .outer_headers = null,
        .outer_header_count = 0,
        .add_plain_legacy_display = false,
    };
}

fn allocOwnedBytes(backing: *const alloclib.BackingAllocator, data: []const u8) error{OutOfMemory}!PantoBytes {
    if (data.len == 0) {
        return .{ .ptr = null, .len = 0 };
    }

    if (backing.custom_allocator) |custom| {
        // Allocate raw unheaded buffer directly via C alloc so panto_bytes_free works 1:1.
        const raw_ptr = custom.alloc.?(custom.ctx, data.len) orelse {
            return error.OutOfMemory;
        };
        const dst: [*]u8 = @ptrCast(raw_ptr);
        @memcpy(dst[0..data.len], data);
        return .{ .ptr = dst, .len = data.len };
    } else {
        // Prefix smp_allocator buffers with a usize total-length header so panto_bytes_free(NULL, ...)
        // depends only on bytes.ptr and never corrupts slab metadata if the caller mutates bytes.len.
        const total = std.math.add(usize, @sizeOf(usize), data.len) catch {
            return error.OutOfMemory;
        };
        const raw = try std.heap.smp_allocator.alignedAlloc(u8, .fromByteUnits(@alignOf(usize)), total);
        const header: *usize = @ptrCast(@alignCast(raw.ptr));
        header.* = total;
        const payload: [*]u8 = raw.ptr + @sizeOf(usize);
        @memcpy(payload[0..data.len], data);
        return .{ .ptr = payload, .len = data.len };
    }
}

// Callers must pass the same allocator (custom vs. NULL) used to allocate
// `bytes`: NULL expects the leading `usize` length header from `allocOwnedBytes`,
// while a custom allocator passes `ptr` directly to `a.free`.
export fn panto_bytes_free(allocator: ?*const PantoAllocator, bytes: PantoBytes) void {
    const ptr = bytes.ptr orelse return;

    if (allocator) |a| {
        if (a.struct_size != @sizeOf(PantoAllocator)) {
            // ABI mismatch, don't call free.
            return;
        }

        if (a.free) |free_fn| {
            free_fn(a.ctx, ptr);
        }
    } else {
        const base_addr = @intFromPtr(ptr) - @sizeOf(usize);
        const header: *const usize = @ptrFromInt(base_addr);
        const total = header.*;
        const raw: [*]align(@alignOf(usize)) u8 = @ptrFromInt(base_addr);
        std.heap.smp_allocator.free(raw[0..total]);
    }
}

fn cteTransformToWriter(is_encode: bool, cte: PantoCTE, input: PantoSlice, writer: PantoWriter, err: ?*PantoError) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }

    var w = writerlib.Writer.init(writer) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid writer struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "write callback is null"),
    };
    const zig_cte = cte.toZig() orelse return setError(err, PantoStatus.err_unsupported_encoding, "unsupported encoding");
    const s = input.toSlice() orelse return setError(err, PantoStatus.err_invalid_arg, "input slice pointer cannot be null");
    const res = if (is_encode) ctelib.encode(zig_cte, s, &w.interface) else ctelib.decode(zig_cte, s, &w.interface);

    if (res) |_| {
        return PantoStatus.ok;
    } else |e| {
        return switch (e) {
            error.UnsupportedEncoding => setError(err, PantoStatus.err_unsupported_encoding, "unsupported encoding"),
            error.EncodingViolation => setError(err, PantoStatus.err_encoding_violation, "encoding violation"),
            error.WriteFailed => setError(err, w.last_status, "write callback failed"),
            error.InvalidSyntax => setError(err, PantoStatus.err_syntax, "invalid syntax"),
        };
    }
}

export fn panto_cte_decode_to_writer(cte: PantoCTE, input: PantoSlice, writer: PantoWriter, err: ?*PantoError) PantoStatus {
    return cteTransformToWriter(false, cte, input, writer, err);
}

export fn panto_cte_encode_to_writer(cte: PantoCTE, input: PantoSlice, writer: PantoWriter, err: ?*PantoError) PantoStatus {
    return cteTransformToWriter(true, cte, input, writer, err);
}

// ========================================================================= //
//  Document Lifecycle                                                       //
// ========================================================================= //

export fn panto_doc_new(
    allocator: ?*const PantoAllocator,
    root_kind: PantoPartKind,
    out_doc: ?*?*PantoDoc,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_doc orelse {
        return setError(err, .err_invalid_arg, "out_doc is null");
    };
    out.* = null;

    const zig_kind = root_kind.toZig() orelse {
        return setError(err, .err_invalid_arg, "invalid argument");
    };
    const backing = alloclib.BackingAllocator.init(allocator) catch |e| {
        return mapAllocError(err, e);
    };
    const doc = doclib.Document.create(backing.allocator(), zig_kind) catch |e| {
        backing.deinit();
        return mapDocError(err, e);
    };
    out.* = docToOpaque(doc);
    return .ok;
}

export fn panto_parse_bytes(
    input: PantoSlice,
    opts: ?*const PantoParseOptions,
    out_doc: ?*?*PantoDoc,
    err: ?*PantoError,
) PantoStatus {
    return parseBytesImpl(input, opts, false, out_doc, err);
}

export fn panto_parse_bytes_borrowed(
    input: PantoSlice,
    opts: ?*const PantoParseOptions,
    out_doc: ?*?*PantoDoc,
    err: ?*PantoError,
) PantoStatus {
    return parseBytesImpl(input, opts, true, out_doc, err);
}

fn parseBytesImpl(
    input: PantoSlice,
    opts: ?*const PantoParseOptions,
    borrow: bool,
    out_doc: ?*?*PantoDoc,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_doc orelse {
        return setError(err, .err_invalid_arg, "out_doc is null");
    };
    out.* = null;

    const bytes = input.toSlice() orelse {
        return setError(err, .err_invalid_arg, "input.ptr is null with non-zero len");
    };

    const parsed_opts = parseParseOptions(opts) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid parse options struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid parse options"),
    };
    const raw_allocator = if (opts) |o| o.allocator else null;

    var detail: parserlib.ErrorDetail = .{
        .byte_offset = std.math.maxInt(usize),
        .line = 0,
        .column = 0,
        .message = "",
    };
    const backing = alloclib.BackingAllocator.init(raw_allocator) catch |e| {
        return mapAllocError(err, e);
    };
    const doc = parserlib.parseWithDetail(bytes, parsed_opts, borrow, backing.allocator(), &detail) catch |e| {
        backing.deinit();
        return mapParserError(err, e, detail);
    };
    out.* = docToOpaque(doc);
    return .ok;
}

fn parseParseOptions(opts: ?*const PantoParseOptions) error{ AbiMismatch, InvalidArgument }!parserlib.Options {
    const o = opts orelse return .{};
    if (o.struct_size != @sizeOf(PantoParseOptions)) {
        return error.AbiMismatch;
    }

    const mode = o.mode.toZig() orelse return error.InvalidArgument;

    const known_flags: u32 = PantoParseFlags.recursive_message |
        PantoParseFlags.allow_bare_lf |
        PantoParseFlags.allow_missing_close_boundary;
    if ((o.flags & ~known_flags) != 0) {
        return error.InvalidArgument;
    }

    // At the C ABI boundary, 0 for `max_*` DoS limits means "use safe default"
    // (not "unlimited", unlike internal `parser.Options`), because C callers
    // commonly zero-initialize `panto_parse_options_t` with only `struct_size` set.
    return .{
        .mode = mode,
        .recursive_message = (o.flags & PantoParseFlags.recursive_message) != 0,
        .allow_bare_lf = (o.flags & PantoParseFlags.allow_bare_lf) != 0,
        .allow_missing_close_boundary = (o.flags & PantoParseFlags.allow_missing_close_boundary) != 0,
        .max_depth = if (o.max_depth > 0) o.max_depth else 64,
        .max_parts = if (o.max_parts > 0) o.max_parts else 10_000,
        .max_headers_per_part = if (o.max_headers_per_part > 0) o.max_headers_per_part else 1_000,
        .max_header_bytes = if (o.max_header_bytes > 0) o.max_header_bytes else 1024 * 1024,
        .max_line_bytes = o.max_line_bytes,
        .max_total_bytes = if (o.max_total_bytes > 0) o.max_total_bytes else 256 * 1024 * 1024,
    };
}

fn mapParserError(err: ?*PantoError, e: parserlib.Error, detail: parserlib.ErrorDetail) PantoStatus {
    const code: PantoStatus = switch (e) {
        error.InvalidArgument => .err_invalid_arg,
        error.InvalidSyntax => .err_syntax,
        error.LimitExceeded => .err_limit_exceeded,
        error.OutOfMemory => .err_oom,
    };
    const msg = if (detail.message.len > 0) detail.message else switch (e) {
        error.InvalidArgument => "invalid argument",
        error.InvalidSyntax => "MIME syntax error",
        error.LimitExceeded => "configured parse limit exceeded",
        error.OutOfMemory => "out of memory",
    };
    _ = setError(err, code, msg);
    if (err) |er| {
        if (er.struct_size == @sizeOf(PantoError)) {
            er.byte_offset = detail.byte_offset;
            er.line = detail.line;
            er.column = detail.column;
        }
    }
    return code;
}

export fn panto_doc_destroy(doc: ?*PantoDoc) void {
    const raw = doc orelse return;
    const d = docFromOpaque(raw);
    const backing = alloclib.BackingAllocator.fromAllocator(d.backing);
    d.destroy();
    backing.deinit();
}

export fn panto_doc_source_bytes(doc: ?*const PantoDoc) PantoSlice {
    const raw = doc orelse return PantoSlice.empty;
    return PantoSlice.fromSlice(docFromOpaqueConst(raw).source);
}

export fn panto_doc_root(doc: ?*PantoDoc) ?*PantoPart {
    const raw = doc orelse return null;
    return partToOpaque(docFromOpaque(raw).root);
}

export fn panto_doc_root_const(doc: ?*const PantoDoc) ?*const PantoPart {
    const raw = doc orelse return null;
    return partToOpaqueConst(docFromOpaqueConst(raw).root);
}

export fn panto_doc_set_root(
    doc: ?*PantoDoc,
    new_root: ?*PantoPart,
    out_old_root: ?*?*PantoPart,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    if (out_old_root) |out| {
        out.* = null;
    }
    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };
    const r_raw = new_root orelse {
        return setError(err, .err_invalid_arg, "new_root is null");
    };

    const d = docFromOpaque(d_raw);
    const r = partFromOpaque(r_raw);
    const old_root = d.setRoot(r) catch |e| {
        return mapDocError(err, e);
    };

    if (out_old_root) |out| {
        out.* = partToOpaque(old_root);
    } else {
        // Caller did not request the previous root; tombstone it immediately
        // so an unreachable subtree cannot be reused accidentally.
        old_root.markDestroyedSubtree();
    }
    return .ok;
}

// ========================================================================= //
//  Diagnostics                                                              //
// ========================================================================= //

export fn panto_doc_parse_diagnostic_count(doc: ?*const PantoDoc) usize {
    const raw = doc orelse return 0;
    return docFromOpaqueConst(raw).diagnostics.items.len;
}

export fn panto_doc_parse_diagnostic_at(
    doc: ?*const PantoDoc,
    idx: usize,
    out: ?*PantoDiagnostic,
) PantoStatus {
    const d_raw = doc orelse return .err_invalid_arg;
    const o = out orelse return .err_invalid_arg;
    if (o.struct_size != @sizeOf(PantoDiagnostic)) {
        return .err_abi_mismatch;
    }

    const items = docFromOpaqueConst(d_raw).diagnostics.items;
    if (idx >= items.len) {
        return .err_out_of_range;
    }

    const diag = items[idx];
    o.* = .{
        .struct_size = @sizeOf(PantoDiagnostic),
        .code = PantoDiagCode.fromZig(diag.code),
        .severity = PantoDiagSeverity.fromZig(diag.severity),
        .span = PantoSpan.fromZig(diag.span),
        .message = PantoSlice.fromSlice(diag.message),
        // Return null if the part was later removed/destroyed by tree edits.
        .part = if (diag.part) |p| (if (p.destroyed) null else partToOpaqueConst(p)) else null,
    };
    return .ok;
}

export fn panto_doc_validate(
    doc: ?*const PantoDoc,
    cb: PantoDiagCallback,
    ctx: ?*anyopaque,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };

    const CBridge = struct {
        cb: PantoDiagCallback,
        ctx: ?*anyopaque,

        fn onDiag(bridge_ctx: ?*anyopaque, diag: doclib.Diagnostic) bool {
            const self: *@This() = @ptrCast(@alignCast(bridge_ctx.?));
            const c_diag: PantoDiagnostic = .{
                .struct_size = @sizeOf(PantoDiagnostic),
                .code = PantoDiagCode.fromZig(diag.code),
                .severity = PantoDiagSeverity.fromZig(diag.severity),
                .span = PantoSpan.fromZig(diag.span),
                .message = PantoSlice.fromSlice(diag.message),
                .part = if (diag.part) |p| partToOpaqueConst(p) else null,
            };
            return self.cb.?(self.ctx, &c_diag);
        }
    };

    var bridge: CBridge = .{ .cb = cb, .ctx = ctx };
    const zig_cb: ?validatelib.Callback = if (cb != null) &CBridge.onDiag else null;
    const res = validatelib.validateDoc(docFromOpaqueConst(d_raw), zig_cb, &bridge);

    if (res.err) |e| {
        const status: PantoStatus = switch (e) {
            error.InvalidState => .err_invalid_state,
            error.InvalidHeader => .err_invalid_header,
            error.EncodingViolation => .err_encoding_violation,
            error.InvalidSyntax => .err_syntax,
            error.BoundaryCollision => .err_boundary_collision,
        };
        return setError(err, status, res.message);
    }
    return .ok;
}

// ========================================================================= //
//  Entity Tree Inspection & Mutation                                        //
// ========================================================================= //

const invalid_span: PantoSpan = .{ .offset = 0, .len = 0, .valid = false };

// Shared boundary guards for read-only `panto_part_*` getters so both `null`
// and destroyed-tombstone handles return safe defaults.
fn livePart(part: ?*PantoPart) ?*doclib.Part {
    const raw = part orelse return null;
    const p = partFromOpaque(raw);
    if (p.destroyed) {
        return null;
    }
    return p;
}

fn livePartConst(part: ?*const PantoPart) ?*const doclib.Part {
    const raw = part orelse return null;
    const p = partFromOpaqueConst(raw);
    if (p.destroyed) {
        return null;
    }
    return p;
}

export fn panto_part_kind(part: ?*const PantoPart) PantoPartKind {
    const p = livePartConst(part) orelse return .leaf;
    return PantoPartKind.fromZig(p.kind);
}

export fn panto_part_doc(part: ?*PantoPart) ?*PantoDoc {
    const p = livePart(part) orelse return null;
    return docToOpaque(p.doc);
}

export fn panto_part_doc_const(part: ?*const PantoPart) ?*const PantoDoc {
    const p = livePartConst(part) orelse return null;
    return docToOpaqueConst(p.doc);
}

export fn panto_part_parent(part: ?*PantoPart) ?*PantoPart {
    const self = livePart(part) orelse return null;
    const p = self.parent orelse return null;
    return partToOpaque(p);
}

export fn panto_part_parent_const(part: ?*const PantoPart) ?*const PantoPart {
    const self = livePartConst(part) orelse return null;
    const p = self.parent orelse return null;
    return partToOpaqueConst(p);
}

export fn panto_part_is_detached(part: ?*const PantoPart) bool {
    const p = livePartConst(part) orelse return false;
    return p.isDetached();
}

export fn panto_part_is_dirty(part: ?*const PantoPart) bool {
    const p = livePartConst(part) orelse return false;
    return p.dirty;
}

export fn panto_part_raw_span(part: ?*const PantoPart) PantoSpan {
    const p = livePartConst(part) orelse return invalid_span;
    return PantoSpan.fromZig(p.raw_span);
}

export fn panto_part_header_span(part: ?*const PantoPart) PantoSpan {
    const p = livePartConst(part) orelse return invalid_span;
    return PantoSpan.fromZig(p.header_span);
}

export fn panto_part_body_span(part: ?*const PantoPart) PantoSpan {
    const p = livePartConst(part) orelse return invalid_span;
    return PantoSpan.fromZig(p.body_span);
}

export fn panto_part_child_count(part: ?*const PantoPart) usize {
    const p = livePartConst(part) orelse return 0;
    return p.children.items.len;
}

export fn panto_part_child_at(part: ?*PantoPart, idx: usize) ?*PantoPart {
    const p = livePart(part) orelse return null;
    const items = p.children.items;
    if (idx >= items.len) {
        return null;
    }
    return partToOpaque(items[idx]);
}

export fn panto_part_child_at_const(part: ?*const PantoPart, idx: usize) ?*const PantoPart {
    return panto_part_child_at(@constCast(part), idx);
}

export fn panto_part_new(
    doc: ?*PantoDoc,
    kind: PantoPartKind,
    out_part: ?*?*PantoPart,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_part orelse {
        return setError(err, .err_invalid_arg, "out_part is null");
    };
    out.* = null;
    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };

    const zig_kind = kind.toZig() orelse {
        return setError(err, .err_invalid_arg, "invalid argument");
    };
    const part = docFromOpaque(d_raw).createPart(zig_kind) catch |e| {
        return mapDocError(err, e);
    };
    out.* = partToOpaque(part);
    return .ok;
}

export fn panto_part_destroy(detached_part: ?*PantoPart, err: ?*PantoError) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const raw = detached_part orelse {
        return setError(err, .err_invalid_arg, "detached_part is null");
    };

    partFromOpaque(raw).destroyDetached() catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_insert_child(
    parent: ?*PantoPart,
    idx: usize,
    detached_child: ?*PantoPart,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = parent orelse {
        return setError(err, .err_invalid_arg, "parent is null");
    };
    const c_raw = detached_child orelse {
        return setError(err, .err_invalid_arg, "detached_child is null");
    };

    partFromOpaque(p_raw).insertChild(idx, partFromOpaque(c_raw)) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_remove_child(parent: ?*PantoPart, idx: usize, err: ?*PantoError) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = parent orelse {
        return setError(err, .err_invalid_arg, "parent is null");
    };

    partFromOpaque(p_raw).removeChild(idx) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_detach_child(
    parent: ?*PantoPart,
    idx: usize,
    out_detached: ?*?*PantoPart,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_detached orelse {
        return setError(err, .err_invalid_arg, "out_detached is null");
    };
    out.* = null;
    const p_raw = parent orelse {
        return setError(err, .err_invalid_arg, "parent is null");
    };

    const child = partFromOpaque(p_raw).detachChild(idx) catch |e| {
        return mapDocError(err, e);
    };
    out.* = partToOpaque(child);
    return .ok;
}

export fn panto_part_move_child(
    parent: ?*PantoPart,
    from_idx: usize,
    to_idx: usize,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = parent orelse {
        return setError(err, .err_invalid_arg, "parent is null");
    };

    partFromOpaque(p_raw).moveChild(from_idx, to_idx) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

// ========================================================================= //
//  Headers (Lossless Order, Casing & Folding)                               //
// ========================================================================= //

export fn panto_part_header_count(part: ?*const PantoPart) usize {
    const p = livePartConst(part) orelse return 0;
    return p.headers.items.len;
}

export fn panto_part_header_at(part: ?*const PantoPart, idx: usize, out: ?*PantoHeader) PantoStatus {
    const p_raw = part orelse return .err_invalid_arg;
    const o = out orelse return .err_invalid_arg;
    if (o.struct_size != @sizeOf(PantoHeader)) {
        return .err_abi_mismatch;
    }

    const p = partFromOpaqueConst(p_raw);
    if (p.destroyed) {
        return .err_invalid_state;
    }
    const items = p.headers.items;
    if (idx >= items.len) {
        return .err_out_of_range;
    }

    const h = items[idx];
    o.* = .{
        .struct_size = @sizeOf(PantoHeader),
        .name = PantoSlice.fromSlice(h.name),
        .raw_value = PantoSlice.fromSlice(h.raw_value),
        .value = PantoSlice.fromSlice(h.value),
        .span = PantoSpan.fromZig(h.span),
        .is_dirty = h.is_dirty,
    };
    return .ok;
}

export fn panto_part_header_find(
    part: ?*const PantoPart,
    name_ci: PantoSlice,
    start_idx: usize,
    out_idx: ?*usize,
) PantoStatus {
    const p_raw = part orelse return .err_invalid_arg;
    const out = out_idx orelse return .err_invalid_arg;
    const name = name_ci.toSlice() orelse return .err_invalid_arg;

    const p = partFromOpaqueConst(p_raw);
    if (p.destroyed) {
        return .err_invalid_state;
    }
    const found = p.findHeader(name, start_idx) orelse {
        return .err_not_found;
    };
    out.* = found;
    return .ok;
}

export fn panto_part_header_add(
    part: ?*PantoPart,
    name: PantoSlice,
    value: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const name_s = name.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header name ptr is null with non-zero len");
    };
    const val_s = value.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header value ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).addHeader(name_s, val_s) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_header_insert(
    part: ?*PantoPart,
    idx: usize,
    name: PantoSlice,
    value: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const name_s = name.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header name ptr is null with non-zero len");
    };
    const val_s = value.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header value ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).insertHeader(idx, name_s, val_s) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_header_set(
    part: ?*PantoPart,
    name: PantoSlice,
    value: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const name_s = name.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header name ptr is null with non-zero len");
    };
    const val_s = value.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header value ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).setHeader(name_s, val_s) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_header_set_at(
    part: ?*PantoPart,
    idx: usize,
    value: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const val_s = value.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header value ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).setHeaderAt(idx, val_s) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_header_remove_at(part: ?*PantoPart, idx: usize, err: ?*PantoError) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };

    partFromOpaque(p_raw).removeHeaderAt(idx) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_header_remove_all(
    part: ?*PantoPart,
    name_ci: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const name_s = name_ci.toSlice() orelse {
        return setError(err, .err_invalid_arg, "header name ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).removeAllHeaders(name_s) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

// ========================================================================= //
//  Multipart Framing Metadata (PANTO_PART_MULTIPART)                        //
// ========================================================================= //

export fn panto_part_boundary(part: ?*const PantoPart) PantoSlice {
    const p = livePartConst(part) orelse return PantoSlice.empty;
    if (p.kind != .multipart) {
        return PantoSlice.empty;
    }
    return PantoSlice.fromSlice(p.boundary);
}

export fn panto_part_set_boundary(
    part: ?*PantoPart,
    boundary: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const b_slice = boundary.toSlice() orelse {
        return setError(err, .err_invalid_arg, "boundary.ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).setBoundary(b_slice) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_preamble(part: ?*const PantoPart) PantoSlice {
    const p = livePartConst(part) orelse return PantoSlice.empty;
    if (p.kind != .multipart) {
        return PantoSlice.empty;
    }
    return PantoSlice.fromSlice(p.preamble);
}

export fn panto_part_set_preamble(
    part: ?*PantoPart,
    preamble: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const pre_slice = preamble.toSlice() orelse {
        return setError(err, .err_invalid_arg, "preamble.ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).setPreamble(pre_slice) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_epilogue(part: ?*const PantoPart) PantoSlice {
    const p = livePartConst(part) orelse return PantoSlice.empty;
    if (p.kind != .multipart) {
        return PantoSlice.empty;
    }
    return PantoSlice.fromSlice(p.epilogue);
}

export fn panto_part_set_epilogue(
    part: ?*PantoPart,
    epilogue: PantoSlice,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const epi_slice = epilogue.toSlice() orelse {
        return setError(err, .err_invalid_arg, "epilogue.ptr is null with non-zero len");
    };

    partFromOpaque(p_raw).setEpilogue(epi_slice) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

// ========================================================================= //
//  Leaf Body Access & Content-Transfer-Encoding                             //
// ========================================================================= //

export fn panto_part_cte(part: ?*const PantoPart) PantoCTE {
    const p = livePartConst(part) orelse return .cte_7bit;
    return PantoCTE.fromZig(p.cte());
}

export fn panto_part_cte_raw(part: ?*const PantoPart) PantoSlice {
    const p = livePartConst(part) orelse return PantoSlice.empty;
    return PantoSlice.fromSlice(p.cteRaw());
}

export fn panto_part_body_raw(part: ?*const PantoPart) PantoSlice {
    const p = livePartConst(part) orelse return PantoSlice.empty;
    return PantoSlice.fromSlice(p.bodyRaw());
}

export fn panto_part_decode_body_to_writer(
    part: ?*const PantoPart,
    writer: PantoWriter,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };

    var w = writerlib.Writer.init(writer) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid writer struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "write callback is null"),
    };

    partFromOpaqueConst(p_raw).decodeBodyToWriter(&w.interface) catch |e| {
        if (e == error.WriteFailed) {
            return setError(err, w.last_status, "write callback failed");
        }
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_decode_body_to_bytes(
    part: ?*const PantoPart,
    allocator: ?*const PantoAllocator,
    out_bytes: ?*PantoBytes,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_bytes orelse {
        return setError(err, .err_invalid_arg, "out_bytes is null");
    };
    out.* = .{ .ptr = null, .len = 0 };

    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };

    // Validate optional custom allocator upfront.
    const backing = alloclib.BackingAllocator.init(allocator) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid allocator struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "allocator missing alloc/free callback"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
    };
    defer backing.deinit();
    const scratch_alloc = backing.allocator();

    var collect: std.Io.Writer.Allocating = .init(scratch_alloc);
    defer collect.deinit();

    partFromOpaqueConst(p_raw).decodeBodyToWriter(&collect.writer) catch |e| {
        if (e == error.WriteFailed) {
            return setError(err, .err_oom, "out of memory while decoding body");
        }
        return mapDocError(err, e);
    };

    out.* = allocOwnedBytes(&backing, collect.written()) catch {
        return setError(err, .err_oom, "out of memory");
    };

    return .ok;
}

export fn panto_part_set_body_decoded(
    part: ?*PantoPart,
    decoded_bytes: PantoSlice,
    target_cte: PantoCTE,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const bytes = decoded_bytes.toSlice() orelse {
        return setError(err, .err_invalid_arg, "decoded_bytes.ptr is null with non-zero len");
    };

    const zig_cte = target_cte.toZig() orelse {
        return setError(err, .err_unsupported_encoding, "unsupported Content-Transfer-Encoding");
    };
    partFromOpaque(p_raw).setBodyDecoded(bytes, zig_cte) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

export fn panto_part_set_body_raw(
    part: ?*PantoPart,
    encoded_bytes: PantoSlice,
    cte: PantoCTE,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const bytes = encoded_bytes.toSlice() orelse {
        return setError(err, .err_invalid_arg, "encoded_bytes.ptr is null with non-zero len");
    };

    const zig_cte = cte.toZig() orelse {
        return setError(err, .err_unsupported_encoding, "unsupported Content-Transfer-Encoding");
    };
    partFromOpaque(p_raw).setBodyRaw(bytes, zig_cte) catch |e| {
        return mapDocError(err, e);
    };
    return .ok;
}

// ========================================================================= //
//  Serialization                                                            //
// ========================================================================= //

export fn panto_doc_write(
    doc: ?*const PantoDoc,
    opts: ?*const PantoWriteOptions,
    writer: PantoWriter,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };
    const write_opts = parseWriteOptions(opts) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid write options struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid write options"),
    };
    var w = writerlib.Writer.init(writer) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid writer struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "write callback is null"),
    };

    serializerlib.Serializer.writeDoc(docFromOpaqueConst(d_raw), write_opts, &w.interface) catch |e| {
        return mapSerializerError(err, e, w.last_status);
    };
    return .ok;
}

export fn panto_doc_write_to_bytes(
    doc: ?*const PantoDoc,
    opts: ?*const PantoWriteOptions,
    allocator: ?*const PantoAllocator,
    out_bytes: ?*PantoBytes,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_bytes orelse {
        return setError(err, .err_invalid_arg, "out_bytes is null");
    };
    out.* = .{ .ptr = null, .len = 0 };

    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };
    const write_opts = parseWriteOptions(opts) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid write options struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid write options"),
    };

    const backing = alloclib.BackingAllocator.init(allocator) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid allocator struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "allocator missing alloc/free callback"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
    };
    defer backing.deinit();
    const scratch_alloc = backing.allocator();

    var collect: std.Io.Writer.Allocating = .init(scratch_alloc);
    defer collect.deinit();

    serializerlib.Serializer.writeDoc(docFromOpaqueConst(d_raw), write_opts, &collect.writer) catch |e| {
        return mapSerializerError(err, e, .err_oom);
    };

    out.* = allocOwnedBytes(&backing, collect.written()) catch {
        return setError(err, .err_oom, "out of memory");
    };

    return .ok;
}

export fn panto_part_write(
    part: ?*const PantoPart,
    opts: ?*const PantoWriteOptions,
    writer: PantoWriter,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const write_opts = parseWriteOptions(opts) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid write options struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid write options"),
    };
    var w = writerlib.Writer.init(writer) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid writer struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "write callback is null"),
    };

    const p = partFromOpaqueConst(p_raw);
    serializerlib.Serializer.writePart(p, write_opts, p == p.doc.root, &w.interface) catch |e| {
        return mapSerializerError(err, e, w.last_status);
    };
    return .ok;
}

fn parseWriteOptions(opts: ?*const PantoWriteOptions) error{ AbiMismatch, InvalidArgument }!serializerlib.Options {
    const o = opts orelse return .{};
    if (o.struct_size != @sizeOf(PantoWriteOptions)) {
        return error.AbiMismatch;
    }

    const known_flags: u32 = PantoWriteFlags.canonicalize |
        PantoWriteFlags.ensure_mime_version |
        PantoWriteFlags.regenerate_colliding_boundary;
    if ((o.flags & ~known_flags) != 0) {
        return error.InvalidArgument;
    }

    const line_ending = o.line_ending.toZig() orelse return error.InvalidArgument;

    return .{
        .canonicalize = (o.flags & PantoWriteFlags.canonicalize) != 0,
        .ensure_mime_version = (o.flags & PantoWriteFlags.ensure_mime_version) != 0,
        .regenerate_colliding_boundary = (o.flags & PantoWriteFlags.regenerate_colliding_boundary) != 0,
        .line_ending = line_ending,
    };
}

fn mapSerializerError(err: ?*PantoError, e: serializerlib.Error, write_status: PantoStatus) PantoStatus {
    return switch (e) {
        error.WriteFailed => setError(err, write_status, "write callback failed"),
        error.BoundaryCollision => setError(err, .err_boundary_collision, "multipart boundary collision"),
        error.EncodingViolation => setError(err, .err_encoding_violation, "Content-Transfer-Encoding violation"),
        error.UnsupportedEncoding => setError(err, .err_unsupported_encoding, "unsupported Content-Transfer-Encoding"),
        error.InvalidSyntax => setError(err, .err_syntax, "MIME syntax error"),
        error.InvalidState => setError(err, .err_invalid_state, "invalid entity or tree state"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid argument"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
    };
}

// Validates `err.struct_size` and resets `err` up front so callers reusing a
// single `panto_error_t` across calls never observe stale failure details.
fn prepareError(err: ?*PantoError) bool {
    if (err) |e| {
        if (e.struct_size != @sizeOf(PantoError)) {
            return false;
        }
        panto_error_init(e);
    }
    return true;
}

fn mapDocError(err: ?*PantoError, e: doclib.Error) PantoStatus {
    return switch (e) {
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid argument"),
        error.InvalidHeader => setError(err, .err_invalid_header, "invalid header name or value"),
        error.InvalidState => setError(err, .err_invalid_state, "invalid entity or tree state"),
        error.NotFound => setError(err, .err_not_found, "not found"),
        error.OutOfRange => setError(err, .err_out_of_range, "index out of range"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
        error.UnsupportedEncoding => setError(err, .err_unsupported_encoding, "unsupported Content-Transfer-Encoding"),
        error.EncodingViolation => setError(err, .err_encoding_violation, "Content-Transfer-Encoding violation"),
        error.InvalidSyntax => setError(err, .err_syntax, "MIME syntax error"),
        error.WriteFailed => setError(err, .err_io, "I/O callback error"),
    };
}

fn setError(err: ?*PantoError, code: PantoStatus, msg: []const u8) PantoStatus {
    if (err) |e| {
        if (e.struct_size == @sizeOf(PantoError)) {
            e.code = code;
            e.line = 0;
            e.column = 0;
            e.byte_offset = std.math.maxInt(usize);
            e.message = @splat(0);
            const n = @min(msg.len, e.message.len - 1);
            @memcpy(e.message[0..n], msg[0..n]);
        }
    }
    return code;
}

// ========================================================================= //
//  S/MIME Inspection, Preparation & Container Composition                   //
// ========================================================================= //

fn mapWriterInitError(err: ?*PantoError, e: error{ AbiMismatch, InvalidArgument }) PantoStatus {
    return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid writer struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "write callback is null"),
    };
}

fn mapSmimeError(err: ?*PantoError, e: smimelib.Error, write_status: PantoStatus) PantoStatus {
    return switch (e) {
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid argument"),
        error.InvalidState => setError(err, .err_invalid_state, "invalid entity or tree state"),
        error.InvalidSyntax => setError(err, .err_syntax, "MIME syntax error"),
        error.NotSignedPart => setError(err, .err_invalid_state, "part is not a valid multipart/signed entity"),
        error.EncodingViolation => setError(err, .err_encoding_violation, "Content-Transfer-Encoding violation"),
        error.UnsupportedEncoding => setError(err, .err_unsupported_encoding, "unsupported Content-Transfer-Encoding"),
        error.BoundaryCollision => setError(err, .err_boundary_collision, "multipart boundary collision"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
        error.WriteFailed => setError(err, write_status, "write callback failed"),
    };
}

fn mapHpError(err: ?*PantoError, e: hplib.Error) PantoStatus {
    return switch (e) {
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid argument"),
        error.InvalidHeader => setError(err, .err_invalid_header, "invalid header name or value"),
        error.InvalidState => setError(err, .err_invalid_state, "invalid entity or tree state"),
        error.UnsupportedEncoding => setError(err, .err_unsupported_encoding, "unsupported Content-Transfer-Encoding"),
        error.EncodingViolation => setError(err, .err_encoding_violation, "Content-Transfer-Encoding violation"),
        error.InvalidSyntax => setError(err, .err_syntax, "MIME syntax error"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
        error.WriteFailed => setError(err, .err_io, "I/O callback error"),
    };
}

fn collectSmimeToBytes(
    allocator: ?*const PantoAllocator,
    out: *PantoBytes,
    err: ?*PantoError,
    part: *const doclib.Part,
    mode: ?@import("types.zig").SignedBytesMode,
) PantoStatus {
    const backing = alloclib.BackingAllocator.init(allocator) catch |e| {
        return mapAllocError(err, e);
    };
    defer backing.deinit();

    var collect: std.Io.Writer.Allocating = .init(backing.allocator());
    defer collect.deinit();

    const res = if (mode) |m|
        smimelib.writeSignedBytes(part, m, &collect.writer)
    else
        smimelib.serializeForSigning(part, &collect.writer);

    res catch |e| return mapSmimeError(err, e, .err_oom);

    out.* = allocOwnedBytes(&backing, collect.written()) catch {
        return setError(err, .err_oom, "out of memory");
    };
    return .ok;
}

export fn panto_smime_inspect_part(
    part: ?*const PantoPart,
    out_info: ?*PantoSmimeInfo,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_info orelse {
        return setError(err, .err_invalid_arg, "out_info is null");
    };
    if (out.struct_size != @sizeOf(PantoSmimeInfo)) {
        return setError(err, .err_abi_mismatch, "invalid smime info struct_size");
    }
    panto_smime_info_init(out);

    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const p = partFromOpaqueConst(p_raw);
    if (p.destroyed) {
        return setError(err, .err_invalid_state, "part is destroyed");
    }

    const info = smimelib.inspectPart(p);
    out.* = .{
        .struct_size = @sizeOf(PantoSmimeInfo),
        .kind = PantoSmimeKind.fromZig(info.kind),
        .smime_type = PantoSmimeType.fromZig(info.smime_type),
        .smime_type_raw = PantoSlice.fromSlice(info.smime_type_raw),
        .protocol = PantoSlice.fromSlice(info.protocol),
        .micalg_raw = PantoSlice.fromSlice(info.micalg_raw),
        .filename = PantoSlice.fromSlice(info.filename),
        .is_legacy_media_type = info.is_legacy_media_type,
        .detected_by_filename = info.detected_by_filename,
        .signed_part = if (info.signed_part) |sp| partToOpaqueConst(sp) else null,
        .control_part = if (info.control_part) |cp| partToOpaqueConst(cp) else null,
        .payload_part = if (info.payload_part) |pp| partToOpaqueConst(pp) else null,
    };
    return .ok;
}

export fn panto_smime_signed_bytes_to_writer(
    mp_signed: ?*const PantoPart,
    mode: PantoSignedBytesMode,
    writer: PantoWriter,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = mp_signed orelse {
        return setError(err, .err_invalid_arg, "mp_signed is null");
    };
    const zig_mode = mode.toZig() orelse {
        return setError(err, .err_invalid_arg, "invalid signed bytes mode");
    };
    var w = writerlib.Writer.init(writer) catch |e| return mapWriterInitError(err, e);

    smimelib.writeSignedBytes(partFromOpaqueConst(p_raw), zig_mode, &w.interface) catch |e| {
        return mapSmimeError(err, e, w.last_status);
    };
    return .ok;
}

export fn panto_smime_signed_bytes_to_bytes(
    mp_signed: ?*const PantoPart,
    mode: PantoSignedBytesMode,
    allocator: ?*const PantoAllocator,
    out_bytes: ?*PantoBytes,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_bytes orelse {
        return setError(err, .err_invalid_arg, "out_bytes is null");
    };
    out.* = .{ .ptr = null, .len = 0 };

    const p_raw = mp_signed orelse {
        return setError(err, .err_invalid_arg, "mp_signed is null");
    };
    const zig_mode = mode.toZig() orelse {
        return setError(err, .err_invalid_arg, "invalid signed bytes mode");
    };

    return collectSmimeToBytes(allocator, out, err, partFromOpaqueConst(p_raw), zig_mode);
}

export fn panto_smime_prepare_for_signing(
    part: ?*PantoPart,
    opts: ?*const PantoSigningPrepOptions,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    const prep_opts: smimelib.SigningPrepOptions = if (opts) |o| blk: {
        if (o.struct_size != @sizeOf(PantoSigningPrepOptions)) {
            return setError(err, .err_abi_mismatch, "invalid signing prep options struct_size");
        }
        break :blk .{
            .require_7bit = o.require_7bit,
            .protect_mta_mangling = o.protect_mta_mangling,
        };
    } else .{};

    smimelib.prepareForSigning(partFromOpaque(p_raw), prep_opts) catch |e| {
        return mapSmimeError(err, e, .err_io);
    };
    return .ok;
}

export fn panto_smime_serialize_for_signing_to_writer(
    part: ?*const PantoPart,
    writer: PantoWriter,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };
    var w = writerlib.Writer.init(writer) catch |e| return mapWriterInitError(err, e);

    smimelib.serializeForSigning(partFromOpaqueConst(p_raw), &w.interface) catch |e| {
        return mapSmimeError(err, e, w.last_status);
    };
    return .ok;
}

export fn panto_smime_serialize_for_signing_to_bytes(
    part: ?*const PantoPart,
    allocator: ?*const PantoAllocator,
    out_bytes: ?*PantoBytes,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_bytes orelse {
        return setError(err, .err_invalid_arg, "out_bytes is null");
    };
    out.* = .{ .ptr = null, .len = 0 };

    const p_raw = part orelse {
        return setError(err, .err_invalid_arg, "part is null");
    };

    return collectSmimeToBytes(allocator, out, err, partFromOpaqueConst(p_raw), null);
}

export fn panto_smime_wrap_multipart_signed(
    doc: ?*PantoDoc,
    signed_part: ?*PantoPart,
    signature_der: PantoSlice,
    opts: ?*const PantoWrapSignedOptions,
    out_part: ?*?*PantoPart,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_part orelse {
        return setError(err, .err_invalid_arg, "out_part is null");
    };
    out.* = null;

    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };
    const s_raw = signed_part orelse {
        return setError(err, .err_invalid_arg, "signed_part is null");
    };
    const sig_bytes = signature_der.toSlice() orelse {
        return setError(err, .err_invalid_arg, "signature_der.ptr is null with non-zero len");
    };
    const o = opts orelse {
        return setError(err, .err_invalid_arg, "opts is null");
    };
    if (o.struct_size != @sizeOf(PantoWrapSignedOptions)) {
        return setError(err, .err_abi_mismatch, "invalid wrap signed options struct_size");
    }

    const micalg = o.micalg.toSlice() orelse {
        return setError(err, .err_invalid_arg, "opts.micalg.ptr is null with non-zero len");
    };
    const protocol = o.protocol.toSlice() orelse {
        return setError(err, .err_invalid_arg, "opts.protocol.ptr is null with non-zero len");
    };
    const sig_filename = o.sig_filename.toSlice() orelse {
        return setError(err, .err_invalid_arg, "opts.sig_filename.ptr is null with non-zero len");
    };
    const boundary = o.boundary.toSlice() orelse {
        return setError(err, .err_invalid_arg, "opts.boundary.ptr is null with non-zero len");
    };

    const wrapped = smimelib.wrapMultipartSigned(
        docFromOpaque(d_raw),
        partFromOpaque(s_raw),
        sig_bytes,
        .{
            .micalg = micalg,
            .protocol = protocol,
            .sig_filename = sig_filename,
            .boundary = boundary,
        },
    ) catch |e| return mapSmimeError(err, e, .err_io);

    out.* = partToOpaque(wrapped);
    return .ok;
}

export fn panto_smime_wrap_pkcs7_mime(
    doc: ?*PantoDoc,
    cms_der: PantoSlice,
    opts: ?*const PantoWrapPkcs7Options,
    out_part: ?*?*PantoPart,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_part orelse {
        return setError(err, .err_invalid_arg, "out_part is null");
    };
    out.* = null;

    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };
    const cms_bytes = cms_der.toSlice() orelse {
        return setError(err, .err_invalid_arg, "cms_der.ptr is null with non-zero len");
    };
    const zig_opts: smimelib.WrapPkcs7Options = if (opts) |o| blk: {
        if (o.struct_size != @sizeOf(PantoWrapPkcs7Options)) {
            return setError(err, .err_abi_mismatch, "invalid wrap pkcs7 options struct_size");
        }
        const st = o.smime_type.toZig() orelse {
            return setError(err, .err_invalid_arg, "invalid smime_type");
        };
        const fname = o.filename.toSlice() orelse {
            return setError(err, .err_invalid_arg, "opts.filename.ptr is null with non-zero len");
        };
        break :blk .{ .smime_type = st, .filename = fname };
    } else .{ .smime_type = .none, .filename = "" };

    const wrapped = smimelib.wrapPkcs7Mime(docFromOpaque(d_raw), cms_bytes, zig_opts) catch |e| {
        return mapSmimeError(err, e, .err_io);
    };
    out.* = partToOpaque(wrapped);
    return .ok;
}

export fn panto_smime_wrap_multipart_encrypted(
    doc: ?*PantoDoc,
    control_part: ?*PantoPart,
    ciphertext: PantoSlice,
    opts: ?*const PantoWrapEncryptedOptions,
    out_part: ?*?*PantoPart,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_part orelse {
        return setError(err, .err_invalid_arg, "out_part is null");
    };
    out.* = null;

    const d_raw = doc orelse {
        return setError(err, .err_invalid_arg, "doc is null");
    };
    const c_raw = control_part orelse {
        return setError(err, .err_invalid_arg, "control_part is null");
    };
    const ct_bytes = ciphertext.toSlice() orelse {
        return setError(err, .err_invalid_arg, "ciphertext.ptr is null with non-zero len");
    };
    const o = opts orelse {
        return setError(err, .err_invalid_arg, "opts is null");
    };
    if (o.struct_size != @sizeOf(PantoWrapEncryptedOptions)) {
        return setError(err, .err_abi_mismatch, "invalid wrap encrypted options struct_size");
    }

    const protocol = o.protocol.toSlice() orelse {
        return setError(err, .err_invalid_arg, "opts.protocol.ptr is null with non-zero len");
    };
    const boundary = o.boundary.toSlice() orelse {
        return setError(err, .err_invalid_arg, "opts.boundary.ptr is null with non-zero len");
    };

    const wrapped = smimelib.wrapMultipartEncrypted(
        docFromOpaque(d_raw),
        partFromOpaque(c_raw),
        ct_bytes,
        .{
            .protocol = protocol,
            .boundary = boundary,
        },
    ) catch |e| return mapSmimeError(err, e, .err_io);

    out.* = partToOpaque(wrapped);
    return .ok;
}

// ========================================================================= //
//  RFC 9788 Header Protection                                               //
// ========================================================================= //

export fn panto_hp_inspect_payload(
    payload_root: ?*const PantoPart,
    is_encrypted: bool,
    is_sig_valid: bool,
    out_info: ?*PantoHpInfo,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const out = out_info orelse {
        return setError(err, .err_invalid_arg, "out_info is null");
    };
    if (out.struct_size != @sizeOf(PantoHpInfo)) {
        return setError(err, .err_abi_mismatch, "invalid hp info struct_size");
    }
    panto_hp_info_init(out);

    const p_raw = payload_root orelse {
        return setError(err, .err_invalid_arg, "payload_root is null");
    };
    const p = partFromOpaqueConst(p_raw);
    if (p.destroyed) {
        return setError(err, .err_invalid_state, "payload_root is destroyed");
    }

    const info = hplib.inspectPayload(p, .{
        .is_encrypted = is_encrypted,
        .is_sig_valid = is_sig_valid,
    });
    out.* = .{
        .struct_size = @sizeOf(PantoHpInfo),
        .mode = PantoHpMode.fromZig(info.mode),
        .protected_headers_part = if (info.protected_headers_part) |php| partToOpaqueConst(php) else null,
        .body_part = if (info.body_part) |bp| partToOpaqueConst(bp) else null,
        .has_hp_outer = info.has_hp_outer,
    };
    return .ok;
}

export fn panto_hp_header_protection_state(
    payload_root: ?*const PantoPart,
    outer_part: ?*const PantoPart,
    header_name: PantoSlice,
    header_value: PantoSlice,
    is_encrypted: bool,
    is_sig_valid: bool,
) PantoHpState {
    const p = livePartConst(payload_root) orelse return .unprotected;
    const outer = livePartConst(outer_part);
    const name_s = header_name.toSlice() orelse return .unprotected;
    const val_s = header_value.toSlice() orelse return .unprotected;

    return PantoHpState.fromZig(hplib.headerProtectionState(
        p,
        outer,
        name_s,
        val_s,
        .{
            .is_encrypted = is_encrypted,
            .is_sig_valid = is_sig_valid,
        },
    ));
}

export fn panto_hp_parse_outer_header(
    raw_value: PantoSlice,
    out_header: ?*PantoHpHeader,
) PantoStatus {
    const out = out_header orelse return .err_invalid_arg;
    if (out.struct_size != @sizeOf(PantoHpHeader)) {
        return .err_abi_mismatch;
    }
    out.name = PantoSlice.empty;
    out.value = PantoSlice.empty;

    const raw_s = raw_value.toSlice() orelse return .err_invalid_arg;
    const parsed = hplib.parseHpOuter(raw_s) orelse return .err_syntax;
    out.name = PantoSlice.fromSlice(parsed.name);
    out.value = PantoSlice.fromSlice(parsed.value);
    return .ok;
}

export fn panto_hp_part_has_legacy_display(
    part: ?*const PantoPart,
    is_encrypted: bool,
) bool {
    const p = livePartConst(part) orelse return false;
    return hplib.hasLegacyDisplay(p, is_encrypted);
}

export fn panto_hp_strip_plain_legacy_display(decoded_text: PantoSlice) PantoSlice {
    const s = decoded_text.toSlice() orelse return PantoSlice.empty;
    return PantoSlice.fromSlice(hplib.stripPlainLegacyDisplay(s));
}

fn convertHpHeaders(
    allocator: std.mem.Allocator,
    ptr: ?[*]const PantoHpHeader,
    count: usize,
) error{ AbiMismatch, InvalidArgument, OutOfMemory }![]hplib.HeaderPair {
    if (count == 0) {
        return &.{};
    }
    const raw = ptr orelse return error.InvalidArgument;
    const byte_len = std.math.mul(usize, count, @sizeOf(PantoHpHeader)) catch return error.InvalidArgument;
    _ = std.math.add(usize, @intFromPtr(raw), byte_len) catch return error.InvalidArgument;

    const items = raw[0..count];
    for (items) |item| {
        if (item.struct_size != @sizeOf(PantoHpHeader)) {
            return error.AbiMismatch;
        }
        _ = item.name.toSlice() orelse return error.InvalidArgument;
        _ = item.value.toSlice() orelse return error.InvalidArgument;
    }

    const out = try allocator.alloc(hplib.HeaderPair, count);
    for (items, 0..) |item, i| {
        out[i] = .{
            .name = item.name.toSlice().?,
            .value = item.value.toSlice().?,
        };
    }
    return out;
}

export fn panto_hp_compose_payload(
    payload_root: ?*PantoPart,
    opts: ?*const PantoHpComposeOptions,
    err: ?*PantoError,
) PantoStatus {
    if (!prepareError(err)) {
        return .err_abi_mismatch;
    }
    const p_raw = payload_root orelse {
        return setError(err, .err_invalid_arg, "payload_root is null");
    };
    const o = opts orelse {
        return setError(err, .err_invalid_arg, "opts is null");
    };
    if (o.struct_size != @sizeOf(PantoHpComposeOptions)) {
        return setError(err, .err_abi_mismatch, "invalid hp compose options struct_size");
    }

    const p = partFromOpaque(p_raw);
    if (p.destroyed) {
        return setError(err, .err_invalid_state, "payload_root is destroyed");
    }

    const alloc = p.doc.backing;
    const orig = convertHpHeaders(alloc, o.orig_headers, o.orig_header_count) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid hp header struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid orig_headers array or slice"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
    };
    defer if (orig.len > 0) alloc.free(orig);

    const outer = convertHpHeaders(alloc, o.outer_headers, o.outer_header_count) catch |e| return switch (e) {
        error.AbiMismatch => setError(err, .err_abi_mismatch, "invalid hp header struct_size"),
        error.InvalidArgument => setError(err, .err_invalid_arg, "invalid outer_headers array or slice"),
        error.OutOfMemory => setError(err, .err_oom, "out of memory"),
    };
    defer if (outer.len > 0) alloc.free(outer);

    hplib.composePayload(p, .{
        .is_encrypted = o.is_encrypted,
        .orig_headers = orig,
        .outer_headers = outer,
        .add_plain_legacy_display = o.add_plain_legacy_display,
    }) catch |e| return mapHpError(err, e);

    return .ok;
}

test "PantoStatus layout and values" {
    try std.testing.expectEqual(@sizeOf(u32), @sizeOf(PantoStatus));
    try std.testing.expectEqual(@alignOf(u32), @alignOf(PantoStatus));

    try std.testing.expectEqual(@as(u32, 0), @backingInt(PantoStatus.ok));
    try std.testing.expectEqual(@as(u32, 1), @backingInt(PantoStatus.err_invalid_arg));
    try std.testing.expectEqual(@as(u32, 2), @backingInt(PantoStatus.err_abi_mismatch));
    try std.testing.expectEqual(@as(u32, 3), @backingInt(PantoStatus.err_oom));
    try std.testing.expectEqual(@as(u32, 4), @backingInt(PantoStatus.err_syntax));
    try std.testing.expectEqual(@as(u32, 5), @backingInt(PantoStatus.err_limit_exceeded));
    try std.testing.expectEqual(@as(u32, 6), @backingInt(PantoStatus.err_unsupported_encoding));
    try std.testing.expectEqual(@as(u32, 7), @backingInt(PantoStatus.err_invalid_header));
    try std.testing.expectEqual(@as(u32, 8), @backingInt(PantoStatus.err_invalid_state));
    try std.testing.expectEqual(@as(u32, 9), @backingInt(PantoStatus.err_not_found));
    try std.testing.expectEqual(@as(u32, 10), @backingInt(PantoStatus.err_out_of_range));
    try std.testing.expectEqual(@as(u32, 11), @backingInt(PantoStatus.err_boundary_collision));
    try std.testing.expectEqual(@as(u32, 12), @backingInt(PantoStatus.err_encoding_violation));
    try std.testing.expectEqual(@as(u32, 13), @backingInt(PantoStatus.err_io));

    // Non-exhaustive: unknown integer values from C callers round-trip safely.
    const unknown: PantoStatus = @fromBackingInt(@intCast(999));
    try std.testing.expectEqual(@as(u32, 999), @backingInt(unknown));
    const is_unknown = switch (unknown) {
        .ok,
        .err_invalid_arg,
        .err_abi_mismatch,
        .err_oom,
        .err_syntax,
        .err_limit_exceeded,
        .err_unsupported_encoding,
        .err_invalid_header,
        .err_invalid_state,
        .err_not_found,
        .err_out_of_range,
        .err_boundary_collision,
        .err_encoding_violation,
        .err_io,
        => false,
        _ => true,
    };
    try std.testing.expect(is_unknown);
}

test "panto_version" {
    try std.testing.expectEqualStrings(build_options.version_string, std.mem.span(panto_version()));

    var major: u32 = 99;
    var minor: u32 = 99;
    var patch: u32 = 99;
    panto_version_numbers(&major, &minor, &patch);
    try std.testing.expectEqual(build_options.version_major, major);
    try std.testing.expectEqual(build_options.version_minor, minor);
    try std.testing.expectEqual(build_options.version_patch, patch);

    panto_version_numbers(null, null, null);
}

test "panto_error_init" {
    panto_error_init(null);

    var err: PantoError = .{
        .struct_size = 0,
        .code = .err_syntax,
        .byte_offset = 42,
        .line = 7,
        .column = 12,
        .message = @splat('x'),
    };
    panto_error_init(&err);

    try std.testing.expectEqual(@as(u32, @sizeOf(PantoError)), err.struct_size);
    try std.testing.expectEqual(PantoStatus.ok, err.code);
    try std.testing.expectEqual(std.math.maxInt(usize), err.byte_offset);
    try std.testing.expectEqual(@as(u32, 0), err.line);
    try std.testing.expectEqual(@as(u32, 0), err.column);
    try std.testing.expectEqualSlices(u8, &@as([256]u8, @splat(0)), &err.message);
}

test "panto_status_string" {
    try std.testing.expectEqualStrings("ok", std.mem.span(panto_status_string(.ok)));
    try std.testing.expectEqualStrings("invalid argument", std.mem.span(panto_status_string(.err_invalid_arg)));
    try std.testing.expectEqualStrings("ABI mismatch: invalid or unsupported struct_size", std.mem.span(panto_status_string(.err_abi_mismatch)));
    try std.testing.expectEqualStrings("out of memory", std.mem.span(panto_status_string(.err_oom)));
    try std.testing.expectEqualStrings("MIME syntax error", std.mem.span(panto_status_string(.err_syntax)));
    try std.testing.expectEqualStrings("configured parse limit exceeded", std.mem.span(panto_status_string(.err_limit_exceeded)));
    try std.testing.expectEqualStrings("unsupported Content-Transfer-Encoding", std.mem.span(panto_status_string(.err_unsupported_encoding)));
    try std.testing.expectEqualStrings("invalid header name or value", std.mem.span(panto_status_string(.err_invalid_header)));
    try std.testing.expectEqualStrings("invalid entity or tree state", std.mem.span(panto_status_string(.err_invalid_state)));
    try std.testing.expectEqualStrings("not found", std.mem.span(panto_status_string(.err_not_found)));
    try std.testing.expectEqualStrings("index out of range", std.mem.span(panto_status_string(.err_out_of_range)));
    try std.testing.expectEqualStrings("multipart boundary collision", std.mem.span(panto_status_string(.err_boundary_collision)));
    try std.testing.expectEqualStrings("Content-Transfer-Encoding violation", std.mem.span(panto_status_string(.err_encoding_violation)));
    try std.testing.expectEqualStrings("I/O callback error", std.mem.span(panto_status_string(.err_io)));

    const unknown: PantoStatus = @fromBackingInt(@intCast(999));
    try std.testing.expectEqualStrings("unknown status", std.mem.span(panto_status_string(unknown)));
}

test "panto_bytes_free" {
    // NULL ptr is a safe no-op for both default and custom allocators.
    panto_bytes_free(null, .{ .ptr = null, .len = 0 });
    panto_bytes_free(null, .{ .ptr = null, .len = 16 });

    // Default allocator path (allocator == null).
    const default_backing = try alloclib.BackingAllocator.init(null);
    const default_buf = try allocOwnedBytes(&default_backing, "0123456789abcdef0123456789abcdef");
    panto_bytes_free(null, default_buf);

    // Custom allocator path.
    const MockCtx = struct {
        freed_ptr: ?*anyopaque = null,
        call_count: usize = 0,

        fn freeCb(ctx: ?*anyopaque, ptr: ?*anyopaque) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.freed_ptr = ptr;
            self.call_count += 1;
        }
    };

    var dummy: [8]u8 = @splat(0);
    var mock = MockCtx{};

    // Valid custom allocator invokes free(ctx, ptr).
    const custom_alloc: PantoAllocator = .{
        .struct_size = @sizeOf(PantoAllocator),
        .ctx = &mock,
        .alloc = null,
        .realloc = null,
        .free = &MockCtx.freeCb,
    };
    panto_bytes_free(&custom_alloc, .{ .ptr = &dummy, .len = dummy.len });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);
    try std.testing.expectEqual(@as(?*anyopaque, @ptrCast(&dummy)), mock.freed_ptr);

    // NULL ptr does not invoke custom free.
    panto_bytes_free(&custom_alloc, .{ .ptr = null, .len = 0 });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);

    // Bad struct_size does not invoke custom free.
    var bad_alloc = custom_alloc;
    bad_alloc.struct_size = 0;
    panto_bytes_free(&bad_alloc, .{ .ptr = &dummy, .len = dummy.len });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);

    // Custom allocator with null free callback is a safe no-op.
    var no_free_alloc = custom_alloc;
    no_free_alloc.free = null;
    panto_bytes_free(&no_free_alloc, .{ .ptr = &dummy, .len = dummy.len });
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);
}

test "panto_cte_decode_to_writer" {
    const MockSink = struct {
        buf: [64]u8 = @splat(0),
        len: usize = 0,
        next_status: PantoStatus = .ok,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.next_status != .ok) return self.next_status;
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }

        fn pantoWriter(self: *@This()) PantoWriter {
            return .{
                .struct_size = @sizeOf(PantoWriter),
                .ctx = self,
                .write = &writeCb,
            };
        }
    };

    var sink = MockSink{};
    const payload = [_]u8{ 0x00, 'a', 'b', 0xFF };
    const slice: PantoSlice = .{ .ptr = &payload, .len = payload.len };

    // Success with err == null
    try std.testing.expectEqual(PantoStatus.ok, panto_cte_decode_to_writer(.cte_binary, slice, sink.pantoWriter(), null));
    try std.testing.expectEqualSlices(u8, &payload, sink.buf[0..sink.len]);

    // Empty slice with null ptr succeeds and clears stale error
    var err: PantoError = undefined;
    panto_error_init(&err);
    err.code = .err_syntax;
    err.message[0] = 'X';
    try std.testing.expectEqual(PantoStatus.ok, panto_cte_decode_to_writer(.cte_binary, .{ .ptr = null, .len = 0 }, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.ok, err.code);
    try std.testing.expectEqual(@as(u8, 0), err.message[0]);

    // Bad err.struct_size -> err_abi_mismatch (without touching err)
    var bad_err: PantoError = undefined;
    bad_err.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_cte_decode_to_writer(.cte_binary, slice, sink.pantoWriter(), &bad_err));

    // Bad writer.struct_size -> err_abi_mismatch
    var bad_writer = sink.pantoWriter();
    bad_writer.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_cte_decode_to_writer(.cte_binary, slice, bad_writer, &err));
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, err.code);

    // Null writer.write -> err_invalid_arg
    var null_writer = sink.pantoWriter();
    null_writer.write = null;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_cte_decode_to_writer(.cte_binary, slice, null_writer, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, err.code);

    // Null input.ptr with non-zero len -> err_invalid_arg
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_cte_decode_to_writer(.cte_binary, .{ .ptr = null, .len = 4 }, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, err.code);

    // Unsupported CTE -> err_unsupported_encoding
    try std.testing.expectEqual(PantoStatus.err_unsupported_encoding, panto_cte_decode_to_writer(.cte_unknown, slice, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.err_unsupported_encoding, err.code);

    // Writer callback failure propagates callback status
    sink.next_status = .err_io;
    try std.testing.expectEqual(PantoStatus.err_io, panto_cte_decode_to_writer(.cte_binary, slice, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.err_io, err.code);
}

test "panto_cte_encode_to_writer" {
    const MockSink = struct {
        buf: [64]u8 = @splat(0),
        len: usize = 0,
        next_status: PantoStatus = .ok,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.next_status != .ok) return self.next_status;
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }

        fn pantoWriter(self: *@This()) PantoWriter {
            return .{
                .struct_size = @sizeOf(PantoWriter),
                .ctx = self,
                .write = &writeCb,
            };
        }
    };

    var sink = MockSink{};
    const payload = [_]u8{ 0x00, 'a', 'b', 0xFF };
    const slice: PantoSlice = .{ .ptr = &payload, .len = payload.len };

    // Success with err == null
    try std.testing.expectEqual(PantoStatus.ok, panto_cte_encode_to_writer(.cte_binary, slice, sink.pantoWriter(), null));
    try std.testing.expectEqualSlices(u8, &payload, sink.buf[0..sink.len]);

    // Empty slice with null ptr succeeds and clears stale error
    var err: PantoError = undefined;
    panto_error_init(&err);
    err.code = .err_syntax;
    err.message[0] = 'X';
    try std.testing.expectEqual(PantoStatus.ok, panto_cte_encode_to_writer(.cte_binary, .{ .ptr = null, .len = 0 }, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.ok, err.code);
    try std.testing.expectEqual(@as(u8, 0), err.message[0]);

    // Bad err.struct_size -> err_abi_mismatch
    var bad_err: PantoError = undefined;
    bad_err.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_cte_encode_to_writer(.cte_binary, slice, sink.pantoWriter(), &bad_err));

    // Bad writer.struct_size -> err_abi_mismatch
    var bad_writer = sink.pantoWriter();
    bad_writer.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_cte_encode_to_writer(.cte_binary, slice, bad_writer, &err));
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, err.code);

    // Null writer.write -> err_invalid_arg
    var null_writer = sink.pantoWriter();
    null_writer.write = null;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_cte_encode_to_writer(.cte_binary, slice, null_writer, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, err.code);

    // Null input.ptr with non-zero len -> err_invalid_arg
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_cte_encode_to_writer(.cte_binary, .{ .ptr = null, .len = 4 }, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, err.code);

    // Unsupported CTE -> err_unsupported_encoding
    try std.testing.expectEqual(PantoStatus.err_unsupported_encoding, panto_cte_encode_to_writer(.cte_unknown, slice, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.err_unsupported_encoding, err.code);

    // Writer callback failure propagates callback status
    sink.next_status = .err_io;
    try std.testing.expectEqual(PantoStatus.err_io, panto_cte_encode_to_writer(.cte_binary, slice, sink.pantoWriter(), &err));
    try std.testing.expectEqual(PantoStatus.err_io, err.code);
}

test "panto_doc and panto_part C ABI lifecycle and tree operations" {
    var err: PantoError = undefined;
    panto_error_init(&err);

    // Null doc destroy is a safe no-op
    panto_doc_destroy(null);
    try std.testing.expect(panto_doc_root(null) == null);
    try std.testing.expect(panto_doc_root_const(null) == null);
    try std.testing.expectEqual(@as(usize, 0), panto_part_child_count(null));
    try std.testing.expect(panto_part_child_at(null, 0) == null);
    try std.testing.expect(!panto_part_is_detached(null));
    try std.testing.expect(!panto_part_is_dirty(null));
    try std.testing.expect(!panto_part_raw_span(null).valid);

    // Bad err.struct_size -> err_abi_mismatch
    var bad_err: PantoError = undefined;
    bad_err.struct_size = 0;
    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_doc_new(null, .leaf, &doc, &bad_err));

    // Create a leaf document
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_new(null, .leaf, &doc, &err));
    defer panto_doc_destroy(doc);

    const orig_root = panto_doc_root(doc).?;
    try std.testing.expectEqual(orig_root, @constCast(panto_doc_root_const(doc).?));
    try std.testing.expectEqual(PantoPartKind.leaf, panto_part_kind(orig_root));
    try std.testing.expectEqual(doc, panto_part_doc(orig_root));
    try std.testing.expectEqual(@as(?*const PantoDoc, doc), panto_part_doc_const(orig_root));
    try std.testing.expect(panto_part_parent(orig_root) == null);
    try std.testing.expect(panto_part_parent_const(orig_root) == null);
    try std.testing.expect(!panto_part_is_detached(orig_root));
    try std.testing.expect(panto_part_is_dirty(orig_root));
    try std.testing.expect(!panto_part_raw_span(orig_root).valid);
    try std.testing.expect(!panto_part_header_span(orig_root).valid);
    try std.testing.expect(!panto_part_body_span(orig_root).valid);

    // Wrap the leaf root inside a new multipart root using panto_doc_set_root
    var mp_root: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .multipart, &mp_root, &err));
    try std.testing.expect(panto_part_is_detached(mp_root));

    var old_root: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_set_root(doc, mp_root, &old_root, &err));
    try std.testing.expectEqual(orig_root, old_root.?);
    try std.testing.expectEqual(mp_root.?, panto_doc_root(doc).?);
    try std.testing.expect(panto_part_is_detached(old_root));

    // Insert old_root and a second leaf child
    var second: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .leaf, &second, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_insert_child(mp_root, 0, old_root, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_insert_child(mp_root, 1, second, &err));
    try std.testing.expectEqual(@as(usize, 2), panto_part_child_count(mp_root));
    try std.testing.expectEqual(old_root, panto_part_child_at(mp_root, 0));
    try std.testing.expectEqual(@as(?*const PantoPart, second), panto_part_child_at_const(mp_root, 1));
    try std.testing.expect(panto_part_child_at(mp_root, 2) == null);
    try std.testing.expectEqual(mp_root, panto_part_parent(old_root));

    // Move child 1 -> 0
    try std.testing.expectEqual(PantoStatus.ok, panto_part_move_child(mp_root, 1, 0, &err));
    try std.testing.expectEqual(second, panto_part_child_at(mp_root, 0));
    try std.testing.expectEqual(old_root, panto_part_child_at(mp_root, 1));

    // Detach child 0 and explicitly destroy it
    var detached: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_detach_child(mp_root, 0, &detached, &err));
    try std.testing.expectEqual(second, detached);
    try std.testing.expect(panto_part_is_detached(detached));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_destroy(detached, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_part_destroy(detached, &err));

    // Remove remaining child
    try std.testing.expectEqual(PantoStatus.ok, panto_part_remove_child(mp_root, 0, &err));
    try std.testing.expectEqual(@as(usize, 0), panto_part_child_count(mp_root));
    try std.testing.expectEqual(PantoStatus.err_out_of_range, panto_part_remove_child(mp_root, 0, &err));

    // set_root with out_old_root == null destroys previous root
    var final_root: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .message, &final_root, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_set_root(doc, final_root, null, &err));
    try std.testing.expectEqual(final_root.?, panto_doc_root(doc).?);
}

test "panto_part_header C ABI operations" {
    var err: PantoError = undefined;
    panto_error_init(&err);

    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_new(null, .leaf, &doc, &err));
    defer panto_doc_destroy(doc);

    const root = panto_doc_root(doc).?;
    try std.testing.expectEqual(@as(usize, 0), panto_part_header_count(root));
    try std.testing.expectEqual(@as(usize, 0), panto_part_header_count(null));

    // Add & insert headers
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_add(root, PantoSlice.fromSlice("Content-Type"), PantoSlice.fromSlice("text/plain;\r\n charset=utf-8"), &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_insert(root, 0, PantoSlice.fromSlice("MIME-Version"), PantoSlice.fromSlice("1.0"), &err));
    try std.testing.expectEqual(@as(usize, 2), panto_part_header_count(root));

    // Read via panto_part_header_at (valid + bad struct_size + out of range)
    var hdr: PantoHeader = undefined;
    hdr.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_part_header_at(root, 1, &hdr));

    hdr.struct_size = @sizeOf(PantoHeader);
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_at(root, 1, &hdr));
    try std.testing.expectEqualStrings("Content-Type", hdr.name.toSlice().?);
    try std.testing.expectEqualStrings("text/plain;\r\n charset=utf-8", hdr.raw_value.toSlice().?);
    try std.testing.expectEqualStrings("text/plain; charset=utf-8", hdr.value.toSlice().?);
    try std.testing.expect(hdr.is_dirty);
    try std.testing.expectEqual(PantoStatus.err_out_of_range, panto_part_header_at(root, 5, &hdr));

    // Find (case-insensitive) + NotFound
    var found_idx: usize = 99;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_find(root, PantoSlice.fromSlice("content-type"), 0, &found_idx));
    try std.testing.expectEqual(@as(usize, 1), found_idx);
    try std.testing.expectEqual(PantoStatus.err_not_found, panto_part_header_find(root, PantoSlice.fromSlice("X-Missing"), 0, &found_idx));

    // Set, set_at, remove_at, remove_all, and invalid header rejection
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_set(root, PantoSlice.fromSlice("content-type"), PantoSlice.fromSlice("text/html"), &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_at(root, 1, &hdr));
    try std.testing.expectEqualStrings("Content-Type", hdr.name.toSlice().?);
    try std.testing.expectEqualStrings("text/html", hdr.value.toSlice().?);

    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_set_at(root, 0, PantoSlice.fromSlice("1.0 (test)"), &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_header, panto_part_header_add(root, PantoSlice.fromSlice("Bad:Name"), PantoSlice.fromSlice("x"), &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_header, err.code);

    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_remove_at(root, 0, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_remove_all(root, PantoSlice.fromSlice("CONTENT-TYPE"), &err));
    try std.testing.expectEqual(@as(usize, 0), panto_part_header_count(root));
}

test "panto_part multipart metadata and leaf body C ABI operations" {
    var err: PantoError = undefined;
    panto_error_init(&err);

    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_new(null, .multipart, &doc, &err));
    defer panto_doc_destroy(doc);

    const mp = panto_doc_root(doc).?;
    var leaf: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .leaf, &leaf, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_insert_child(mp, 0, leaf, &err));

    // Multipart metadata getters/setters
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_boundary(mp, PantoSlice.fromSlice("bound-123"), &err));
    try std.testing.expectEqualStrings("bound-123", panto_part_boundary(mp).toSlice().?);
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_preamble(mp, PantoSlice.fromSlice("pre\r\n"), &err));
    try std.testing.expectEqualStrings("pre\r\n", panto_part_preamble(mp).toSlice().?);
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_epilogue(mp, PantoSlice.fromSlice("epi\r\n"), &err));
    try std.testing.expectEqualStrings("epi\r\n", panto_part_epilogue(mp).toSlice().?);
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_part_set_boundary(leaf, PantoSlice.fromSlice("x"), &err));
    try std.testing.expectEqual(@as(usize, 0), panto_part_boundary(leaf).len);

    // Leaf body set_body_decoded + decode_body_to_bytes (default allocator)
    const msg = "Hello, Pantomime!\r\n";
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_body_decoded(leaf, PantoSlice.fromSlice(msg), .cte_auto, &err));
    try std.testing.expectEqual(PantoCTE.cte_7bit, panto_part_cte(leaf));
    try std.testing.expectEqualStrings("7bit", panto_part_cte_raw(leaf).toSlice().?);
    try std.testing.expectEqual(@as(usize, 0), panto_part_body_raw(leaf).len);

    var decoded_bytes: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_part_decode_body_to_bytes(leaf, null, &decoded_bytes, &err));
    defer panto_bytes_free(null, decoded_bytes);
    try std.testing.expectEqualStrings(msg, decoded_bytes.ptr.?[0..decoded_bytes.len]);

    // Leaf body set_body_raw (base64) + decode_body_to_bytes with custom allocator
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_body_raw(leaf, PantoSlice.fromSlice("Zm9vYmFy"), .cte_base64, &err));
    try std.testing.expectEqual(PantoCTE.cte_base64, panto_part_cte(leaf));
    try std.testing.expectEqualStrings("Zm9vYmFy", panto_part_body_raw(leaf).toSlice().?);

    const CustomAlloc = struct {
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

    var mock: CustomAlloc = .{ .backing = std.testing.allocator };
    const custom: PantoAllocator = .{
        .struct_size = @sizeOf(PantoAllocator),
        .ctx = &mock,
        .alloc = &CustomAlloc.allocCb,
        .realloc = null,
        .free = &CustomAlloc.freeCb,
    };

    var custom_out: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_part_decode_body_to_bytes(leaf, &custom, &custom_out, &err));
    try std.testing.expectEqualStrings("foobar", custom_out.ptr.?[0..custom_out.len]);
    panto_bytes_free(&custom, custom_out);
    try std.testing.expectEqual(mock.allocs, mock.frees);
}

test "C ABI serialization: panto_doc_write, panto_doc_write_to_bytes, panto_part_write" {
    var err: PantoError = undefined;
    panto_error_init(&err);

    var opts: PantoWriteOptions = undefined;
    panto_write_options_init(null); // null-safe no-op
    panto_write_options_init(&opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoWriteOptions)), opts.struct_size);
    try std.testing.expectEqual(PantoWriteFlags.lossless, opts.flags);
    try std.testing.expectEqual(PantoLineEnding.preserve, opts.line_ending);

    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_new(null, .multipart, &doc, &err));
    defer panto_doc_destroy(doc);

    const root = panto_doc_root(doc).?;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_add(root, PantoSlice.fromSlice("Subject"), PantoSlice.fromSlice("Hello"), &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_boundary(root, PantoSlice.fromSlice("b1"), &err));

    var child: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .leaf, &child, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_add(child, PantoSlice.fromSlice("Content-Type"), PantoSlice.fromSlice("text/plain"), &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_body_raw(child, PantoSlice.fromSlice("body --b1 collide"), .cte_7bit, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_insert_child(root, 0, child, &err));

    // Boundary collision fails pre-flight
    var out_fail: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.err_boundary_collision, panto_doc_write_to_bytes(doc, &opts, null, &out_fail, &err));
    try std.testing.expect(out_fail.ptr == null);
    try std.testing.expectEqual(@as(usize, 0), out_fail.len);

    // Enabling regenerate + ensure_mime_version succeeds via panto_doc_write_to_bytes
    opts.flags = PantoWriteFlags.regenerate_colliding_boundary | PantoWriteFlags.ensure_mime_version;
    var out_ok: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_write_to_bytes(doc, &opts, null, &out_ok, &err));
    defer panto_bytes_free(null, out_ok);
    const wire = out_ok.ptr.?[0..out_ok.len];
    try std.testing.expect(std.mem.indexOf(u8, wire, "MIME-Version: 1.0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Type: multipart/mixed; boundary=\"----=_Part_00000001\"\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "--" ++ "----=_Part_00000001--\r\n") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "----=_Part_00000001--") != null);

    // panto_part_write serializes child subtree without injecting MIME-Version
    const BufSink = struct {
        buf: [512]u8 = @splat(0),
        len: usize = 0,

        fn writeCb(ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) PantoStatus {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(self.buf[self.len..][0..len], data.?[0..len]);
            self.len += len;
            return .ok;
        }
    };
    var sink: BufSink = .{};
    const w: PantoWriter = .{
        .struct_size = @sizeOf(PantoWriter),
        .ctx = &sink,
        .write = &BufSink.writeCb,
    };
    try std.testing.expectEqual(PantoStatus.ok, panto_part_write(child, &opts, w, &err));
    try std.testing.expectEqualStrings(
        "Content-Type: text/plain\r\nContent-Transfer-Encoding: 7bit\r\n\r\nbody --b1 collide",
        sink.buf[0..sink.len],
    );

    // Bad opts.struct_size -> err_abi_mismatch; unknown flag -> err_invalid_arg
    var bad_opts = opts;
    bad_opts.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_doc_write(doc, &bad_opts, w, &err));
    bad_opts.struct_size = @sizeOf(PantoWriteOptions);
    bad_opts.flags = 1 << 30;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_doc_write(doc, &bad_opts, w, &err));

    // Detached part with ensure_mime_version does NOT inject MIME-Version (only true doc root does)
    var detached: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .leaf, &detached, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_body_raw(detached, PantoSlice.fromSlice("detached"), .cte_7bit, &err));
    var detached_sink: BufSink = .{};
    const detached_w: PantoWriter = .{
        .struct_size = @sizeOf(PantoWriter),
        .ctx = &detached_sink,
        .write = &BufSink.writeCb,
    };
    try std.testing.expectEqual(PantoStatus.ok, panto_part_write(detached, &opts, detached_w, &err));
    try std.testing.expectEqualStrings(
        "Content-Transfer-Encoding: 7bit\r\n\r\ndetached",
        detached_sink.buf[0..detached_sink.len],
    );

    // panto_doc_write_to_bytes with a custom panto_allocator_t balances allocs == frees
    const CustomAlloc = struct {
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

    var mock: CustomAlloc = .{ .backing = std.testing.allocator };
    const custom: PantoAllocator = .{
        .struct_size = @sizeOf(PantoAllocator),
        .ctx = &mock,
        .alloc = &CustomAlloc.allocCb,
        .realloc = null,
        .free = &CustomAlloc.freeCb,
    };
    var custom_out: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_write_to_bytes(doc, &opts, &custom, &custom_out, &err));
    try std.testing.expectEqualStrings(wire, custom_out.ptr.?[0..custom_out.len]);
    panto_bytes_free(&custom, custom_out);
    try std.testing.expectEqual(mock.allocs, mock.frees);
}

test "C ABI parsing: panto_parse_bytes, borrowed, source_bytes, diagnostics, error locations, and adversarial inputs" {
    var err: PantoError = undefined;
    panto_error_init(&err);

    var opts: PantoParseOptions = undefined;
    panto_parse_options_init(null); // null-safe no-op
    panto_parse_options_init(&opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoParseOptions)), opts.struct_size);
    try std.testing.expectEqual(PantoParseMode.lenient, opts.mode);
    try std.testing.expectEqual(@as(u32, 64), opts.max_depth);

    // 1. Copy parse + lossless round-trip + source_bytes
    const raw =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/mixed; boundary=\"b1\"\r\n" ++
        "\r\n" ++
        "--b1\r\n" ++
        "x-orig:   keep-spaces\r\n" ++
        "\r\n" ++
        "hello\r\n" ++
        "--b1--";

    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_parse_bytes(PantoSlice.fromSlice(raw), &opts, &doc, &err));
    defer panto_doc_destroy(doc);

    const src = panto_doc_source_bytes(doc);
    try std.testing.expectEqualStrings(raw, src.toSlice().?);
    try std.testing.expect(src.ptr.? != raw.ptr); // owned copy
    try std.testing.expectEqual(@as(usize, 0), panto_doc_parse_diagnostic_count(doc));

    var wire: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_write_to_bytes(doc, null, null, &wire, &err));
    defer panto_bytes_free(null, wire);
    try std.testing.expectEqualStrings(raw, wire.ptr.?[0..wire.len]);

    // 2. Borrowed parse (zero-copy pointer identity)
    var borrowed_doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_parse_bytes_borrowed(PantoSlice.fromSlice(raw), null, &borrowed_doc, &err));
    defer panto_doc_destroy(borrowed_doc);
    try std.testing.expectEqual(raw.ptr, panto_doc_source_bytes(borrowed_doc).ptr.?);

    // 3. Lenient diagnostics inspection + ABI mismatch + out_of_range
    const bad_lenient = "Subject: ok\nbad header\r\nbody";
    var diag_doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_parse_bytes_borrowed(PantoSlice.fromSlice(bad_lenient), &opts, &diag_doc, &err));
    defer panto_doc_destroy(diag_doc);

    const dcount = panto_doc_parse_diagnostic_count(diag_doc);
    try std.testing.expect(dcount >= 2);

    var diag: PantoDiagnostic = undefined;
    diag.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_doc_parse_diagnostic_at(diag_doc, 0, &diag));

    diag.struct_size = @sizeOf(PantoDiagnostic);
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_parse_diagnostic_at(diag_doc, 1, &diag));
    try std.testing.expectEqual(PantoDiagCode.malformed_header, diag.code);
    try std.testing.expectEqual(PantoDiagSeverity.warning, diag.severity);
    try std.testing.expect(diag.message.len > 0);
    try std.testing.expect(diag.part != null);
    try std.testing.expectEqual(PantoStatus.err_out_of_range, panto_doc_parse_diagnostic_at(diag_doc, dcount, &diag));

    // 4. Strict error populates line/column/byte_offset in panto_error_t
    opts.mode = .strict;
    var strict_doc: ?*PantoDoc = null;
    const strict_bad = "Subject: ok\r\nbad header line\r\n\r\n";
    try std.testing.expectEqual(PantoStatus.err_syntax, panto_parse_bytes_borrowed(PantoSlice.fromSlice(strict_bad), &opts, &strict_doc, &err));
    try std.testing.expect(strict_doc == null);
    try std.testing.expectEqual(@as(usize, 13), err.byte_offset);
    try std.testing.expectEqual(@as(u32, 2), err.line);
    try std.testing.expectEqual(@as(u32, 1), err.column);

    // 5. Bad opts.struct_size -> err_abi_mismatch
    var bad_opts = opts;
    bad_opts.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_parse_bytes_borrowed(PantoSlice.fromSlice(raw), &bad_opts, &strict_doc, &err));

    // 6. Adversarial / malformed inputs never crash or leak in lenient mode
    opts.mode = .lenient;
    const adversarial = [_][]const u8{
        "",
        "\r\n",
        "\n\n\n",
        "\x00\x00\x00:\x00\r\n\r\n\x00",
        "   folded-at-start\r\n:\r\n:empty-name\r\n\r\n",
        "Content-Type: multipart/mixed; boundary=\"x\"\r\n\r\n--x\r\n--x\r\n--x--",
        "Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n--",
        "Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\n",
        "\xff\xfe\xfd\x0d\x0a\x0d\x0d\x0a--boundary",
    };
    for (adversarial) |sample| {
        var adv_doc: ?*PantoDoc = null;
        const st = panto_parse_bytes(PantoSlice.fromSlice(sample), &opts, &adv_doc, &err);
        if (st == .ok) {
            panto_doc_destroy(adv_doc);
        }
    }
}

test "C ABI validation: panto_doc_validate" {
    var err: PantoError = undefined;
    panto_error_init(&err);

    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_doc_validate(null, null, null, &err));

    const msg =
        "Content-Type: text/plain\r\n" ++
        "Content-Transfer-Encoding: quoted-printable\r\n" ++
        "\r\n" ++
        "=ZZ";

    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_parse_bytes_borrowed(PantoSlice.fromSlice(msg), null, &doc, &err));
    defer panto_doc_destroy(doc);

    const State = struct {
        saw_missing_mime: bool = false,
        saw_invalid_qp: bool = false,

        fn onDiag(ctx: ?*anyopaque, diag: *const PantoDiagnostic) callconv(.c) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (diag.code == .missing_mime_version) {
                self.saw_missing_mime = true;
            }
            if (diag.code == .invalid_quoted_printable) {
                self.saw_invalid_qp = true;
            }
            return true;
        }
    };

    var st = State{};
    try std.testing.expectEqual(PantoStatus.err_syntax, panto_doc_validate(doc, &State.onDiag, &st, &err));
    try std.testing.expect(st.saw_missing_mime);
    try std.testing.expect(st.saw_invalid_qp);
}

test "VULN-06: C ABI memory-safety guards for PantoSlice, BackingAllocator, and panto_bytes_free" {
    // 1. PantoSlice.toSlice rejects address-space wraparound (ptr + len overflow).
    var byte: u8 = 0x41;
    const bad_slice = PantoSlice{
        .ptr = @ptrCast(&byte),
        .len = std.math.maxInt(usize),
    };
    try std.testing.expect(bad_slice.toSlice() == null);

    // 2. BackingAllocator rejects wrapping pointer (e.g. MAP_FAILED == (void*)-1) with OOM and frees it.
    const BadAllocCtx = struct {
        freed_count: usize = 0,

        fn allocCb(_: ?*anyopaque, _: usize) callconv(.c) ?*anyopaque {
            return @ptrFromInt(std.math.maxInt(usize));
        }

        fn freeCb(ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.freed_count += 1;
        }
    };
    var bad_ctx = BadAllocCtx{};
    const bad_c_alloc = PantoAllocator{
        .struct_size = @sizeOf(PantoAllocator),
        .ctx = &bad_ctx,
        .alloc = &BadAllocCtx.allocCb,
        .realloc = null,
        .free = &BadAllocCtx.freeCb,
    };
    try std.testing.expectError(error.OutOfMemory, alloclib.BackingAllocator.init(&bad_c_alloc));
    try std.testing.expectEqual(@as(usize, 1), bad_ctx.freed_count);

    // 3. panto_bytes_free(null, bytes) safely frees even if caller mutates bytes.len.
    var err: PantoError = undefined;
    panto_error_init(&err);
    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_new(null, .leaf, &doc, &err));
    defer panto_doc_destroy(doc);

    const root = panto_doc_root(doc).?;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_add(root, PantoSlice.fromSlice("Subject"), PantoSlice.fromSlice("test"), &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_body_raw(root, PantoSlice.fromSlice("hello world payload for size-class check"), .cte_7bit, &err));

    var wire: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_write_to_bytes(doc, null, null, &wire, &err));
    try std.testing.expect(wire.ptr != null and wire.len > 32);

    // Mutate bytes.len (simulating C caller trimming/zeroing len before free) and verify
    // the leading usize header holds the true allocation size.
    const orig_len = wire.len;
    wire.len = 0;
    panto_bytes_free(null, wire);
    _ = orig_len;
}

test "VULN-07: destroyed part handles are rejected by read getters and parse diagnostics" {
    const msg =
        "MIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/mixed; boundary=\"b1\"\r\n" ++
        "\r\n" ++
        "--b1\r\n" ++
        "Content-Type: text/plain\r\n" ++
        "Content-Type: text/html\r\n" ++
        "Content-Transfer-Encoding: 7bit\r\n" ++
        "\r\n" ++
        "child body\r\n" ++
        "--b1--";

    var err: PantoError = undefined;
    panto_error_init(&err);
    var opts: PantoParseOptions = undefined;
    panto_parse_options_init(&opts);
    opts.mode = .lenient;

    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_parse_bytes(PantoSlice.fromSlice(msg), &opts, &doc, &err));
    defer panto_doc_destroy(doc);

    const root = panto_doc_root(doc).?;
    const child = panto_part_child_at(root, 0).?;

    // Before destruction, child has headers, body, and a parse diagnostic pointing to it.
    try std.testing.expect(panto_part_header_count(child) > 0);
    try std.testing.expect(panto_part_body_raw(child).len > 0);
    try std.testing.expect(panto_doc_parse_diagnostic_count(doc) > 0);

    var diag: PantoDiagnostic = undefined;
    diag.struct_size = @sizeOf(PantoDiagnostic);
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_parse_diagnostic_at(doc, 0, &diag));
    try std.testing.expectEqual(@as(?*const PantoPart, child), diag.part);

    // Destroy child via remove_child.
    try std.testing.expectEqual(PantoStatus.ok, panto_part_remove_child(root, 0, &err));

    // Diagnostic must no longer expose the destroyed part handle.
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_parse_diagnostic_at(doc, 0, &diag));
    try std.testing.expect(diag.part == null);

    // All read-only getters must reject the destroyed part handle cleanly.
    try std.testing.expect(panto_part_doc(child) == null);
    try std.testing.expect(panto_part_doc_const(child) == null);
    try std.testing.expect(panto_part_parent(child) == null);
    try std.testing.expect(panto_part_parent_const(child) == null);
    try std.testing.expect(!panto_part_is_detached(child));
    try std.testing.expect(!panto_part_is_dirty(child));
    try std.testing.expect(!panto_part_raw_span(child).valid);
    try std.testing.expect(!panto_part_header_span(child).valid);
    try std.testing.expect(!panto_part_body_span(child).valid);
    try std.testing.expectEqual(@as(usize, 0), panto_part_child_count(child));
    try std.testing.expect(panto_part_child_at(child, 0) == null);
    try std.testing.expectEqual(@as(usize, 0), panto_part_header_count(child));

    var hdr: PantoHeader = undefined;
    hdr.struct_size = @sizeOf(PantoHeader);
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_part_header_at(child, 0, &hdr));

    var found_idx: usize = 0;
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_part_header_find(child, PantoSlice.fromSlice("Content-Type"), 0, &found_idx));
    try std.testing.expectEqual(@as(usize, 0), panto_part_body_raw(child).len);
    try std.testing.expectEqual(@as(usize, 0), panto_part_cte_raw(child).len);
    try std.testing.expectEqual(@as(usize, 0), panto_part_boundary(child).len);
    try std.testing.expectEqual(@as(usize, 0), panto_part_preamble(child).len);
    try std.testing.expectEqual(@as(usize, 0), panto_part_epilogue(child).len);
}

test "C ABI S/MIME and HP init helpers, boundary validation, and custom allocator" {
    // 1. All 7 *_init helpers are null-safe and populate expected defaults.
    panto_smime_info_init(null);
    panto_signing_prep_options_init(null);
    panto_wrap_signed_options_init(null);
    panto_wrap_pkcs7_options_init(null);
    panto_wrap_encrypted_options_init(null);
    panto_hp_info_init(null);
    panto_hp_compose_options_init(null);

    var sinfo: PantoSmimeInfo = undefined;
    panto_smime_info_init(&sinfo);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoSmimeInfo)), sinfo.struct_size);
    try std.testing.expectEqual(PantoSmimeKind.none, sinfo.kind);
    try std.testing.expectEqual(PantoSmimeType.none, sinfo.smime_type);
    try std.testing.expect(sinfo.signed_part == null);

    var prep_opts: PantoSigningPrepOptions = undefined;
    panto_signing_prep_options_init(&prep_opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoSigningPrepOptions)), prep_opts.struct_size);
    try std.testing.expect(prep_opts.require_7bit);
    try std.testing.expect(prep_opts.protect_mta_mangling);

    var ws_opts: PantoWrapSignedOptions = undefined;
    panto_wrap_signed_options_init(&ws_opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoWrapSignedOptions)), ws_opts.struct_size);
    try std.testing.expectEqualStrings("application/pkcs7-signature", ws_opts.protocol.toSlice().?);
    try std.testing.expectEqualStrings("smime.p7s", ws_opts.sig_filename.toSlice().?);

    var wp_opts: PantoWrapPkcs7Options = undefined;
    panto_wrap_pkcs7_options_init(&wp_opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoWrapPkcs7Options)), wp_opts.struct_size);
    try std.testing.expectEqual(PantoSmimeType.none, wp_opts.smime_type);

    var we_opts: PantoWrapEncryptedOptions = undefined;
    panto_wrap_encrypted_options_init(&we_opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoWrapEncryptedOptions)), we_opts.struct_size);

    var hinfo: PantoHpInfo = undefined;
    panto_hp_info_init(&hinfo);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoHpInfo)), hinfo.struct_size);
    try std.testing.expectEqual(PantoHpMode.none, hinfo.mode);
    try std.testing.expect(hinfo.protected_headers_part == null);

    var hc_opts: PantoHpComposeOptions = undefined;
    panto_hp_compose_options_init(&hc_opts);
    try std.testing.expectEqual(@as(u32, @sizeOf(PantoHpComposeOptions)), hc_opts.struct_size);
    try std.testing.expect(!hc_opts.is_encrypted);
    try std.testing.expect(!hc_opts.add_plain_legacy_display);

    // 2. Setup a document and parts for boundary tests.
    var err: PantoError = undefined;
    panto_error_init(&err);

    var doc: ?*PantoDoc = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_new(null, .leaf, &doc, &err));
    defer panto_doc_destroy(doc);
    const root = panto_doc_root(doc).?;

    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_set(root, PantoSlice.fromSlice("Content-Type"), PantoSlice.fromSlice("text/plain"), &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_set_body_decoded(root, PantoSlice.fromSlice("hello\n"), .cte_8bit, &err));

    // Invalid err.struct_size -> err_abi_mismatch across S/MIME and HP entrypoints.
    var bad_err: PantoError = undefined;
    bad_err.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_smime_inspect_part(root, &sinfo, &bad_err));
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_smime_prepare_for_signing(root, null, &bad_err));
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_hp_inspect_payload(root, false, false, &hinfo, &bad_err));
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_hp_compose_payload(root, &hc_opts, &bad_err));

    // NULL pointer guards -> err_invalid_arg, zeroing out_* first.
    var out_bytes: PantoBytes = .{ .ptr = @ptrFromInt(0x1234), .len = 99 };
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_signed_bytes_to_bytes(null, .wire, null, &out_bytes, &err));
    try std.testing.expect(out_bytes.ptr == null and out_bytes.len == 0);
    out_bytes = .{ .ptr = @ptrFromInt(0x1234), .len = 99 };
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_serialize_for_signing_to_bytes(null, null, &out_bytes, &err));
    try std.testing.expect(out_bytes.ptr == null and out_bytes.len == 0);

    var out_part: ?*PantoPart = root;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_wrap_multipart_signed(null, root, PantoSlice.empty, &ws_opts, &out_part, &err));
    try std.testing.expect(out_part == null);
    out_part = root;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_wrap_pkcs7_mime(null, PantoSlice.empty, &wp_opts, &out_part, &err));
    try std.testing.expect(out_part == null);
    out_part = root;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_wrap_multipart_encrypted(null, root, PantoSlice.empty, &we_opts, &out_part, &err));
    try std.testing.expect(out_part == null);

    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_inspect_part(null, &sinfo, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_inspect_part(root, null, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_hp_inspect_payload(null, false, false, &hinfo, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_hp_inspect_payload(root, false, false, null, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_hp_compose_payload(null, &hc_opts, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_hp_compose_payload(root, null, &err));

    // Invalid struct_size -> err_abi_mismatch.
    sinfo.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_smime_inspect_part(root, &sinfo, &err));
    panto_smime_info_init(&sinfo);

    hinfo.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_hp_inspect_payload(root, false, false, &hinfo, &err));
    panto_hp_info_init(&hinfo);

    var bad_prep = prep_opts;
    bad_prep.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_smime_prepare_for_signing(root, &bad_prep, &err));

    var bad_ws = ws_opts;
    bad_ws.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_smime_wrap_multipart_signed(doc, root, PantoSlice.empty, &bad_ws, &out_part, &err));

    var bad_wp = wp_opts;
    bad_wp.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_smime_wrap_pkcs7_mime(doc, PantoSlice.empty, &bad_wp, &out_part, &err));

    var bad_we = we_opts;
    bad_we.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_smime_wrap_multipart_encrypted(doc, root, PantoSlice.empty, &bad_we, &out_part, &err));

    var bad_hc = hc_opts;
    bad_hc.struct_size = 0;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_hp_compose_payload(root, &bad_hc, &err));

    var hp_hdr: PantoHpHeader = .{ .struct_size = 0, .name = PantoSlice.empty, .value = PantoSlice.empty };
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_hp_parse_outer_header(PantoSlice.fromSlice("Subject: hi"), &hp_hdr));
    hp_hdr.struct_size = @sizeOf(PantoHpHeader);
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_hp_parse_outer_header(.{ .ptr = null, .len = 3 }, &hp_hdr));
    try std.testing.expectEqual(PantoStatus.err_syntax, panto_hp_parse_outer_header(PantoSlice.fromSlice("NoColon"), &hp_hdr));

    // NULL slice pointers with non-zero len -> err_invalid_arg.
    const bad_slice: PantoSlice = .{ .ptr = null, .len = 5 };
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_wrap_pkcs7_mime(doc, bad_slice, null, &out_part, &err));
    ws_opts.micalg = bad_slice;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_wrap_multipart_signed(doc, root, PantoSlice.empty, &ws_opts, &out_part, &err));
    panto_wrap_signed_options_init(&ws_opts);
    we_opts.protocol = bad_slice;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_smime_wrap_multipart_encrypted(doc, root, PantoSlice.empty, &we_opts, &out_part, &err));

    // panto_hp_compose_payload element struct_size & null array checks.
    var bad_hdr_arr = [_]PantoHpHeader{
        .{ .struct_size = 0, .name = PantoSlice.fromSlice("Subject"), .value = PantoSlice.fromSlice("Hi") },
    };
    hc_opts.orig_headers = &bad_hdr_arr;
    hc_opts.orig_header_count = 1;
    try std.testing.expectEqual(PantoStatus.err_abi_mismatch, panto_hp_compose_payload(root, &hc_opts, &err));

    hc_opts.orig_headers = null;
    hc_opts.orig_header_count = 1;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_hp_compose_payload(root, &hc_opts, &err));

    bad_hdr_arr[0].struct_size = @sizeOf(PantoHpHeader);
    bad_hdr_arr[0].value = bad_slice;
    hc_opts.orig_headers = &bad_hdr_arr;
    try std.testing.expectEqual(PantoStatus.err_invalid_arg, panto_hp_compose_payload(root, &hc_opts, &err));

    // NotSignedPart maps cleanly to err_invalid_state.
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_smime_signed_bytes_to_bytes(root, .wire, null, &out_bytes, &err));

    // Destroyed part -> err_invalid_state and safe defaults on non-error getters.
    var doomed: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .leaf, &doomed, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_destroy(doomed, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_smime_inspect_part(doomed, &sinfo, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_smime_prepare_for_signing(doomed, null, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_smime_serialize_for_signing_to_bytes(doomed, null, &out_bytes, &err));
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_hp_inspect_payload(doomed, false, false, &hinfo, &err));
    panto_hp_compose_options_init(&hc_opts);
    try std.testing.expectEqual(PantoStatus.err_invalid_state, panto_hp_compose_payload(doomed, &hc_opts, &err));
    try std.testing.expect(!panto_hp_part_has_legacy_display(doomed, true));
    try std.testing.expectEqual(PantoHpState.unprotected, panto_hp_header_protection_state(doomed, null, PantoSlice.fromSlice("Subject"), PantoSlice.fromSlice("X"), true, true));

    // Custom PantoAllocator balances allocs == frees on *_to_bytes.
    const CustomAlloc = struct {
        backing: std.mem.Allocator,
        allocs: usize = 0,
        frees: usize = 0,
        const Meta = struct { total: usize };

        fn allocCb(ctx: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const total = @sizeOf(Meta) + size;
            const mem = self.backing.alignedAlloc(u8, .fromByteUnits(@alignOf(Meta)), total) catch return null;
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

    var mock: CustomAlloc = .{ .backing = std.testing.allocator };
    const custom: PantoAllocator = .{
        .struct_size = @sizeOf(PantoAllocator),
        .ctx = &mock,
        .alloc = &CustomAlloc.allocCb,
        .realloc = null,
        .free = &CustomAlloc.freeCb,
    };

    // Prepare leaf and detach via doc_set_root -> serialize_for_signing_to_bytes -> wrap_multipart_signed -> signed_bytes_to_bytes.
    try std.testing.expectEqual(PantoStatus.ok, panto_smime_prepare_for_signing(root, null, &err));

    var mp_placeholder: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .leaf, &mp_placeholder, &err));
    var detached_leaf: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_set_root(doc, mp_placeholder, &detached_leaf, &err));

    var signed_input: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_smime_serialize_for_signing_to_bytes(detached_leaf, &custom, &signed_input, &err));
    try std.testing.expect(signed_input.len > 0);
    panto_bytes_free(&custom, signed_input);
    try std.testing.expectEqual(mock.allocs, mock.frees);

    ws_opts.micalg = PantoSlice.fromSlice("sha-256");
    var mp_signed: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_smime_wrap_multipart_signed(doc, detached_leaf, PantoSlice.fromSlice("FAKE-CMS-DER"), &ws_opts, &mp_signed, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_doc_set_root(doc, mp_signed, null, &err));

    var extracted: PantoBytes = .{ .ptr = null, .len = 0 };
    try std.testing.expectEqual(PantoStatus.ok, panto_smime_signed_bytes_to_bytes(mp_signed, .canonical_crlf, &custom, &extracted, &err));
    try std.testing.expect(extracted.len > 0);
    panto_bytes_free(&custom, extracted);
    try std.testing.expectEqual(mock.allocs, mock.frees);

    // Also cover wrap_multipart_encrypted at the ABI level.
    var ctrl: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_part_new(doc, .leaf, &ctrl, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_part_header_set(ctrl, PantoSlice.fromSlice("Content-Type"), PantoSlice.fromSlice("application/x-pkcs7-mime"), &err));
    we_opts.protocol = PantoSlice.fromSlice("application/x-pkcs7-mime");
    var mp_enc: ?*PantoPart = null;
    try std.testing.expectEqual(PantoStatus.ok, panto_smime_wrap_multipart_encrypted(doc, ctrl, PantoSlice.fromSlice("CIPHER"), &we_opts, &mp_enc, &err));
    try std.testing.expectEqual(PantoStatus.ok, panto_smime_inspect_part(mp_enc, &sinfo, &err));
    try std.testing.expectEqual(PantoSmimeKind.multipart_encrypted, sinfo.kind);
    try std.testing.expectEqual(PantoStatus.ok, panto_part_destroy(mp_enc, &err));
}

test {
    _ = @import("allocator.zig");
    _ = @import("doc.zig");
    _ = @import("headers.zig");
    _ = @import("parser.zig");
    _ = @import("serializer.zig");
    _ = @import("validate.zig");
    _ = @import("writer.zig");
    _ = @import("cte.zig");
}
