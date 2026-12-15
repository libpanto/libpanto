//! C ABI types mirroring `include/panto.h`.
//!
//! - All enums are open `enum(u32)` with `_` so arbitrary `uint32_t` values
//!   from C do not cause undefined behavior and can be rejected explicitly.
//! - All structs use `extern struct` with a leading `struct_size: u32` to match
//!   C99 layout and enable ABI mismatch checks.

const std = @import("std");
const types = @import("types.zig");

pub const PantoStatus = enum(u32) {
    ok = 0,
    err_invalid_arg = 1,
    err_abi_mismatch = 2,
    err_oom = 3,
    err_syntax = 4,
    err_limit_exceeded = 5,
    err_unsupported_encoding = 6,
    err_invalid_header = 7,
    err_invalid_state = 8,
    err_not_found = 9,
    err_out_of_range = 10,
    err_boundary_collision = 11,
    err_encoding_violation = 12,
    err_io = 13,
    _,
};

pub const PantoCTE = enum(u32) {
    cte_auto = 0,
    cte_7bit = 1,
    cte_8bit = 2,
    cte_binary = 3,
    cte_quoted_printable = 4,
    cte_base64 = 5,
    cte_unknown = 6,
    _,

    pub fn toZig(self: PantoCTE) ?types.CTE {
        return switch (self) {
            .cte_auto => .auto,
            .cte_7bit => .seven_bit,
            .cte_8bit => .eight_bit,
            .cte_binary => .binary,
            .cte_quoted_printable => .quoted_printable,
            .cte_base64 => .base64,
            .cte_unknown => .unknown,
            _ => null,
        };
    }

    pub fn fromZig(cte: types.CTE) PantoCTE {
        return switch (cte) {
            .auto => .cte_auto,
            .seven_bit => .cte_7bit,
            .eight_bit => .cte_8bit,
            .binary => .cte_binary,
            .quoted_printable => .cte_quoted_printable,
            .base64 => .cte_base64,
            .unknown => .cte_unknown,
        };
    }
};

pub const PantoPartKind = enum(u32) {
    leaf = 0,
    multipart = 1,
    message = 2,
    _,

    pub fn toZig(self: PantoPartKind) ?types.PartKind {
        return switch (self) {
            .leaf => .leaf,
            .multipart => .multipart,
            .message => .message,
            _ => null,
        };
    }

    pub fn fromZig(kind: types.PartKind) PantoPartKind {
        return switch (kind) {
            .leaf => .leaf,
            .multipart => .multipart,
            .message => .message,
        };
    }
};

pub const PantoLineEnding = enum(u32) {
    preserve = 0,
    crlf = 1,
    lf = 2,
    _,

    pub fn toZig(self: PantoLineEnding) ?types.LineEnding {
        return switch (self) {
            .preserve => .preserve,
            .crlf => .crlf,
            .lf => .lf,
            _ => null,
        };
    }
};

pub const PantoParseMode = enum(u32) {
    lenient = 0,
    strict = 1,
    _,

    pub fn toZig(self: PantoParseMode) ?types.ParseMode {
        return switch (self) {
            .lenient => .lenient,
            .strict => .strict,
            _ => null,
        };
    }
};

pub const PantoDiagSeverity = enum(u32) {
    info = 0,
    warning = 1,
    err = 2,
    _,

    pub fn fromZig(sev: types.DiagSeverity) PantoDiagSeverity {
        return switch (sev) {
            .info => .info,
            .warning => .warning,
            .err => .err,
        };
    }
};

pub const PantoDiagCode = enum(u32) {
    none = 0,
    missing_mime_version = 1,
    missing_closing_boundary = 2,
    line_too_long = 3,
    bare_lf = 4,
    bare_cr = 5,
    illegal_composite_cte = 6,
    unknown_cte = 7,
    malformed_header = 8,
    duplicate_content_id = 9,
    boundary_collision = 10,
    missing_related_type = 11,
    truncated_part = 12,
    invalid_base64 = 13,
    invalid_quoted_printable = 14,
    invalid_part_count = 15,
    missing_security_param = 16,
    invalid_security_param = 17,
    security_protocol_mismatch = 18,
    unsafe_signed_cte = 19,
    _,

    pub fn fromZig(code: types.DiagCode) PantoDiagCode {
        return switch (code) {
            .none => .none,
            .missing_mime_version => .missing_mime_version,
            .missing_closing_boundary => .missing_closing_boundary,
            .line_too_long => .line_too_long,
            .bare_lf => .bare_lf,
            .bare_cr => .bare_cr,
            .illegal_composite_cte => .illegal_composite_cte,
            .unknown_cte => .unknown_cte,
            .malformed_header => .malformed_header,
            .duplicate_content_id => .duplicate_content_id,
            .boundary_collision => .boundary_collision,
            .missing_related_type => .missing_related_type,
            .truncated_part => .truncated_part,
            .invalid_base64 => .invalid_base64,
            .invalid_quoted_printable => .invalid_quoted_printable,
            .invalid_part_count => .invalid_part_count,
            .missing_security_param => .missing_security_param,
            .invalid_security_param => .invalid_security_param,
            .security_protocol_mismatch => .security_protocol_mismatch,
            .unsafe_signed_cte => .unsafe_signed_cte,
        };
    }
};

pub const PantoParseFlags = struct {
    pub const none: u32 = 0;
    pub const recursive_message: u32 = 1 << 0;
    pub const allow_bare_lf: u32 = 1 << 1;
    pub const allow_missing_close_boundary: u32 = 1 << 2;
};

pub const PantoWriteFlags = struct {
    pub const lossless: u32 = 0;
    pub const canonicalize: u32 = 1 << 0;
    pub const ensure_mime_version: u32 = 1 << 1;
    pub const regenerate_colliding_boundary: u32 = 1 << 2;
};

pub const PantoParseOptions = extern struct {
    struct_size: u32,
    allocator: ?*const PantoAllocator,
    mode: PantoParseMode,
    flags: u32,
    max_depth: u32,
    max_parts: u32,
    max_headers_per_part: u32,
    max_header_bytes: usize,
    max_line_bytes: usize,
    max_total_bytes: usize,
};

pub const PantoWriteOptions = extern struct {
    struct_size: u32,
    flags: u32,
    line_ending: PantoLineEnding,
};

pub const PantoDiagnostic = extern struct {
    struct_size: u32,
    code: PantoDiagCode,
    severity: PantoDiagSeverity,
    span: PantoSpan,
    message: PantoSlice,
    part: ?*const PantoPart,
};

pub const PantoDiagCallback = ?*const fn (ctx: ?*anyopaque, diag: *const PantoDiagnostic) callconv(.c) bool;

pub const PantoDoc = opaque {};

pub const PantoPart = opaque {};

pub const PantoHeader = extern struct {
    struct_size: u32,
    name: PantoSlice,
    raw_value: PantoSlice,
    value: PantoSlice,
    span: PantoSpan,
    is_dirty: bool,
};

pub const PantoSlice = extern struct {
    ptr: ?[*]const u8,
    len: usize,

    pub const empty: PantoSlice = .{ .ptr = null, .len = 0 };

    /// Converts a Zig slice to a `PantoSlice`, normalizing empty slices to
    /// `{ .ptr = null, .len = 0 }` instead of exposing Zig's non-null empty
    /// slice pointer to C.
    pub fn fromSlice(s: []const u8) PantoSlice {
        return .{
            .ptr = if (s.len == 0) null else s.ptr,
            .len = s.len,
        };
    }

    /// Converts a C `PantoSlice` to a Zig slice. Treats `len == 0` as empty
    /// regardless of `ptr`, returns `null` if `ptr == null` with `len > 0`,
    /// and guards against `ptr + len` address-space wraparound.
    pub fn toSlice(self: PantoSlice) ?[]const u8 {
        if (self.len == 0) {
            return &.{};
        }

        if (self.ptr) |p| {
            _ = std.math.add(usize, @intFromPtr(p), self.len) catch return null;
            return p[0..self.len];
        } else {
            return null;
        }
    }
};

/// Owned heap buffer returned by `*_to_bytes` C APIs.
/// Must be released with `panto_bytes_free()` using the same allocator
/// (`NULL` for default or the matching custom `panto_allocator_t`).
pub const PantoBytes = extern struct {
    ptr: ?[*]u8,
    len: usize,
};

pub const PantoSpan = extern struct {
    offset: usize,
    len: usize,
    valid: bool,

    pub fn fromZig(span: types.Span) PantoSpan {
        return .{
            .offset = span.offset,
            .len = span.len,
            .valid = span.valid,
        };
    }
};

pub const PantoError = extern struct {
    struct_size: u32,
    code: PantoStatus,
    byte_offset: usize,
    line: u32,
    column: u32,
    message: [256]u8,
};

pub const PantoAllocator = extern struct {
    struct_size: u32,
    ctx: ?*anyopaque,
    alloc: ?*const fn (ctx: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque,
    realloc: ?*const fn (ctx: ?*anyopaque, ptr: ?*anyopaque, new_size: usize) callconv(.c) ?*anyopaque,
    free: ?*const fn (ctx: ?*anyopaque, ptr: ?*anyopaque) callconv(.c) void,
};

pub const PantoWriter = extern struct {
    struct_size: u32,
    ctx: ?*anyopaque,
    write: ?*const fn (ctx: ?*anyopaque, data: ?[*]const u8, len: usize) callconv(.c) PantoStatus,
};
