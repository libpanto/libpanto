//! C ABI types mirroring include/panto.h.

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
};

pub const PantoPartKind = enum(u32) {
    leaf = 0,
    multipart = 1,
    message = 2,
    _,
};

pub const PantoLineEnding = enum(u32) {
    preserve = 0,
    crlf = 1,
    lf = 2,
    _,
};

pub const PantoWriteFlags = struct {
    pub const lossless: u32 = 0;
    pub const canonicalize: u32 = 1 << 0;
    pub const ensure_mime_version: u32 = 1 << 1;
    pub const regenerate_colliding_boundary: u32 = 1 << 2;
};

pub const PantoWriteOptions = extern struct {
    struct_size: u32,
    flags: u32,
    line_ending: PantoLineEnding,
};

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

    pub fn fromSlice(s: []const u8) PantoSlice {
        return .{
            .ptr = if (s.len == 0) null else s.ptr,
            .len = s.len,
        };
    }

    pub fn toSlice(self: PantoSlice) ?[]const u8 {
        if (self.len == 0) {
            return &.{};
        }

        if (self.ptr) |p| {
            return p[0..self.len];
        } else {
            return null;
        }
    }
};

pub const PantoBytes = extern struct {
    ptr: ?[*]u8,
    len: usize,
};

pub const PantoSpan = extern struct {
    offset: usize,
    len: usize,
    valid: bool,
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
