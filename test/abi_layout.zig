const std = @import("std");
const abi = @import("libpanto");
const c = @import("panto_c");

test "C ABI: panto_status_t matches PantoStatus" {
    try std.testing.expectEqual(@sizeOf(c.panto_status_t), @sizeOf(abi.PantoStatus));
    try std.testing.expectEqual(@alignOf(c.panto_status_t), @alignOf(abi.PantoStatus));

    try std.testing.expectEqual(@as(u32, c.PANTO_OK), @intFromEnum(abi.PantoStatus.ok));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_INVALID_ARG), @intFromEnum(abi.PantoStatus.err_invalid_arg));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_ABI_MISMATCH), @intFromEnum(abi.PantoStatus.err_abi_mismatch));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_OOM), @intFromEnum(abi.PantoStatus.err_oom));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_SYNTAX), @intFromEnum(abi.PantoStatus.err_syntax));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_LIMIT_EXCEEDED), @intFromEnum(abi.PantoStatus.err_limit_exceeded));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_UNSUPPORTED_ENCODING), @intFromEnum(abi.PantoStatus.err_unsupported_encoding));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_INVALID_HEADER), @intFromEnum(abi.PantoStatus.err_invalid_header));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_INVALID_STATE), @intFromEnum(abi.PantoStatus.err_invalid_state));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_NOT_FOUND), @intFromEnum(abi.PantoStatus.err_not_found));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_OUT_OF_RANGE), @intFromEnum(abi.PantoStatus.err_out_of_range));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_BOUNDARY_COLLISION), @intFromEnum(abi.PantoStatus.err_boundary_collision));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_ENCODING_VIOLATION), @intFromEnum(abi.PantoStatus.err_encoding_violation));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_IO), @intFromEnum(abi.PantoStatus.err_io));
}

test "C ABI: panto_slice_t matches PantoSlice" {
    try std.testing.expectEqual(@sizeOf(c.panto_slice_t), @sizeOf(abi.PantoSlice));
    try std.testing.expectEqual(@alignOf(c.panto_slice_t), @alignOf(abi.PantoSlice));
    try std.testing.expectEqual(@offsetOf(c.panto_slice_t, "ptr"), @offsetOf(abi.PantoSlice, "ptr"));
    try std.testing.expectEqual(@offsetOf(c.panto_slice_t, "len"), @offsetOf(abi.PantoSlice, "len"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_slice_t, "ptr")), @sizeOf(@FieldType(abi.PantoSlice, "ptr")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_slice_t, "len")), @sizeOf(@FieldType(abi.PantoSlice, "len")));
}

test "C ABI: panto_bytes_t matches PantoBytes" {
    try std.testing.expectEqual(@sizeOf(c.panto_bytes_t), @sizeOf(abi.PantoBytes));
    try std.testing.expectEqual(@alignOf(c.panto_bytes_t), @alignOf(abi.PantoBytes));
    try std.testing.expectEqual(@offsetOf(c.panto_bytes_t, "ptr"), @offsetOf(abi.PantoBytes, "ptr"));
    try std.testing.expectEqual(@offsetOf(c.panto_bytes_t, "len"), @offsetOf(abi.PantoBytes, "len"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_bytes_t, "ptr")), @sizeOf(@FieldType(abi.PantoBytes, "ptr")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_bytes_t, "len")), @sizeOf(@FieldType(abi.PantoBytes, "len")));
}

test "C ABI: panto_span_t matches PantoSpan" {
    try std.testing.expectEqual(@sizeOf(c.panto_span_t), @sizeOf(abi.PantoSpan));
    try std.testing.expectEqual(@alignOf(c.panto_span_t), @alignOf(abi.PantoSpan));
    try std.testing.expectEqual(@offsetOf(c.panto_span_t, "offset"), @offsetOf(abi.PantoSpan, "offset"));
    try std.testing.expectEqual(@offsetOf(c.panto_span_t, "len"), @offsetOf(abi.PantoSpan, "len"));
    try std.testing.expectEqual(@offsetOf(c.panto_span_t, "valid"), @offsetOf(abi.PantoSpan, "valid"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_span_t, "offset")), @sizeOf(@FieldType(abi.PantoSpan, "offset")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_span_t, "len")), @sizeOf(@FieldType(abi.PantoSpan, "len")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_span_t, "valid")), @sizeOf(@FieldType(abi.PantoSpan, "valid")));
}

test "C ABI: panto_error_t matches PantoError" {
    try std.testing.expectEqual(@sizeOf(c.panto_error_t), @sizeOf(abi.PantoError));
    try std.testing.expectEqual(@alignOf(c.panto_error_t), @alignOf(abi.PantoError));
    try std.testing.expectEqual(@offsetOf(c.panto_error_t, "struct_size"), @offsetOf(abi.PantoError, "struct_size"));
    try std.testing.expectEqual(@offsetOf(c.panto_error_t, "code"), @offsetOf(abi.PantoError, "code"));
    try std.testing.expectEqual(@offsetOf(c.panto_error_t, "byte_offset"), @offsetOf(abi.PantoError, "byte_offset"));
    try std.testing.expectEqual(@offsetOf(c.panto_error_t, "line"), @offsetOf(abi.PantoError, "line"));
    try std.testing.expectEqual(@offsetOf(c.panto_error_t, "column"), @offsetOf(abi.PantoError, "column"));
    try std.testing.expectEqual(@offsetOf(c.panto_error_t, "message"), @offsetOf(abi.PantoError, "message"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_error_t, "struct_size")), @sizeOf(@FieldType(abi.PantoError, "struct_size")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_error_t, "code")), @sizeOf(@FieldType(abi.PantoError, "code")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_error_t, "byte_offset")), @sizeOf(@FieldType(abi.PantoError, "byte_offset")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_error_t, "line")), @sizeOf(@FieldType(abi.PantoError, "line")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_error_t, "column")), @sizeOf(@FieldType(abi.PantoError, "column")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_error_t, "message")), @sizeOf(@FieldType(abi.PantoError, "message")));
}

test "C ABI: panto_allocator_t matches PantoAllocator" {
    try std.testing.expectEqual(@sizeOf(c.panto_allocator_t), @sizeOf(abi.PantoAllocator));
    try std.testing.expectEqual(@alignOf(c.panto_allocator_t), @alignOf(abi.PantoAllocator));
    try std.testing.expectEqual(@offsetOf(c.panto_allocator_t, "struct_size"), @offsetOf(abi.PantoAllocator, "struct_size"));
    try std.testing.expectEqual(@offsetOf(c.panto_allocator_t, "ctx"), @offsetOf(abi.PantoAllocator, "ctx"));
    try std.testing.expectEqual(@offsetOf(c.panto_allocator_t, "alloc"), @offsetOf(abi.PantoAllocator, "alloc"));
    try std.testing.expectEqual(@offsetOf(c.panto_allocator_t, "realloc"), @offsetOf(abi.PantoAllocator, "realloc"));
    try std.testing.expectEqual(@offsetOf(c.panto_allocator_t, "free"), @offsetOf(abi.PantoAllocator, "free"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_allocator_t, "struct_size")), @sizeOf(@FieldType(abi.PantoAllocator, "struct_size")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_allocator_t, "ctx")), @sizeOf(@FieldType(abi.PantoAllocator, "ctx")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_allocator_t, "alloc")), @sizeOf(@FieldType(abi.PantoAllocator, "alloc")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_allocator_t, "realloc")), @sizeOf(@FieldType(abi.PantoAllocator, "realloc")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_allocator_t, "free")), @sizeOf(@FieldType(abi.PantoAllocator, "free")));
}

test "C ABI: panto_writer_t matches PantoWriter" {
    try std.testing.expectEqual(@sizeOf(c.panto_writer_t), @sizeOf(abi.PantoWriter));
    try std.testing.expectEqual(@alignOf(c.panto_writer_t), @alignOf(abi.PantoWriter));
    try std.testing.expectEqual(@offsetOf(c.panto_writer_t, "struct_size"), @offsetOf(abi.PantoWriter, "struct_size"));
    try std.testing.expectEqual(@offsetOf(c.panto_writer_t, "ctx"), @offsetOf(abi.PantoWriter, "ctx"));
    try std.testing.expectEqual(@offsetOf(c.panto_writer_t, "write"), @offsetOf(abi.PantoWriter, "write"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_writer_t, "struct_size")), @sizeOf(@FieldType(abi.PantoWriter, "struct_size")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_writer_t, "ctx")), @sizeOf(@FieldType(abi.PantoWriter, "ctx")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_writer_t, "write")), @sizeOf(@FieldType(abi.PantoWriter, "write")));
}
