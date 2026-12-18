const std = @import("std");
const abi = @import("libpanto");
const c = @import("panto_c");

test "C ABI: panto_status_t matches PantoStatus" {
    try std.testing.expectEqual(@sizeOf(c.panto_status_t), @sizeOf(abi.PantoStatus));
    try std.testing.expectEqual(@alignOf(c.panto_status_t), @alignOf(abi.PantoStatus));

    try std.testing.expectEqual(@as(u32, c.PANTO_OK), @backingInt(abi.PantoStatus.ok));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_INVALID_ARG), @backingInt(abi.PantoStatus.err_invalid_arg));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_ABI_MISMATCH), @backingInt(abi.PantoStatus.err_abi_mismatch));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_OOM), @backingInt(abi.PantoStatus.err_oom));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_SYNTAX), @backingInt(abi.PantoStatus.err_syntax));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_LIMIT_EXCEEDED), @backingInt(abi.PantoStatus.err_limit_exceeded));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_UNSUPPORTED_ENCODING), @backingInt(abi.PantoStatus.err_unsupported_encoding));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_INVALID_HEADER), @backingInt(abi.PantoStatus.err_invalid_header));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_INVALID_STATE), @backingInt(abi.PantoStatus.err_invalid_state));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_NOT_FOUND), @backingInt(abi.PantoStatus.err_not_found));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_OUT_OF_RANGE), @backingInt(abi.PantoStatus.err_out_of_range));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_BOUNDARY_COLLISION), @backingInt(abi.PantoStatus.err_boundary_collision));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_ENCODING_VIOLATION), @backingInt(abi.PantoStatus.err_encoding_violation));
    try std.testing.expectEqual(@as(u32, c.PANTO_ERR_IO), @backingInt(abi.PantoStatus.err_io));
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

test "C ABI: panto_cte_t matches PantoCTE" {
    try std.testing.expectEqual(@sizeOf(c.panto_cte_t), @sizeOf(abi.PantoCTE));
    try std.testing.expectEqual(@alignOf(c.panto_cte_t), @alignOf(abi.PantoCTE));

    try std.testing.expectEqual(@as(u32, c.PANTO_CTE_AUTO), @backingInt(abi.PantoCTE.cte_auto));
    try std.testing.expectEqual(@as(u32, c.PANTO_CTE_7BIT), @backingInt(abi.PantoCTE.cte_7bit));
    try std.testing.expectEqual(@as(u32, c.PANTO_CTE_8BIT), @backingInt(abi.PantoCTE.cte_8bit));
    try std.testing.expectEqual(@as(u32, c.PANTO_CTE_BINARY), @backingInt(abi.PantoCTE.cte_binary));
    try std.testing.expectEqual(@as(u32, c.PANTO_CTE_QUOTED_PRINTABLE), @backingInt(abi.PantoCTE.cte_quoted_printable));
    try std.testing.expectEqual(@as(u32, c.PANTO_CTE_BASE64), @backingInt(abi.PantoCTE.cte_base64));
    try std.testing.expectEqual(@as(u32, c.PANTO_CTE_UNKNOWN), @backingInt(abi.PantoCTE.cte_unknown));
}

test "C ABI: panto_part_kind_t matches PantoPartKind" {
    try std.testing.expectEqual(@sizeOf(c.panto_part_kind_t), @sizeOf(abi.PantoPartKind));
    try std.testing.expectEqual(@alignOf(c.panto_part_kind_t), @alignOf(abi.PantoPartKind));

    try std.testing.expectEqual(@as(u32, c.PANTO_PART_LEAF), @backingInt(abi.PantoPartKind.leaf));
    try std.testing.expectEqual(@as(u32, c.PANTO_PART_MULTIPART), @backingInt(abi.PantoPartKind.multipart));
    try std.testing.expectEqual(@as(u32, c.PANTO_PART_MESSAGE), @backingInt(abi.PantoPartKind.message));
}

test "C ABI: panto_header_t matches PantoHeader" {
    try std.testing.expectEqual(@sizeOf(c.panto_header_t), @sizeOf(abi.PantoHeader));
    try std.testing.expectEqual(@alignOf(c.panto_header_t), @alignOf(abi.PantoHeader));
    try std.testing.expectEqual(@offsetOf(c.panto_header_t, "struct_size"), @offsetOf(abi.PantoHeader, "struct_size"));
    try std.testing.expectEqual(@offsetOf(c.panto_header_t, "name"), @offsetOf(abi.PantoHeader, "name"));
    try std.testing.expectEqual(@offsetOf(c.panto_header_t, "raw_value"), @offsetOf(abi.PantoHeader, "raw_value"));
    try std.testing.expectEqual(@offsetOf(c.panto_header_t, "value"), @offsetOf(abi.PantoHeader, "value"));
    try std.testing.expectEqual(@offsetOf(c.panto_header_t, "span"), @offsetOf(abi.PantoHeader, "span"));
    try std.testing.expectEqual(@offsetOf(c.panto_header_t, "is_dirty"), @offsetOf(abi.PantoHeader, "is_dirty"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_header_t, "struct_size")), @sizeOf(@FieldType(abi.PantoHeader, "struct_size")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_header_t, "name")), @sizeOf(@FieldType(abi.PantoHeader, "name")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_header_t, "raw_value")), @sizeOf(@FieldType(abi.PantoHeader, "raw_value")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_header_t, "value")), @sizeOf(@FieldType(abi.PantoHeader, "value")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_header_t, "span")), @sizeOf(@FieldType(abi.PantoHeader, "span")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_header_t, "is_dirty")), @sizeOf(@FieldType(abi.PantoHeader, "is_dirty")));
}

test "C ABI: panto_line_ending_t, write flags, and panto_write_options_t" {
    try std.testing.expectEqual(@sizeOf(c.panto_line_ending_t), @sizeOf(abi.PantoLineEnding));
    try std.testing.expectEqual(@alignOf(c.panto_line_ending_t), @alignOf(abi.PantoLineEnding));
    try std.testing.expectEqual(@as(u32, c.PANTO_EOL_PRESERVE), @backingInt(abi.PantoLineEnding.preserve));
    try std.testing.expectEqual(@as(u32, c.PANTO_EOL_CRLF), @backingInt(abi.PantoLineEnding.crlf));
    try std.testing.expectEqual(@as(u32, c.PANTO_EOL_LF), @backingInt(abi.PantoLineEnding.lf));

    try std.testing.expectEqual(@as(u32, c.PANTO_WRITE_FLAG_LOSSLESS), abi.PantoWriteFlags.lossless);
    try std.testing.expectEqual(@as(u32, c.PANTO_WRITE_FLAG_CANONICALIZE), abi.PantoWriteFlags.canonicalize);
    try std.testing.expectEqual(@as(u32, c.PANTO_WRITE_FLAG_ENSURE_MIME_VERSION), abi.PantoWriteFlags.ensure_mime_version);
    try std.testing.expectEqual(@as(u32, c.PANTO_WRITE_FLAG_REGENERATE_COLLIDING_BOUNDARY), abi.PantoWriteFlags.regenerate_colliding_boundary);

    try std.testing.expectEqual(@sizeOf(c.panto_write_options_t), @sizeOf(abi.PantoWriteOptions));
    try std.testing.expectEqual(@alignOf(c.panto_write_options_t), @alignOf(abi.PantoWriteOptions));
    try std.testing.expectEqual(@offsetOf(c.panto_write_options_t, "struct_size"), @offsetOf(abi.PantoWriteOptions, "struct_size"));
    try std.testing.expectEqual(@offsetOf(c.panto_write_options_t, "flags"), @offsetOf(abi.PantoWriteOptions, "flags"));
    try std.testing.expectEqual(@offsetOf(c.panto_write_options_t, "line_ending"), @offsetOf(abi.PantoWriteOptions, "line_ending"));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_write_options_t, "struct_size")), @sizeOf(@FieldType(abi.PantoWriteOptions, "struct_size")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_write_options_t, "flags")), @sizeOf(@FieldType(abi.PantoWriteOptions, "flags")));
    try std.testing.expectEqual(@sizeOf(@FieldType(c.panto_write_options_t, "line_ending")), @sizeOf(@FieldType(abi.PantoWriteOptions, "line_ending")));
}

test "C ABI: parse mode, diag enums, parse flags, panto_parse_options_t, and panto_diagnostic_t" {
    try std.testing.expectEqual(@sizeOf(c.panto_parse_mode_t), @sizeOf(abi.PantoParseMode));
    try std.testing.expectEqual(@alignOf(c.panto_parse_mode_t), @alignOf(abi.PantoParseMode));
    try std.testing.expectEqual(@as(u32, c.PANTO_PARSE_LENIENT), @backingInt(abi.PantoParseMode.lenient));
    try std.testing.expectEqual(@as(u32, c.PANTO_PARSE_STRICT), @backingInt(abi.PantoParseMode.strict));

    try std.testing.expectEqual(@sizeOf(c.panto_diag_severity_t), @sizeOf(abi.PantoDiagSeverity));
    try std.testing.expectEqual(@alignOf(c.panto_diag_severity_t), @alignOf(abi.PantoDiagSeverity));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_INFO), @backingInt(abi.PantoDiagSeverity.info));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_WARNING), @backingInt(abi.PantoDiagSeverity.warning));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_ERROR), @backingInt(abi.PantoDiagSeverity.err));

    try std.testing.expectEqual(@sizeOf(c.panto_diag_code_t), @sizeOf(abi.PantoDiagCode));
    try std.testing.expectEqual(@alignOf(c.panto_diag_code_t), @alignOf(abi.PantoDiagCode));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_NONE), @backingInt(abi.PantoDiagCode.none));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_MISSING_MIME_VERSION), @backingInt(abi.PantoDiagCode.missing_mime_version));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_MISSING_CLOSING_BOUNDARY), @backingInt(abi.PantoDiagCode.missing_closing_boundary));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_LINE_TOO_LONG), @backingInt(abi.PantoDiagCode.line_too_long));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_BARE_LF), @backingInt(abi.PantoDiagCode.bare_lf));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_BARE_CR), @backingInt(abi.PantoDiagCode.bare_cr));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_ILLEGAL_COMPOSITE_CTE), @backingInt(abi.PantoDiagCode.illegal_composite_cte));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_UNKNOWN_CTE), @backingInt(abi.PantoDiagCode.unknown_cte));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_MALFORMED_HEADER), @backingInt(abi.PantoDiagCode.malformed_header));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_DUPLICATE_CONTENT_ID), @backingInt(abi.PantoDiagCode.duplicate_content_id));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_BOUNDARY_COLLISION), @backingInt(abi.PantoDiagCode.boundary_collision));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_MISSING_RELATED_TYPE), @backingInt(abi.PantoDiagCode.missing_related_type));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_TRUNCATED_PART), @backingInt(abi.PantoDiagCode.truncated_part));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_INVALID_BASE64), @backingInt(abi.PantoDiagCode.invalid_base64));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_INVALID_QUOTED_PRINTABLE), @backingInt(abi.PantoDiagCode.invalid_quoted_printable));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_INVALID_PART_COUNT), @backingInt(abi.PantoDiagCode.invalid_part_count));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_MISSING_SECURITY_PARAM), @backingInt(abi.PantoDiagCode.missing_security_param));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_INVALID_SECURITY_PARAM), @backingInt(abi.PantoDiagCode.invalid_security_param));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_SECURITY_PROTOCOL_MISMATCH), @backingInt(abi.PantoDiagCode.security_protocol_mismatch));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_UNSAFE_SIGNED_CTE), @backingInt(abi.PantoDiagCode.unsafe_signed_cte));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_LEGACY_SMIME_MEDIA_TYPE), @backingInt(abi.PantoDiagCode.legacy_smime_media_type));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_INVALID_SMIME_TYPE), @backingInt(abi.PantoDiagCode.invalid_smime_type));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_UNKNOWN_MICALG), @backingInt(abi.PantoDiagCode.unknown_micalg));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_INVALID_HP_PARAM), @backingInt(abi.PantoDiagCode.invalid_hp_param));
    try std.testing.expectEqual(@as(u32, c.PANTO_DIAG_MALFORMED_HP_OUTER), @backingInt(abi.PantoDiagCode.malformed_hp_outer));

    try std.testing.expectEqual(@as(u32, c.PANTO_PARSE_FLAG_NONE), abi.PantoParseFlags.none);
    try std.testing.expectEqual(@as(u32, c.PANTO_PARSE_FLAG_RECURSIVE_MESSAGE), abi.PantoParseFlags.recursive_message);
    try std.testing.expectEqual(@as(u32, c.PANTO_PARSE_FLAG_ALLOW_BARE_LF), abi.PantoParseFlags.allow_bare_lf);
    try std.testing.expectEqual(@as(u32, c.PANTO_PARSE_FLAG_ALLOW_MISSING_CLOSE_BOUNDARY), abi.PantoParseFlags.allow_missing_close_boundary);

    try std.testing.expectEqual(@sizeOf(c.panto_parse_options_t), @sizeOf(abi.PantoParseOptions));
    try std.testing.expectEqual(@alignOf(c.panto_parse_options_t), @alignOf(abi.PantoParseOptions));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "struct_size"), @offsetOf(abi.PantoParseOptions, "struct_size"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "allocator"), @offsetOf(abi.PantoParseOptions, "allocator"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "mode"), @offsetOf(abi.PantoParseOptions, "mode"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "flags"), @offsetOf(abi.PantoParseOptions, "flags"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "max_depth"), @offsetOf(abi.PantoParseOptions, "max_depth"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "max_parts"), @offsetOf(abi.PantoParseOptions, "max_parts"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "max_headers_per_part"), @offsetOf(abi.PantoParseOptions, "max_headers_per_part"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "max_header_bytes"), @offsetOf(abi.PantoParseOptions, "max_header_bytes"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "max_line_bytes"), @offsetOf(abi.PantoParseOptions, "max_line_bytes"));
    try std.testing.expectEqual(@offsetOf(c.panto_parse_options_t, "max_total_bytes"), @offsetOf(abi.PantoParseOptions, "max_total_bytes"));

    try std.testing.expectEqual(@sizeOf(c.panto_diagnostic_t), @sizeOf(abi.PantoDiagnostic));
    try std.testing.expectEqual(@alignOf(c.panto_diagnostic_t), @alignOf(abi.PantoDiagnostic));
    try std.testing.expectEqual(@offsetOf(c.panto_diagnostic_t, "struct_size"), @offsetOf(abi.PantoDiagnostic, "struct_size"));
    try std.testing.expectEqual(@offsetOf(c.panto_diagnostic_t, "code"), @offsetOf(abi.PantoDiagnostic, "code"));
    try std.testing.expectEqual(@offsetOf(c.panto_diagnostic_t, "severity"), @offsetOf(abi.PantoDiagnostic, "severity"));
    try std.testing.expectEqual(@offsetOf(c.panto_diagnostic_t, "span"), @offsetOf(abi.PantoDiagnostic, "span"));
    try std.testing.expectEqual(@offsetOf(c.panto_diagnostic_t, "message"), @offsetOf(abi.PantoDiagnostic, "message"));
    try std.testing.expectEqual(@offsetOf(c.panto_diagnostic_t, "part"), @offsetOf(abi.PantoDiagnostic, "part"));

    try std.testing.expectEqual(@sizeOf(c.panto_diag_callback_t), @sizeOf(abi.PantoDiagCallback));
    try std.testing.expectEqual(@alignOf(c.panto_diag_callback_t), @alignOf(abi.PantoDiagCallback));
}

test "C ABI: every panto_* function in panto.h resolves to an exported symbol" {
    @setEvalBranchQuota(20_000);
    comptime var fn_count: usize = 0;
    inline for (comptime std.meta.declarations(c)) |decl_name| {
        if (comptime std.mem.startsWith(u8, decl_name, "panto_")) {
            const val = @field(c, decl_name);
            if (@typeInfo(@TypeOf(val)) == .@"fn") {
                const ptr: *const anyopaque = @ptrCast(&val);
                std.mem.doNotOptimizeAway(ptr);
                fn_count += 1;
            }
        }
    }
    try std.testing.expect(fn_count >= 86);
}

test "C ABI: S/MIME and Header Protection enums match layout, values, and conversions" {
    try std.testing.expectEqual(@sizeOf(c.panto_smime_kind_t), @sizeOf(abi.PantoSmimeKind));
    try std.testing.expectEqual(@alignOf(c.panto_smime_kind_t), @alignOf(abi.PantoSmimeKind));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_NONE), @backingInt(abi.PantoSmimeKind.none));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_MULTIPART_SIGNED), @backingInt(abi.PantoSmimeKind.multipart_signed));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_MULTIPART_ENCRYPTED), @backingInt(abi.PantoSmimeKind.multipart_encrypted));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_PKCS7_MIME), @backingInt(abi.PantoSmimeKind.pkcs7_mime));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_PKCS7_SIGNATURE), @backingInt(abi.PantoSmimeKind.pkcs7_signature));
    try std.testing.expect(abi.PantoSmimeKind.toZig(@fromBackingInt(@intCast(999))) == null);
    for ([_]abi.PantoSmimeKind{ .none, .multipart_signed, .multipart_encrypted, .pkcs7_mime, .pkcs7_signature }) |v| {
        try std.testing.expectEqual(v, abi.PantoSmimeKind.fromZig(v.toZig().?));
    }

    try std.testing.expectEqual(@sizeOf(c.panto_smime_type_t), @sizeOf(abi.PantoSmimeType));
    try std.testing.expectEqual(@alignOf(c.panto_smime_type_t), @alignOf(abi.PantoSmimeType));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_TYPE_NONE), @backingInt(abi.PantoSmimeType.none));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_TYPE_ENVELOPED_DATA), @backingInt(abi.PantoSmimeType.enveloped_data));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_TYPE_SIGNED_DATA), @backingInt(abi.PantoSmimeType.signed_data));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_TYPE_CERTS_ONLY), @backingInt(abi.PantoSmimeType.certs_only));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_TYPE_COMPRESSED_DATA), @backingInt(abi.PantoSmimeType.compressed_data));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_TYPE_AUTH_ENVELOPED_DATA), @backingInt(abi.PantoSmimeType.auth_enveloped_data));
    try std.testing.expectEqual(@as(u32, c.PANTO_SMIME_TYPE_UNKNOWN), @backingInt(abi.PantoSmimeType.unknown));
    try std.testing.expect(abi.PantoSmimeType.toZig(@fromBackingInt(@intCast(999))) == null);
    for ([_]abi.PantoSmimeType{ .none, .enveloped_data, .signed_data, .certs_only, .compressed_data, .auth_enveloped_data, .unknown }) |v| {
        try std.testing.expectEqual(v, abi.PantoSmimeType.fromZig(v.toZig().?));
    }

    try std.testing.expectEqual(@sizeOf(c.panto_signed_bytes_mode_t), @sizeOf(abi.PantoSignedBytesMode));
    try std.testing.expectEqual(@alignOf(c.panto_signed_bytes_mode_t), @alignOf(abi.PantoSignedBytesMode));
    try std.testing.expectEqual(@as(u32, c.PANTO_SIGNED_BYTES_WIRE), @backingInt(abi.PantoSignedBytesMode.wire));
    try std.testing.expectEqual(@as(u32, c.PANTO_SIGNED_BYTES_CANONICAL_CRLF), @backingInt(abi.PantoSignedBytesMode.canonical_crlf));
    try std.testing.expect(abi.PantoSignedBytesMode.toZig(@fromBackingInt(@intCast(999))) == null);
    for ([_]abi.PantoSignedBytesMode{ .wire, .canonical_crlf }) |v| {
        try std.testing.expectEqual(v, abi.PantoSignedBytesMode.fromZig(v.toZig().?));
    }

    try std.testing.expectEqual(@sizeOf(c.panto_hp_mode_t), @sizeOf(abi.PantoHpMode));
    try std.testing.expectEqual(@alignOf(c.panto_hp_mode_t), @alignOf(abi.PantoHpMode));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_NONE), @backingInt(abi.PantoHpMode.none));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_CLEAR), @backingInt(abi.PantoHpMode.clear));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_CIPHER), @backingInt(abi.PantoHpMode.cipher));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_LEGACY_RFC8551), @backingInt(abi.PantoHpMode.legacy_rfc8551));
    try std.testing.expect(abi.PantoHpMode.toZig(@fromBackingInt(@intCast(999))) == null);
    for ([_]abi.PantoHpMode{ .none, .clear, .cipher, .legacy_rfc8551 }) |v| {
        try std.testing.expectEqual(v, abi.PantoHpMode.fromZig(v.toZig().?));
    }

    try std.testing.expectEqual(@sizeOf(c.panto_hp_state_t), @sizeOf(abi.PantoHpState));
    try std.testing.expectEqual(@alignOf(c.panto_hp_state_t), @alignOf(abi.PantoHpState));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_STATE_UNPROTECTED), @backingInt(abi.PantoHpState.unprotected));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_STATE_SIGNED_ONLY), @backingInt(abi.PantoHpState.signed_only));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_STATE_ENCRYPTED_ONLY), @backingInt(abi.PantoHpState.encrypted_only));
    try std.testing.expectEqual(@as(u32, c.PANTO_HP_STATE_SIGNED_AND_ENCRYPTED), @backingInt(abi.PantoHpState.signed_and_encrypted));
    try std.testing.expect(abi.PantoHpState.toZig(@fromBackingInt(@intCast(999))) == null);
    for ([_]abi.PantoHpState{ .unprotected, .signed_only, .encrypted_only, .signed_and_encrypted }) |v| {
        try std.testing.expectEqual(v, abi.PantoHpState.fromZig(v.toZig().?));
    }
}

fn expectStructLayout(comptime CType: type, comptime ZigType: type, comptime fields: []const []const u8) !void {
    try std.testing.expectEqual(@sizeOf(CType), @sizeOf(ZigType));
    try std.testing.expectEqual(@alignOf(CType), @alignOf(ZigType));
    inline for (fields) |field| {
        try std.testing.expectEqual(@offsetOf(CType, field), @offsetOf(ZigType, field));
        try std.testing.expectEqual(@sizeOf(@FieldType(CType, field)), @sizeOf(@FieldType(ZigType, field)));
        try std.testing.expectEqual(@alignOf(@FieldType(CType, field)), @alignOf(@FieldType(ZigType, field)));
    }
}

test "C ABI: S/MIME and Header Protection structs match C layout" {
    try expectStructLayout(c.panto_smime_info_t, abi.PantoSmimeInfo, &.{
        "struct_size",
        "kind",
        "smime_type",
        "smime_type_raw",
        "protocol",
        "micalg_raw",
        "filename",
        "is_legacy_media_type",
        "detected_by_filename",
        "signed_part",
        "control_part",
        "payload_part",
    });

    try expectStructLayout(c.panto_signing_prep_options_t, abi.PantoSigningPrepOptions, &.{
        "struct_size",
        "require_7bit",
        "protect_mta_mangling",
    });

    try expectStructLayout(c.panto_wrap_signed_options_t, abi.PantoWrapSignedOptions, &.{
        "struct_size",
        "micalg",
        "protocol",
        "sig_filename",
        "boundary",
    });

    try expectStructLayout(c.panto_wrap_pkcs7_options_t, abi.PantoWrapPkcs7Options, &.{
        "struct_size",
        "smime_type",
        "filename",
    });

    try expectStructLayout(c.panto_wrap_encrypted_options_t, abi.PantoWrapEncryptedOptions, &.{
        "struct_size",
        "protocol",
        "boundary",
    });

    try expectStructLayout(c.panto_hp_info_t, abi.PantoHpInfo, &.{
        "struct_size",
        "mode",
        "protected_headers_part",
        "body_part",
        "has_hp_outer",
    });

    try expectStructLayout(c.panto_hp_header_t, abi.PantoHpHeader, &.{
        "struct_size",
        "name",
        "value",
    });

    try expectStructLayout(c.panto_hp_compose_options_t, abi.PantoHpComposeOptions, &.{
        "struct_size",
        "is_encrypted",
        "orig_headers",
        "orig_header_count",
        "outer_headers",
        "outer_header_count",
        "add_plain_legacy_display",
    });
}
