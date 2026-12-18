//! Core Zig domain types shared across libpanto modules.
//!
//! All enums here are closed Zig enums so internal code and Zig callers get
//! exhaustive `switch` checking. Open `enum(u32)` and `extern struct` C ABI
//! counterparts live in `abi_types.zig` and convert at the `abi.zig` boundary.

pub const CTE = enum {
    auto,
    seven_bit,
    eight_bit,
    binary,
    quoted_printable,
    base64,
    unknown,
};

pub const PartKind = enum {
    leaf,
    multipart,
    message,
};

pub const LineEnding = enum {
    preserve,
    crlf,
    lf,
};

pub const ParseMode = enum {
    lenient,
    strict,
};

pub const DiagSeverity = enum {
    info,
    warning,
    err,
};

pub const DiagCode = enum {
    none,
    missing_mime_version,
    missing_closing_boundary,
    line_too_long,
    bare_lf,
    bare_cr,
    illegal_composite_cte,
    unknown_cte,
    malformed_header,
    duplicate_content_id,
    boundary_collision,
    missing_related_type,
    truncated_part,
    invalid_base64,
    invalid_quoted_printable,
    invalid_part_count,
    missing_security_param,
    invalid_security_param,
    security_protocol_mismatch,
    unsafe_signed_cte,
    legacy_smime_media_type,
    invalid_smime_type,
    unknown_micalg,
    invalid_hp_param,
    malformed_hp_outer,
};

pub const SmimeKind = enum {
    none,
    multipart_signed,
    multipart_encrypted,
    pkcs7_mime,
    pkcs7_signature,
};

pub const SmimeType = enum {
    none,
    enveloped_data,
    signed_data,
    certs_only,
    compressed_data,
    auth_enveloped_data,
    unknown,
};

pub const SignedBytesMode = enum {
    wire,
    canonical_crlf,
};

pub const HpMode = enum {
    none,
    clear,
    cipher,
    legacy_rfc8551,
};

pub const HpState = enum {
    unprotected,
    signed_only,
    encrypted_only,
    signed_and_encrypted,
};

pub const Span = struct {
    offset: usize = 0,
    len: usize = 0,
    valid: bool = false,

    pub const invalid: Span = .{};
};
