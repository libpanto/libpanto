/**
 * @file panto.h
 * @brief Flat C99 ABI for a lossless, RFC-compliant MIME parsing and editing library.
 *
 * Design pillars:
 *  - Flat C99 surface suitable for C, C++, Zig, Rust, Go, Python, Swift, etc.
 *  - Long-term ABI stability: opaque library handles, fixed-width integer
 *    typedefs for all enums, and struct_size versioning on all public structs.
 *  - Thread-compatible: zero mutable global or thread-local state.
 */

#ifndef PANTO_H
#define PANTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "panto_version.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= *
 *  Symbol Visibility & Versioning                                           *
 * ========================================================================= */

#if defined(PANTO_STATIC)
  #define PANTO_API
#elif defined(_WIN32) || defined(__CYGWIN__)
  #if defined(PANTO_BUILDING_SHARED)
    #define PANTO_API __declspec(dllexport)
  #else
    #define PANTO_API __declspec(dllimport)
  #endif
#elif defined(__GNUC__) || defined(__clang__)
  #define PANTO_API __attribute__((visibility("default")))
#else
  #define PANTO_API
#endif

/** Return the compiled library version string (NUL-terminated). */
PANTO_API const char *panto_version(void);

/** Query the compiled library semantic version numbers. Any out-pointer may be NULL. */
PANTO_API void panto_version_numbers(uint32_t *major, uint32_t *minor, uint32_t *patch);

/* ========================================================================= *
 *  Opaque Handles & Fixed-Width Enums                                       *
 * ========================================================================= */

/**
 * Opaque MIME document handle owning the entity tree and its backing arena.
 * Internal allocations (parsed nodes, copied headers, and mutated bodies) are
 * retained in the document arena until panto_doc_destroy(). Long-running
 * services should create and destroy a panto_doc_t per message rather than
 * mutating a single document in an unbounded loop.
 */
typedef struct panto_doc  panto_doc_t;
typedef struct panto_part panto_part_t;

/**
 * Status codes returned by all fallible API calls.
 * Fixed-width uint32_t is used in place of C enums for portable ABI layout.
 */
typedef uint32_t panto_status_t;
enum {
    PANTO_OK                       = 0u,
    PANTO_ERR_INVALID_ARG          = 1u,  /* NULL required arg, bad flags, cross-doc handle */
    PANTO_ERR_ABI_MISMATCH         = 2u,  /* invalid or unsupported struct_size */
    PANTO_ERR_OOM                  = 3u,  /* allocator returned NULL */
    PANTO_ERR_SYNTAX               = 4u,  /* unrecoverable or strict-mode MIME syntax error */
    PANTO_ERR_LIMIT_EXCEEDED       = 5u,  /* exceeded configured parse security limit */
    PANTO_ERR_UNSUPPORTED_ENCODING = 6u,  /* unknown/unsupported Content-Transfer-Encoding */
    PANTO_ERR_INVALID_HEADER       = 7u,  /* illegal header name/value characters (RFC 5322) */
    PANTO_ERR_INVALID_STATE        = 8u,  /* invalid tree op (cycle, attached destroy, wrong kind) */
    PANTO_ERR_NOT_FOUND            = 9u,  /* requested header or entity not found */
    PANTO_ERR_OUT_OF_RANGE         = 10u, /* index exceeds count */
    PANTO_ERR_BOUNDARY_COLLISION   = 11u, /* boundary occurs in body and auto-regen disabled/failed */
    PANTO_ERR_ENCODING_VIOLATION   = 12u, /* e.g., 7bit >0x7F/NUL/>998 line, or base64 on multipart */
    PANTO_ERR_IO                   = 13u  /* writer callback returned an error */
};

/**
 * Structural kind of a MIME entity node.
 */
typedef uint32_t panto_part_kind_t;
enum {
    PANTO_PART_LEAF      = 0u, /* single body with Content-Transfer-Encoding */
    PANTO_PART_MULTIPART = 1u, /* multipart container with 0..N ordered children */
    PANTO_PART_MESSAGE   = 2u  /* message/rfc822 or message/global with 0..1 child entity */
};

/**
 * Content-Transfer-Encoding (RFC 2045 Section 6).
 */
typedef uint32_t panto_cte_t;
enum {
    PANTO_CTE_AUTO             = 0u, /* auto-select among 7bit, quoted-printable, or base64 */
    PANTO_CTE_7BIT             = 1u,
    PANTO_CTE_8BIT             = 2u,
    PANTO_CTE_BINARY           = 3u,
    PANTO_CTE_QUOTED_PRINTABLE = 4u,
    PANTO_CTE_BASE64           = 5u,
    PANTO_CTE_UNKNOWN          = 6u  /* non-standard/x-token CTE preserved losslessly */
};

/**
 * Line-ending policy when serializing dirty or canonicalized sections.
 */
typedef uint32_t panto_line_ending_t;
enum {
    PANTO_EOL_PRESERVE = 0u, /* preserve original on clean spans; emit CRLF on dirty spans */
    PANTO_EOL_CRLF     = 1u, /* canonical RFC 5322 CRLF ("\r\n") */
    PANTO_EOL_LF       = 2u  /* Unix LF ("\n") */
};

/**
 * Parse strictness mode for handling malformed/untrusted input.
 */
typedef uint32_t panto_parse_mode_t;
enum {
    PANTO_PARSE_LENIENT = 0u, /* recover when possible and record panto_diagnostic_t entries */
    PANTO_PARSE_STRICT  = 1u  /* fail with PANTO_ERR_SYNTAX on RFC violations */
};

/**
 * Severity level for parse and validation diagnostics.
 */
typedef uint32_t panto_diag_severity_t;
enum {
    PANTO_DIAG_INFO    = 0u,
    PANTO_DIAG_WARNING = 1u,
    PANTO_DIAG_ERROR   = 2u
};

/**
 * Diagnostic codes emitted during parsing (lenient mode) or validation.
 */
typedef uint32_t panto_diag_code_t;
enum {
    PANTO_DIAG_NONE                     = 0u,
    PANTO_DIAG_MISSING_MIME_VERSION     = 1u,
    PANTO_DIAG_MISSING_CLOSING_BOUNDARY = 2u,
    PANTO_DIAG_LINE_TOO_LONG            = 3u, /* > 998 octets */
    PANTO_DIAG_BARE_LF                  = 4u,
    PANTO_DIAG_BARE_CR                  = 5u,
    PANTO_DIAG_ILLEGAL_COMPOSITE_CTE    = 6u, /* base64/QP on multipart or message composite type */
    PANTO_DIAG_UNKNOWN_CTE              = 7u,
    PANTO_DIAG_MALFORMED_HEADER         = 8u,
    PANTO_DIAG_DUPLICATE_CONTENT_ID     = 9u,
    PANTO_DIAG_BOUNDARY_COLLISION       = 10u,
    PANTO_DIAG_MISSING_RELATED_TYPE     = 11u, /* RFC 2387 multipart/related missing type= */
    PANTO_DIAG_TRUNCATED_PART           = 12u,
    PANTO_DIAG_INVALID_BASE64           = 13u,
    PANTO_DIAG_INVALID_QUOTED_PRINTABLE = 14u,
    PANTO_DIAG_INVALID_PART_COUNT       = 15u, /* RFC 1847 multipart/signed or multipart/encrypted != 2 parts */
    PANTO_DIAG_MISSING_SECURITY_PARAM   = 16u, /* RFC 1847 missing required protocol/micalg parameter */
    PANTO_DIAG_INVALID_SECURITY_PARAM   = 17u, /* RFC 1847 invalid protocol/micalg parameter syntax or value */
    PANTO_DIAG_SECURITY_PROTOCOL_MISMATCH = 18u, /* RFC 1847 control/payload part Content-Type mismatch */
    PANTO_DIAG_UNSAFE_SIGNED_CTE        = 19u, /* RFC 1847 / RFC 8551 8bit or binary CTE inside multipart/signed */
    PANTO_DIAG_LEGACY_SMIME_MEDIA_TYPE  = 20u, /* RFC 8551 legacy application/x-pkcs7-* media type */
    PANTO_DIAG_INVALID_SMIME_TYPE       = 21u, /* RFC 8551 / RFC 7114 unrecognized smime-type parameter value */
    PANTO_DIAG_UNKNOWN_MICALG           = 22u, /* RFC 8551 historical or unrecognized S/MIME micalg token */
    PANTO_DIAG_INVALID_HP_PARAM         = 23u, /* RFC 9788 invalid hp or hp-legacy-display parameter */
    PANTO_DIAG_MALFORMED_HP_OUTER       = 24u  /* RFC 9788 malformed or misplaced HP-Outer header field */
};

/**
 * Classification of an S/MIME or RFC 1847 MIME entity.
 */
typedef uint32_t panto_smime_kind_t;
enum {
    PANTO_SMIME_NONE                = 0u,
    PANTO_SMIME_MULTIPART_SIGNED    = 1u,
    PANTO_SMIME_MULTIPART_ENCRYPTED = 2u,
    PANTO_SMIME_PKCS7_MIME          = 3u,
    PANTO_SMIME_PKCS7_SIGNATURE     = 4u
};

/**
 * RFC 8551 / RFC 7114 smime-type parameter values for application/pkcs7-mime.
 */
typedef uint32_t panto_smime_type_t;
enum {
    PANTO_SMIME_TYPE_NONE                = 0u,
    PANTO_SMIME_TYPE_ENVELOPED_DATA      = 1u,
    PANTO_SMIME_TYPE_SIGNED_DATA         = 2u,
    PANTO_SMIME_TYPE_CERTS_ONLY          = 3u,
    PANTO_SMIME_TYPE_COMPRESSED_DATA     = 4u,
    PANTO_SMIME_TYPE_AUTH_ENVELOPED_DATA = 5u,
    PANTO_SMIME_TYPE_UNKNOWN             = 6u
};

/**
 * Byte-extraction mode for multipart/signed Child 0 verification input.
 */
typedef uint32_t panto_signed_bytes_mode_t;
enum {
    PANTO_SIGNED_BYTES_WIRE           = 0u, /* exact wire bytes (zero-copy raw span when clean) */
    PANTO_SIGNED_BYTES_CANONICAL_CRLF = 1u  /* CRLF-normalized headers and text entities */
};

/**
 * RFC 9788 Header Protection mode identified on a cryptographic payload.
 */
typedef uint32_t panto_hp_mode_t;
enum {
    PANTO_HP_NONE           = 0u,
    PANTO_HP_CLEAR          = 1u, /* hp="clear" */
    PANTO_HP_CIPHER         = 2u, /* hp="cipher" */
    PANTO_HP_LEGACY_RFC8551 = 3u  /* RFC 9788 Section 4.10.1 wrapped message/rfc822 fallback */
};

/**
 * Effective RFC 9788 Section 4.3 protection state for a single header field.
 */
typedef uint32_t panto_hp_state_t;
enum {
    PANTO_HP_STATE_UNPROTECTED          = 0u,
    PANTO_HP_STATE_SIGNED_ONLY          = 1u,
    PANTO_HP_STATE_ENCRYPTED_ONLY       = 2u,
    PANTO_HP_STATE_SIGNED_AND_ENCRYPTED = 3u
};

/**
 * Parse option flags (bitmask).
 */
enum {
    PANTO_PARSE_FLAG_NONE                         = 0u,
    /** Parse message/rfc822 and message/global bodies recursively as PANTO_PART_MESSAGE. */
    PANTO_PARSE_FLAG_RECURSIVE_MESSAGE            = 1u << 0,
    /** Accept bare LF line endings without failing even in PANTO_PARSE_STRICT mode. */
    PANTO_PARSE_FLAG_ALLOW_BARE_LF                = 1u << 1,
    /** Accept truncated multipart without a closing "--boundary--" in strict mode. */
    PANTO_PARSE_FLAG_ALLOW_MISSING_CLOSE_BOUNDARY = 1u << 2
};

/**
 * Write option flags (bitmask).
 */
enum {
    /** Default: emit clean subtrees, headers, and encoded bodies verbatim. */
    PANTO_WRITE_FLAG_LOSSLESS                      = 0u,
    /** Ignore cached raw spans and re-serialize every header and part cleanly. */
    PANTO_WRITE_FLAG_CANONICALIZE                  = 1u << 0,
    /** Insert "MIME-Version: 1.0" on the root entity if absent when writing. */
    PANTO_WRITE_FLAG_ENSURE_MIME_VERSION           = 1u << 1,
    /** Auto-regenerate a multipart boundary if a dirty child body collides with it. */
    PANTO_WRITE_FLAG_REGENERATE_COLLIDING_BOUNDARY = 1u << 2
};

/* ========================================================================= *
 *  Fundamental Value Types                                                  *
 * ========================================================================= */


/**
 * Borrowed, non-owning byte slice. Not guaranteed to be NUL-terminated.
 * Safe for arbitrary binary payloads and embedded NUL bytes.
 * When len == 0, ptr may be NULL.
 */
typedef struct {
    const uint8_t *ptr;
    size_t         len;
} panto_slice_t;

/**
 * Owned heap byte buffer returned by library functions.
 * Must be freed with panto_bytes_free() using the same allocator (or NULL).
 */
typedef struct {
    uint8_t *ptr;
    size_t   len;
} panto_bytes_t;

/**
 * Byte range [offset, offset + len) inside an original parsed source buffer.
 * If valid == false, the node/header/body was created synthetically or modified
 * and no longer maps 1:1 to a contiguous source span.
 */
typedef struct {
    size_t offset;
    size_t len;
    bool   valid;
} panto_span_t;

/**
 * Caller-allocated error detail struct.
 * Always optional (callers may pass NULL to any function taking panto_error_t*).
 * When passing a non-NULL pointer, callers must initialize it with
 * panto_error_init() (or set struct_size = sizeof(panto_error_t)), otherwise
 * the call returns PANTO_ERR_ABI_MISMATCH.
 * Because message is stored inline, no free/cleanup call is required.
 */
typedef struct {
    uint32_t       struct_size; /* must be sizeof(panto_error_t) */
    panto_status_t code;
    size_t         byte_offset; /* SIZE_MAX when not applicable */
    uint32_t       line;        /* 1-based line number, 0 when not applicable */
    uint32_t       column;      /* 1-based byte column, 0 when not applicable */
    char           message[256];/* NUL-terminated UTF-8 diagnostic text */
} panto_error_t;

/**
 * Optional custom allocator vtable.
 * Pass NULL wherever a const panto_allocator_t* is accepted to use the library's
 * built-in default allocator.
 * The vtable struct is copied by value (stack-local structs are safe), but `ctx`
 * must outlive the panto_doc_t or any allocations made through it.
 * Semantics match standard C malloc / realloc / free:
 *  - alloc(ctx, size) is required and returns NULL on failure.
 *  - realloc(ctx, ptr, new_size) is optional (may be NULL; currently unused).
 *  - free(ctx, ptr) is required and must ignore ptr == NULL.
 */
typedef struct {
    uint32_t struct_size; /* must be sizeof(panto_allocator_t) */
    void    *ctx;
    void *(*alloc)(void *ctx, size_t size);
    void *(*realloc)(void *ctx, void *ptr, size_t new_size);
    void  (*free)(void *ctx, void *ptr);
} panto_allocator_t;

/**
 * Streaming write sink callback vtable.
 * Implementations must consume all `len` bytes or return a non-PANTO_OK status.
 */
typedef struct {
    uint32_t struct_size; /* must be sizeof(panto_writer_t) */
    void    *ctx;
    panto_status_t (*write)(void *ctx, const uint8_t *data, size_t len);
} panto_writer_t;

/**
 * View of a single MIME header field (preserves original order, casing, and folding).
 */
typedef struct {
    uint32_t      struct_size; /* must be sizeof(panto_header_t) */
    panto_slice_t name;        /* original field-name casing (e.g. "Content-Type") */
    panto_slice_t raw_value;   /* original field-body bytes, including folding CRLF+WSP */
    panto_slice_t value;       /* unfolded field-body (RFC 5322 unfolding applied) */
    panto_span_t  span;        /* source byte span of entire header line(s), if clean */
    bool          is_dirty;    /* true if added or modified since parse */
} panto_header_t;

/**
 * Configuration and security/DoS limits for parsing untrusted MIME input.
 * Initialize with panto_parse_options_init() before overriding fields.
 * A limit field set to 0 means "use library default".
 */
typedef struct {
    uint32_t                 struct_size;          /* must be sizeof(panto_parse_options_t) */
    const panto_allocator_t *allocator;            /* NULL = default allocator */
    panto_parse_mode_t       mode;                 /* default: PANTO_PARSE_LENIENT */
    uint32_t                 flags;                /* bitmask of PANTO_PARSE_FLAG_* */
    uint32_t                 max_depth;            /* default: 64 */
    uint32_t                 max_parts;            /* default: 10000 */
    uint32_t                 max_headers_per_part; /* default: 1000 */
    size_t                   max_header_bytes;     /* default: 1 MiB per entity header block */
    size_t                   max_line_bytes;       /* default: 64 KiB (lenient) / 998 (strict) */
    size_t                   max_total_bytes;      /* default: 256 MiB */
} panto_parse_options_t;

/**
 * Configuration for serializing a document or subtree.
 * Initialize with panto_write_options_init() before overriding fields.
 */
typedef struct {
    uint32_t            struct_size; /* must be sizeof(panto_write_options_t) */
    uint32_t            flags;       /* bitmask of PANTO_WRITE_FLAG_* */
    panto_line_ending_t line_ending; /* default: PANTO_EOL_PRESERVE */
} panto_write_options_t;

/**
 * Non-fatal diagnostic entry produced by lenient parsing or validation.
 */
typedef struct {
    uint32_t              struct_size; /* must be sizeof(panto_diagnostic_t) */
    panto_diag_code_t     code;
    panto_diag_severity_t severity;
    panto_span_t          span;        /* source span if known */
    panto_slice_t         message;     /* borrowed UTF-8 description */
    const panto_part_t   *part;        /* affected entity, or NULL if document-level */
} panto_diagnostic_t;

/**
 * Callback invoked by panto_doc_validate() for each diagnostic found.
 * `diag` is stack-allocated for the duration of the callback; copy any fields
 * needed after returning.
 * Return false to stop validation early, true to continue.
 */
typedef bool (*panto_diag_callback_t)(void *ctx, const panto_diagnostic_t *diag);

/* ------------------------------------------------------------------------- *
 *  S/MIME & RFC 9788 Header Protection Structs                              *
 * ------------------------------------------------------------------------- */

/**
 * Result of S/MIME entity classification and metadata inspection.
 * Initialize with panto_smime_info_init() before passing to
 * panto_smime_inspect_part(). All slices and part pointers are borrowed from
 * the document and remain valid until the entity is mutated or destroyed.
 */
typedef struct {
    uint32_t           struct_size;          /* must be sizeof(panto_smime_info_t) */
    panto_smime_kind_t kind;
    panto_smime_type_t smime_type;
    panto_slice_t      smime_type_raw;
    panto_slice_t      protocol;
    panto_slice_t      micalg_raw;
    panto_slice_t      filename;
    bool               is_legacy_media_type;
    bool               detected_by_filename;
    const panto_part_t *signed_part;
    const panto_part_t *control_part;
    const panto_part_t *payload_part;
} panto_smime_info_t;

/**
 * Options for preparing a MIME subtree prior to S/MIME signing or encryption.
 * Initialize with panto_signing_prep_options_init() before overriding fields.
 */
typedef struct {
    uint32_t struct_size;          /* must be sizeof(panto_signing_prep_options_t) */
    bool     require_7bit;         /* default: true */
    bool     protect_mta_mangling; /* default: true */
} panto_signing_prep_options_t;

/**
 * Options for wrapping a detached signed entity and CMS signature into
 * multipart/signed (RFC 1847 / RFC 8551).
 * Initialize with panto_wrap_signed_options_init() before overriding fields.
 */
typedef struct {
    uint32_t      struct_size;  /* must be sizeof(panto_wrap_signed_options_t) */
    panto_slice_t micalg;       /* required, e.g. "sha-256" */
    panto_slice_t protocol;     /* default: "application/pkcs7-signature" */
    panto_slice_t sig_filename; /* default: "smime.p7s" */
    panto_slice_t boundary;     /* optional explicit boundary */
} panto_wrap_signed_options_t;

/**
 * Options for wrapping CMS DER bytes into application/pkcs7-mime.
 * Initialize with panto_wrap_pkcs7_options_init() before overriding fields.
 */
typedef struct {
    uint32_t           struct_size; /* must be sizeof(panto_wrap_pkcs7_options_t) */
    panto_smime_type_t smime_type;  /* default: PANTO_SMIME_TYPE_NONE */
    panto_slice_t      filename;    /* optional; empty picks standard .p7m/.p7c/.p7z */
} panto_wrap_pkcs7_options_t;

/**
 * Options for wrapping a control part and ciphertext into multipart/encrypted.
 * Initialize with panto_wrap_encrypted_options_init() before overriding fields.
 */
typedef struct {
    uint32_t      struct_size; /* must be sizeof(panto_wrap_encrypted_options_t) */
    panto_slice_t protocol;    /* required control media type */
    panto_slice_t boundary;    /* optional explicit boundary */
} panto_wrap_encrypted_options_t;

/**
 * Result of RFC 9788 Header Protection payload inspection.
 * Initialize with panto_hp_info_init() before passing to
 * panto_hp_inspect_payload().
 */
typedef struct {
    uint32_t            struct_size;            /* must be sizeof(panto_hp_info_t) */
    panto_hp_mode_t     mode;
    const panto_part_t *protected_headers_part;
    const panto_part_t *body_part;
    bool                has_hp_outer;
} panto_hp_info_t;

/**
 * Header name/value pair used for RFC 9788 HP-Outer parsing and composition.
 * Callers constructing entries must set struct_size = sizeof(panto_hp_header_t).
 */
typedef struct {
    uint32_t      struct_size; /* must be sizeof(panto_hp_header_t) */
    panto_slice_t name;
    panto_slice_t value;
} panto_hp_header_t;

/**
 * Options for composing an RFC 9788 Cryptographic Payload in place.
 * Initialize with panto_hp_compose_options_init() before overriding fields.
 */
typedef struct {
    uint32_t                 struct_size;              /* must be sizeof(panto_hp_compose_options_t) */
    bool                     is_encrypted;
    const panto_hp_header_t *orig_headers;
    size_t                   orig_header_count;
    const panto_hp_header_t *outer_headers;
    size_t                   outer_header_count;
    bool                     add_plain_legacy_display;
} panto_hp_compose_options_t;

/* ========================================================================= *
 *  Initialization & Utility Helpers                                         *
 * ========================================================================= */

/** Initialize a panto_error_t struct with valid struct_size and empty state. */
PANTO_API void panto_error_init(panto_error_t *err);

/** Return a static, NUL-terminated English name/summary for a panto_status_t. */
PANTO_API const char *panto_status_string(panto_status_t code);

/** Populate panto_parse_options_t with safe defaults for untrusted inputs. */
PANTO_API void panto_parse_options_init(panto_parse_options_t *opts);

/** Populate panto_write_options_t with lossless defaults. */
PANTO_API void panto_write_options_init(panto_write_options_t *opts);

/** Initialize a panto_smime_info_t struct with valid struct_size and empty fields. */
PANTO_API void panto_smime_info_init(panto_smime_info_t *info);

/** Populate panto_signing_prep_options_t with RFC 8551 safe defaults. */
PANTO_API void panto_signing_prep_options_init(panto_signing_prep_options_t *opts);

/** Populate panto_wrap_signed_options_t with RFC 8551 PKCS#7 signature defaults. */
PANTO_API void panto_wrap_signed_options_init(panto_wrap_signed_options_t *opts);

/** Populate panto_wrap_pkcs7_options_t with empty defaults (PANTO_SMIME_TYPE_NONE). */
PANTO_API void panto_wrap_pkcs7_options_init(panto_wrap_pkcs7_options_t *opts);

/** Populate panto_wrap_encrypted_options_t with empty defaults. */
PANTO_API void panto_wrap_encrypted_options_init(panto_wrap_encrypted_options_t *opts);

/** Initialize a panto_hp_info_t struct with valid struct_size and empty fields. */
PANTO_API void panto_hp_info_init(panto_hp_info_t *info);

/** Initialize a panto_hp_compose_options_t struct with valid struct_size and empty fields. */
PANTO_API void panto_hp_compose_options_init(panto_hp_compose_options_t *opts);

/**
 * Free a panto_bytes_t returned by the library.
 * Must pass the same allocator that produced `bytes` (or NULL for default).
 * Safe to call with bytes.ptr == NULL.
 */
PANTO_API void panto_bytes_free(const panto_allocator_t *allocator, panto_bytes_t bytes);

/* ========================================================================= *
 *  Document Lifecycle & Parsing                                             *
 * ========================================================================= */

/**
 * Create a new empty MIME document whose root entity has the requested kind.
 * `allocator` may be NULL to use the default allocator.
 */
PANTO_API panto_status_t panto_doc_new(const panto_allocator_t *allocator,
                                       panto_part_kind_t root_kind,
                                       panto_doc_t **out_doc,
                                       panto_error_t *err);

/**
 * Parse a MIME message from an in-memory byte slice, copying the input into
 * document-owned storage so the caller may free `input` immediately after return.
 * `opts` may be NULL to use default parse options.
 */
PANTO_API panto_status_t panto_parse_bytes(panto_slice_t input,
                                           const panto_parse_options_t *opts,
                                           panto_doc_t **out_doc,
                                           panto_error_t *err);

/**
 * Zero-copy variant of panto_parse_bytes().
 * The backing memory of `input` MUST remain valid and immutable for the entire
 * lifetime of `*out_doc` (until panto_doc_destroy() is called).
 * Ideal for mmap'd files or caller-pinned buffers.
 */
PANTO_API panto_status_t panto_parse_bytes_borrowed(panto_slice_t input,
                                                    const panto_parse_options_t *opts,
                                                    panto_doc_t **out_doc,
                                                    panto_error_t *err);

/**
 * Destroy a document and free all resources owned by it, including all
 * attached and detached panto_part_t handles. Safe to call with doc == NULL.
 */
PANTO_API void panto_doc_destroy(panto_doc_t *doc);

/**
 * Return the original backing source buffer for a parsed document, or {NULL, 0}
 * for documents created via panto_doc_new().
 * Offsets in panto_span_t index directly into this slice.
 */
PANTO_API panto_slice_t panto_doc_source_bytes(const panto_doc_t *doc);

/** Return the mutable root entity of `doc`. Never NULL for a valid doc. */
PANTO_API panto_part_t *panto_doc_root(panto_doc_t *doc);

/** Return the read-only root entity of `doc`. Never NULL for a valid doc. */
PANTO_API const panto_part_t *panto_doc_root_const(const panto_doc_t *doc);

/**
 * Replace the root entity of `doc` with `new_root` (which must be a detached
 * part belonging to `doc`).
 *  - If `out_old_root` is non-NULL, the previous root is detached and returned
 *    via `*out_old_root` (useful for wrapping a leaf message into a multipart).
 *  - If `out_old_root` is NULL, the previous root (and its subtree) is
 *    immediately destroyed and invalidated.
 */
PANTO_API panto_status_t panto_doc_set_root(panto_doc_t *doc,
                                            panto_part_t *new_root,
                                            panto_part_t **out_old_root,
                                            panto_error_t *err);

/* ========================================================================= *
 *  Diagnostics                                                              *
 * ========================================================================= */

/** Return the number of non-fatal diagnostics recorded during parsing. */
PANTO_API size_t panto_doc_parse_diagnostic_count(const panto_doc_t *doc);

/**
 * Read the parse diagnostic at index `idx`.
 * Caller must set `out->struct_size = sizeof(panto_diagnostic_t)`.
 * `out->part` is set to NULL if the affected part was later removed/destroyed.
 */
PANTO_API panto_status_t panto_doc_parse_diagnostic_at(const panto_doc_t *doc,
                                                       size_t idx,
                                                       panto_diagnostic_t *out);

/**
 * Validate the current state of `doc` against MIME RFC rules without mutating
 * `doc` (safe for concurrent reads).
 * Invokes `cb(ctx, &diag)` for each issue discovered. `cb` may be NULL if the
 * caller only wants the return status (PANTO_OK if no ERROR-severity issues,
 * otherwise the first error status).
 */
PANTO_API panto_status_t panto_doc_validate(const panto_doc_t *doc,
                                            panto_diag_callback_t cb,
                                            void *ctx,
                                            panto_error_t *err);

/* ========================================================================= *
 *  Entity Tree Inspection & Mutation                                        *
 * ========================================================================= */

PANTO_API panto_part_kind_t   panto_part_kind(const panto_part_t *part);
PANTO_API panto_doc_t        *panto_part_doc(panto_part_t *part);
PANTO_API const panto_doc_t  *panto_part_doc_const(const panto_part_t *part);
PANTO_API panto_part_t       *panto_part_parent(panto_part_t *part);
PANTO_API const panto_part_t *panto_part_parent_const(const panto_part_t *part);

/** True if `part` is neither the document root nor attached to any parent. */
PANTO_API bool panto_part_is_detached(const panto_part_t *part);

/** True if this part (or any descendant) has been modified since parse. */
PANTO_API bool panto_part_is_dirty(const panto_part_t *part);

/** Source byte spans into the original source buffer when valid == true. */
PANTO_API panto_span_t panto_part_raw_span(const panto_part_t *part);
PANTO_API panto_span_t panto_part_header_span(const panto_part_t *part);
PANTO_API panto_span_t panto_part_body_span(const panto_part_t *part);

/**
 * Child access (uniform across entity kinds):
 *  - PANTO_PART_LEAF:      always 0 children.
 *  - PANTO_PART_MULTIPART: 0..N ordered child parts.
 *  - PANTO_PART_MESSAGE:   0..1 child representing the encapsulated inner message.
 */
PANTO_API size_t              panto_part_child_count(const panto_part_t *part);
PANTO_API panto_part_t       *panto_part_child_at(panto_part_t *part, size_t idx);
PANTO_API const panto_part_t *panto_part_child_at_const(const panto_part_t *part, size_t idx);

/**
 * Allocate a new detached entity owned by `doc`.
 * Insert it via panto_part_insert_child() or panto_doc_set_root(), or
 * invalidate it early with panto_part_destroy().
 */
PANTO_API panto_status_t panto_part_new(panto_doc_t *doc,
                                        panto_part_kind_t kind,
                                        panto_part_t **out_part,
                                        panto_error_t *err);

/**
 * Explicitly destroy a detached entity (and its subtree).
 * Fails with PANTO_ERR_INVALID_STATE if `detached_part` is the root or still
 * attached to a parent. After PANTO_OK, the handle is immediately invalid.
 */
PANTO_API panto_status_t panto_part_destroy(panto_part_t *detached_part,
                                            panto_error_t *err);

/**
 * Insert `detached_child` into `parent` at position `idx` (0..child_count).
 * Requirements:
 *  - `parent` must be PANTO_PART_MULTIPART, or PANTO_PART_MESSAGE with 0 children.
 *  - `detached_child` must belong to the same `panto_doc_t` and be detached.
 *  - Must not create a cycle.
 */
PANTO_API panto_status_t panto_part_insert_child(panto_part_t *parent,
                                                 size_t idx,
                                                 panto_part_t *detached_child,
                                                 panto_error_t *err);

/**
 * Remove and immediately destroy the child at `idx` (and its subtree).
 * Any pointers previously obtained to the removed child become invalid.
 */
PANTO_API panto_status_t panto_part_remove_child(panto_part_t *parent,
                                                 size_t idx,
                                                 panto_error_t *err);

/**
 * Unlink the child at `idx` without destroying it, returning the now-detached
 * handle in `*out_detached` for reparenting, undo stacks, or later
 * panto_part_destroy().
 */
PANTO_API panto_status_t panto_part_detach_child(panto_part_t *parent,
                                                 size_t idx,
                                                 panto_part_t **out_detached,
                                                 panto_error_t *err);

/** Reorder a child within the same PANTO_PART_MULTIPART parent. */
PANTO_API panto_status_t panto_part_move_child(panto_part_t *parent,
                                               size_t from_idx,
                                               size_t to_idx,
                                               panto_error_t *err);

/* ========================================================================= *
 *  Headers (Lossless Order, Casing & Folding)                               *
 * ========================================================================= */

/** Return the number of header fields on `part`. */
PANTO_API size_t panto_part_header_count(const panto_part_t *part);

/**
 * Read the header at index `idx`.
 * Caller must set `out->struct_size = sizeof(panto_header_t)`.
 */
PANTO_API panto_status_t panto_part_header_at(const panto_part_t *part,
                                              size_t idx,
                                              panto_header_t *out);

/**
 * Find the first header at index >= `start_idx` whose name matches `name_ci`
 * using ASCII case-insensitive comparison.
 * Returns PANTO_OK and writes `*out_idx`, or PANTO_ERR_NOT_FOUND.
 * To iterate repeatable headers (e.g. "Received"), call again with found_idx + 1.
 */
PANTO_API panto_status_t panto_part_header_find(const panto_part_t *part,
                                                panto_slice_t name_ci,
                                                size_t start_idx,
                                                size_t *out_idx);

/**
 * Append a new header field. Validates RFC 5322 field-name (ftext) and rejects
 * NUL or bare CR/LF header injection in `value`.
 */
PANTO_API panto_status_t panto_part_header_add(panto_part_t *part,
                                               panto_slice_t name,
                                               panto_slice_t value,
                                               panto_error_t *err);

/** Insert a header field at exact position `idx` (0..header_count). */
PANTO_API panto_status_t panto_part_header_insert(panto_part_t *part,
                                                  size_t idx,
                                                  panto_slice_t name,
                                                  panto_slice_t value,
                                                  panto_error_t *err);

/**
 * Set a single-valued header: replaces the first ASCII case-insensitive match
 * in place (preserving its position and updating its value) and removes any
 * subsequent duplicate occurrences. Appends if no match exists.
 */
PANTO_API panto_status_t panto_part_header_set(panto_part_t *part,
                                               panto_slice_t name,
                                               panto_slice_t value,
                                               panto_error_t *err);

/** Replace the value of the specific header at `idx`, preserving name & position. */
PANTO_API panto_status_t panto_part_header_set_at(panto_part_t *part,
                                                  size_t idx,
                                                  panto_slice_t value,
                                                  panto_error_t *err);

/** Remove the header at exact index `idx`. */
PANTO_API panto_status_t panto_part_header_remove_at(panto_part_t *part,
                                                     size_t idx,
                                                     panto_error_t *err);

/** Remove all headers matching `name_ci` (ASCII case-insensitive). */
PANTO_API panto_status_t panto_part_header_remove_all(panto_part_t *part,
                                                      panto_slice_t name_ci,
                                                      panto_error_t *err);

/* ========================================================================= *
 *  Multipart Framing Metadata (PANTO_PART_MULTIPART)                        *
 * ========================================================================= */

/** Borrowed boundary string (without leading "--"), or {NULL, 0} if unset/non-multipart. */
PANTO_API panto_slice_t panto_part_boundary(const panto_part_t *part);

/**
 * Set an explicit boundary on a PANTO_PART_MULTIPART entity (1..70 RFC 2046 chars).
 * Passing an empty slice clears the explicit boundary so a collision-free one
 * is auto-generated at write time. Updates Content-Type's boundary parameter
 * on write.
 */
PANTO_API panto_status_t panto_part_set_boundary(panto_part_t *part,
                                                 panto_slice_t boundary,
                                                 panto_error_t *err);

/** Borrowed multipart preamble (bytes before first "--boundary"). */
PANTO_API panto_slice_t panto_part_preamble(const panto_part_t *part);

/** Set multipart preamble bytes (copied into doc storage). */
PANTO_API panto_status_t panto_part_set_preamble(panto_part_t *part,
                                                 panto_slice_t preamble,
                                                 panto_error_t *err);

/** Borrowed multipart epilogue (bytes after closing "--boundary--"). */
PANTO_API panto_slice_t panto_part_epilogue(const panto_part_t *part);

/** Set multipart epilogue bytes (copied into doc storage). */
PANTO_API panto_status_t panto_part_set_epilogue(panto_part_t *part,
                                                 panto_slice_t epilogue,
                                                 panto_error_t *err);

/* ========================================================================= *
 *  Leaf Body Access & Content-Transfer-Encoding                             *
 * ========================================================================= */

/**
 * Return the effective Content-Transfer-Encoding of `part`.
 * Defaults to PANTO_CTE_7BIT if no Content-Transfer-Encoding header is present
 * (per RFC 2045 Section 6.1), or PANTO_CTE_UNKNOWN for non-standard values.
 */
PANTO_API panto_cte_t panto_part_cte(const panto_part_t *part);

/** Return the raw Content-Transfer-Encoding header value slice, or {NULL, 0}. */
PANTO_API panto_slice_t panto_part_cte_raw(const panto_part_t *part);

/**
 * Return a borrowed view of the raw transfer-encoded body bytes if currently
 * resident in memory (always true for parsed leaf parts and parts set via
 * panto_part_set_body_raw()). Returns {NULL, 0} for non-leaf parts or leaf parts
 * holding unencoded dirty bytes pending serialization.
 */
PANTO_API panto_slice_t panto_part_body_raw(const panto_part_t *part);

/**
 * Decode a leaf part's body (undoing Content-Transfer-Encoding only; no charset
 * transcoding) and stream the raw payload octets to `writer`.
 * Works uniformly whether the part was parsed raw or set via set_body_decoded().
 * For PANTO_CTE_UNKNOWN, returns PANTO_ERR_UNSUPPORTED_ENCODING (callers may read
 * the untouched bytes via panto_part_body_raw()).
 */
PANTO_API panto_status_t panto_part_decode_body_to_writer(const panto_part_t *part,
                                                          panto_writer_t writer,
                                                          panto_error_t *err);

/**
 * Convenience wrapper around panto_part_decode_body_to_writer() that allocates
 * and returns a caller-owned buffer. Free with panto_bytes_free().
 */
PANTO_API panto_status_t panto_part_decode_body_to_bytes(const panto_part_t *part,
                                                         const panto_allocator_t *allocator,
                                                         panto_bytes_t *out_bytes,
                                                         panto_error_t *err);

/**
 * Replace a PANTO_PART_LEAF entity's payload with raw unencoded bytes.
 * Bytes are copied into document storage and encoded according to `target_cte`
 * (or RFC-compliant auto-selection when target_cte == PANTO_CTE_AUTO).
 * Updates the part's Content-Transfer-Encoding header accordingly.
 */
PANTO_API panto_status_t panto_part_set_body_decoded(panto_part_t *part,
                                                     panto_slice_t decoded_bytes,
                                                     panto_cte_t target_cte,
                                                     panto_error_t *err);

/**
 * Replace a PANTO_PART_LEAF entity's payload with caller-provided pre-encoded
 * bytes matching `cte`. Useful for lossless injection or custom transfer
 * encodings without re-encoding.
 * Standard CTEs (7bit, 8bit, binary, quoted-printable, base64) update the
 * part's Content-Transfer-Encoding header; PANTO_CTE_AUTO and PANTO_CTE_UNKNOWN
 * leave any existing Content-Transfer-Encoding header untouched.
 */
PANTO_API panto_status_t panto_part_set_body_raw(panto_part_t *part,
                                                 panto_slice_t encoded_bytes,
                                                 panto_cte_t cte,
                                                 panto_error_t *err);

/* ========================================================================= *
 *  Serialization                                                            *
 * ========================================================================= */

/**
 * Serialize the complete document to `writer`.
 * All headers, encodings, and boundary collisions are validated before writing
 * so validation errors fail before emitting partial output.
 * `opts` may be NULL to use lossless defaults.
 */
PANTO_API panto_status_t panto_doc_write(const panto_doc_t *doc,
                                         const panto_write_options_t *opts,
                                         panto_writer_t writer,
                                         panto_error_t *err);

/**
 * Convenience wrapper around panto_doc_write() returning a caller-owned buffer.
 * Free with panto_bytes_free().
 */
PANTO_API panto_status_t panto_doc_write_to_bytes(const panto_doc_t *doc,
                                                  const panto_write_options_t *opts,
                                                  const panto_allocator_t *allocator,
                                                  panto_bytes_t *out_bytes,
                                                  panto_error_t *err);

/**
 * Serialize a single entity subtree (headers + body/children) to `writer`.
 * Useful for extracting an encapsulated message/rfc822 or previewing a part.
 */
PANTO_API panto_status_t panto_part_write(const panto_part_t *part,
                                          const panto_write_options_t *opts,
                                          panto_writer_t writer,
                                          panto_error_t *err);

/* ========================================================================= *
 *  Stateless Content-Transfer-Encoding Codecs                               *
 * ========================================================================= */

/**
 * Decode raw transfer-encoded bytes using `cte` and stream output to `writer`.
 * Expects the complete body in `input` (not streamed across multiple calls).
 * 7bit and 8bit pass through verbatim without RFC validation; PANTO_CTE_AUTO
 * returns PANTO_ERR_UNSUPPORTED_ENCODING.
 */
PANTO_API panto_status_t panto_cte_decode_to_writer(panto_cte_t cte,
                                                    panto_slice_t input,
                                                    panto_writer_t writer,
                                                    panto_error_t *err);

/**
 * Encode raw payload bytes using `cte` (e.g. 76-col wrapped base64 / binary QP)
 * and stream output to `writer`.
 * Expects the complete body in `input` (not streamed across multiple calls).
 * For 7bit and 8bit, `input` is validated up front so PANTO_ERR_ENCODING_VIOLATION
 * fails before any bytes are written. Accepts PANTO_CTE_AUTO.
 */
PANTO_API panto_status_t panto_cte_encode_to_writer(panto_cte_t cte,
                                                    panto_slice_t input,
                                                    panto_writer_t writer,
                                                    panto_error_t *err);

/* ========================================================================= *
 *  S/MIME Inspection, Preparation & Container Composition                   *
 * ========================================================================= */

/**
 * Classify an S/MIME or RFC 1847 entity and inspect its parameters/children.
 * Caller must initialize `out_info` with panto_smime_info_init().
 */
PANTO_API panto_status_t panto_smime_inspect_part(const panto_part_t *part,
                                                panto_smime_info_t *out_info,
                                                panto_error_t *err);

/**
 * Stream the exact signed MIME entity bytes (Child 0) of a multipart/signed
 * entity to `writer` according to `mode`.
 */
PANTO_API panto_status_t panto_smime_signed_bytes_to_writer(const panto_part_t *mp_signed,
                                                            panto_signed_bytes_mode_t mode,
                                                            panto_writer_t writer,
                                                            panto_error_t *err);

/**
 * Convenience wrapper around panto_smime_signed_bytes_to_writer() returning a
 * caller-owned buffer. Free with panto_bytes_free().
 */
PANTO_API panto_status_t panto_smime_signed_bytes_to_bytes(const panto_part_t *mp_signed,
                                                           panto_signed_bytes_mode_t mode,
                                                           const panto_allocator_t *allocator,
                                                           panto_bytes_t *out_bytes,
                                                           panto_error_t *err);

/**
 * Prepare a MIME subtree for RFC 8551 signing or encryption in place.
 * `opts` may be NULL to use defaults (require_7bit = true,
 * protect_mta_mangling = true).
 */
PANTO_API panto_status_t panto_smime_prepare_for_signing(panto_part_t *part,
                                                         const panto_signing_prep_options_t *opts,
                                                         panto_error_t *err);

/**
 * Serialize `part` in canonical CRLF form suitable for CMS signature
 * generation or digest calculation (RFC 8551 Section 3.1) to `writer`.
 */
PANTO_API panto_status_t panto_smime_serialize_for_signing_to_writer(const panto_part_t *part,
                                                                     panto_writer_t writer,
                                                                     panto_error_t *err);

/**
 * Convenience wrapper around panto_smime_serialize_for_signing_to_writer()
 * returning a caller-owned buffer. Free with panto_bytes_free().
 */
PANTO_API panto_status_t panto_smime_serialize_for_signing_to_bytes(const panto_part_t *part,
                                                                    const panto_allocator_t *allocator,
                                                                    panto_bytes_t *out_bytes,
                                                                    panto_error_t *err);

/**
 * Wrap a detached `signed_part` and caller-computed CMS DER `signature_der`
 * into a new detached multipart/signed entity owned by `doc`.
 */
PANTO_API panto_status_t panto_smime_wrap_multipart_signed(panto_doc_t *doc,
                                                           panto_part_t *signed_part,
                                                           panto_slice_t signature_der,
                                                           const panto_wrap_signed_options_t *opts,
                                                           panto_part_t **out_part,
                                                           panto_error_t *err);

/**
 * Wrap caller-computed CMS DER `cms_der` into a new detached
 * application/pkcs7-mime leaf entity owned by `doc`.
 * `opts` may be NULL to use default smime-type (none) and filename ("smime.p7m").
 */
PANTO_API panto_status_t panto_smime_wrap_pkcs7_mime(panto_doc_t *doc,
                                                     panto_slice_t cms_der,
                                                     const panto_wrap_pkcs7_options_t *opts,
                                                     panto_part_t **out_part,
                                                     panto_error_t *err);

/**
 * Wrap a detached `control_part` and `ciphertext` into a new detached
 * multipart/encrypted entity owned by `doc` (RFC 1847 Section 2.2).
 */
PANTO_API panto_status_t panto_smime_wrap_multipart_encrypted(panto_doc_t *doc,
                                                              panto_part_t *control_part,
                                                              panto_slice_t ciphertext,
                                                              const panto_wrap_encrypted_options_t *opts,
                                                              panto_part_t **out_part,
                                                              panto_error_t *err);

/* ========================================================================= *
 *  RFC 9788 Header Protection                                               *
 * ========================================================================= */

/**
 * Inspect `payload_root` for RFC 9788 Header Protection (or RFC 9788 Section
 * 4.10.1 legacy message/rfc822 fallback).
 * Caller must initialize `out_info` with panto_hp_info_init().
 */
PANTO_API panto_status_t panto_hp_inspect_payload(const panto_part_t *payload_root,
                                                  bool is_encrypted,
                                                  bool is_sig_valid,
                                                  panto_hp_info_t *out_info,
                                                  panto_error_t *err);

/**
 * Evaluate the effective RFC 9788 Section 4.3 protection state of a header
 * field `(header_name, header_value)` against `payload_root` and optional
 * `outer_part`.
 */
PANTO_API panto_hp_state_t panto_hp_header_protection_state(const panto_part_t *payload_root,
                                                            const panto_part_t *outer_part,
                                                            panto_slice_t header_name,
                                                            panto_slice_t header_value,
                                                            bool is_encrypted,
                                                            bool is_sig_valid);

/**
 * Parse an HP-Outer header value per RFC 9788 Section 4.2.1.
 * Caller must set `out_header->struct_size = sizeof(panto_hp_header_t)`.
 */
PANTO_API panto_status_t panto_hp_parse_outer_header(panto_slice_t raw_value,
                                                     panto_hp_header_t *out_header);

/**
 * Return true if `part` is a text/plain or text/html leaf within an encrypted
 * message annotated with hp-legacy-display="1" (RFC 9788 Section 4.5.3.1).
 */
PANTO_API bool panto_hp_part_has_legacy_display(const panto_part_t *part,
                                                bool is_encrypted);

/**
 * Strip a Legacy Display Element from decoded text/plain content per
 * RFC 9788 Section 4.5.3.2. Returns a borrowed subslice into `decoded_text`,
 * or {NULL, 0} if no blank line terminator is present.
 */
PANTO_API panto_slice_t panto_hp_strip_plain_legacy_display(panto_slice_t decoded_text);

/**
 * Compose an RFC 9788 Cryptographic Payload in place on `payload_root`.
 */
PANTO_API panto_status_t panto_hp_compose_payload(panto_part_t *payload_root,
                                                  const panto_hp_compose_options_t *opts,
                                                  panto_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* PANTO_H */
