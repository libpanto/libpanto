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
 *  Status Codes                                                             *
 * ========================================================================= */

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
    PANTO_ERR_IO                   = 13u  /* reader/writer callback returned an error */
};

/**
 * Content-Transfer-Encoding (RFC 2045 Section 6).
 */
typedef uint32_t panto_cte_t;
enum {
    PANTO_CTE_AUTO             = 0u, /* pick RFC-compliant encoding automatically on write */
    PANTO_CTE_7BIT             = 1u,
    PANTO_CTE_8BIT             = 2u,
    PANTO_CTE_BINARY           = 3u,
    PANTO_CTE_QUOTED_PRINTABLE = 4u,
    PANTO_CTE_BASE64           = 5u,
    PANTO_CTE_UNKNOWN          = 6u  /* non-standard/x-token CTE preserved losslessly */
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
 * Semantics match standard C malloc / realloc / free:
 *  - alloc(ctx, size) returns NULL on failure.
 *  - realloc(ctx, ptr, new_size) behaves like C realloc.
 *  - free(ctx, ptr) ignores ptr == NULL.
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

/* ========================================================================= *
 *  Initialization & Utility Helpers                                         *
 * ========================================================================= */

/** Initialize a panto_error_t struct with valid struct_size and empty state. */
PANTO_API void panto_error_init(panto_error_t *err);

/** Return a static, NUL-terminated English name/summary for a panto_status_t. */
PANTO_API const char *panto_status_string(panto_status_t code);

/**
 * Free a panto_bytes_t returned by the library.
 * Must pass the same allocator that produced `bytes` (or NULL for default).
 * Safe to call with bytes.ptr == NULL.
 */
PANTO_API void panto_bytes_free(const panto_allocator_t *allocator, panto_bytes_t bytes);

/* ========================================================================= *
 *  Stateless Content-Transfer-Encoding Codecs                               *
 * ========================================================================= */

/** Decode raw transfer-encoded bytes using `cte` and stream output to `writer`. */
PANTO_API panto_status_t panto_cte_decode_to_writer(panto_cte_t cte,
                                                    panto_slice_t input,
                                                    panto_writer_t writer,
                                                    panto_error_t *err);

/** Encode raw payload bytes using `cte` (e.g. 76-col wrapped base64 / binary QP) to `writer`. */
PANTO_API panto_status_t panto_cte_encode_to_writer(panto_cte_t cte,
                                                    panto_slice_t input,
                                                    panto_writer_t writer,
                                                    panto_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* PANTO_H */
