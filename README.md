# libpanto

A standalone, zero-dependency, lossless MIME parsing, editing, validation, and serialization library written in Zig and exposed through a flat C99 ABI (`panto.h`).

Designed for email clients, gateways, archivists, and mail tooling that need to parse untrusted MIME messages safely, make surgical edits without breaking untouched parts (e.g. DKIM-signed subtrees), or compose RFC-compliant messages from scratch.

## Features

- **Lossless Concrete Syntax Tree (CST)**: Preserves header ordering, original field-name casing, spacing, folding, multipart preambles/epilogues, and raw byte spans. Untouched subtrees serialize back byte-for-byte identically.
- **Flat C99 ABI**: Single header (`panto.h`), static (`libpanto.a`) and shared (`libpanto.so` / `libpanto.dylib` / `libpanto.dll`) builds, plus a relocatable `pkg-config` file (`libpanto.pc`). Easy to bind from C, C++, Go, Rust, Python, or Zig.
- **Zero-Copy & Streaming Friendly**: Parse borrowed buffers with zero body copies (`panto_parse_bytes_borrowed`), or copy into a self-contained document (`panto_parse_bytes`). Supports custom allocators (`panto_allocator_t`) and streaming write callbacks (`panto_writer_t`).
- **RFC Coverage**: RFC 2045 (MIME Part 1), RFC 2046 (MIME Part 2, including `multipart/digest` and recursive `message/rfc822`), RFC 2231 (extended & continued parameters), RFC 2387 (`multipart/related`), RFC 5322 (Internet Message Format), and RFC 6532 (UTF-8 headers and `message/global`).
- **Hardened for Untrusted Input**: Configurable parse limits (`max_depth`, `max_parts`, `max_header_bytes`, `max_total_bytes`, etc.), lenient recovery with structured diagnostics alongside strict RFC mode (`PANTO_PARSE_STRICT`), and protections against MIME smuggling, header injection, and algorithmic DoS.
- **Built-in CTE Codecs**: Streaming `base64`, `quoted-printable`, `7bit`, `8bit`, `binary`, and `PANTO_CTE_AUTO` encoding selection.

## Quick Start (C99)

### Parse, Decode, Edit, and Serialize

```c
#include <stdio.h>
#include <string.h>
#include "panto.h"

static panto_slice_t slice_cstr(const char *s) {
    panto_slice_t out = { (const uint8_t *)s, strlen(s) };
    return out;
}

int main(void) {
    const char *raw =
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        "SGVsbG8gZnJvbSBsaWJwYW50byE=\r\n";

    panto_error_t err;
    panto_error_init(&err);

    panto_parse_options_t popts;
    panto_parse_options_init(&popts);

    panto_doc_t *doc = NULL;
    if (panto_parse_bytes(slice_cstr(raw), &popts, &doc, &err) != PANTO_OK) {
        fprintf(stderr, "parse failed: %s\n", err.message);
        return 1;
    }

    panto_part_t *root = panto_doc_root(doc);

    /* Decode the body */
    panto_bytes_t decoded = { NULL, 0 };
    if (panto_part_decode_body_to_bytes(root, NULL, &decoded, &err) == PANTO_OK) {
        printf("Decoded: %.*s\n", (int)decoded.len, (const char *)decoded.ptr);
        panto_bytes_free(NULL, decoded);
    }

    /* Surgical edit: add a header while preserving existing headers & body verbatim */
    panto_part_header_add(root, slice_cstr("X-Processed-By"), slice_cstr("libpanto"), &err);

    panto_write_options_t wopts;
    panto_write_options_init(&wopts);

    panto_bytes_t wire = { NULL, 0 };
    if (panto_doc_write_to_bytes(doc, &wopts, NULL, &wire, &err) == PANTO_OK) {
        fwrite(wire.ptr, 1, wire.len, stdout);
        panto_bytes_free(NULL, wire);
    }

    panto_doc_destroy(doc);
    return 0;
}
```

For a complete example composing a `multipart/mixed` email with nested `multipart/alternative` (plain + HTML QP) and CSV/PNG attachments from scratch, see [`examples/compose_with_attachments.c`](examples/compose_with_attachments.c).

## Building

Requires **Zig 0.17.1**.

```sh
# Build static + shared libraries, headers, and pkg-config file into zig-out/
zig build -Doptimize=ReleaseFast

# Run unit tests, C ABI layout verification, and the C99 smoke test
zig build test
```

Build outputs in `zig-out/`:
- `zig-out/include/panto.h` and `zig-out/include/panto_version.h`
- `zig-out/lib/libpanto.a` (static) and `zig-out/lib/libpanto.{dylib,so,dll}` (shared)
- `zig-out/lib/pkgconfig/libpanto.pc`

### Linking from C

Directly against the static library:

```sh
cc -std=c99 -Izig-out/include examples/compose_with_attachments.c zig-out/lib/libpanto.a -o compose_example
./compose_example
```

Or via `pkg-config` (dynamic library):

```sh
cc -std=c99 examples/compose_with_attachments.c $(PKG_CONFIG_PATH=zig-out/lib/pkgconfig pkg-config --cflags --libs libpanto) -Wl,-rpath,zig-out/lib -o compose_example
./compose_example
```

## Testing & Correctness

Unit tests, C ABI layout verification, and the C99 smoke test live in this repository (`zig build test`).

For corpus-scale invariant testing and differential testing through the public C99 ABI (Go `net/mail` + Python `email` triangulation, etc), see the companion repository: [**libpanto-correctness**](https://github.com/libpanto/libpanto-correctness).

## Why "panto"?

`libpanto` is a play on [pantomime](https://en.wikipedia.org/wiki/Pantomime) — since the library is all about processing MIME documents: **panto + MIME = pantomime**.

## License

MIT License — see [`LICENSE`](LICENSE).
