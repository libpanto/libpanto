#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "panto.h"

typedef struct {
    size_t count;
} diag_counter_t;

static bool on_diag(void *ctx, const panto_diagnostic_t *diag) {
    diag_counter_t *c = (diag_counter_t *)ctx;
    assert(diag->struct_size == sizeof(panto_diagnostic_t));
    c->count += 1;
    return true;
}

static panto_slice_t slice_from_cstr(const char *s) {
    panto_slice_t out;
    out.ptr = (const uint8_t *)s;
    out.len = strlen(s);
    return out;
}

static bool contains_bytes(const uint8_t *haystack, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen > hlen) {
        return false;
    }
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(haystack + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

int main(void) {
    uint32_t major = 0, minor = 0, patch = 0;
    panto_version_numbers(&major, &minor, &patch);
    assert(major == PANTO_VERSION_MAJOR);
    assert(minor == PANTO_VERSION_MINOR);
    assert(patch == PANTO_VERSION_PATCH);
    assert(strcmp(panto_version(), PANTO_VERSION_STRING) == 0);

    const char *raw =
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"b1\"\r\n"
        "\r\n"
        "--b1\r\n"
        "x-keep:   spacing\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        "SGVsbG8gQyBBQkkgd29ybGQh\r\n"
        "--b1--";

    panto_error_t err;
    panto_error_init(&err);

    panto_parse_options_t popts;
    panto_parse_options_init(&popts);
    popts.mode = PANTO_PARSE_STRICT;

    panto_doc_t *doc = NULL;
    assert(panto_parse_bytes(slice_from_cstr(raw), &popts, &doc, &err) == PANTO_OK);
    assert(doc != NULL);
    assert(panto_doc_parse_diagnostic_count(doc) == 0);

    panto_part_t *root = panto_doc_root(doc);
    assert(panto_part_kind(root) == PANTO_PART_MULTIPART);
    assert(panto_part_child_count(root) == 1);

    panto_part_t *child = panto_part_child_at(root, 0);
    assert(child != NULL);
    assert(panto_part_kind(child) == PANTO_PART_LEAF);
    assert(panto_part_cte(child) == PANTO_CTE_BASE64);

    panto_bytes_t decoded = { NULL, 0 };
    assert(panto_part_decode_body_to_bytes(child, NULL, &decoded, &err) == PANTO_OK);
    assert(decoded.len == 18);
    assert(memcmp(decoded.ptr, "Hello C ABI world!", 18) == 0);
    panto_bytes_free(NULL, decoded);

    /* Validate clean document */
    diag_counter_t counter = { 0 };
    assert(panto_doc_validate(doc, on_diag, &counter, &err) == PANTO_OK);
    assert(counter.count == 0);

    /* Surgical edit: add header on root, verify untouched child preserves raw spacing */
    assert(panto_part_header_add(root, slice_from_cstr("Subject"), slice_from_cstr("C99 Smoke"), &err) == PANTO_OK);

    panto_write_options_t wopts;
    panto_write_options_init(&wopts);
    panto_bytes_t wire = { NULL, 0 };
    assert(panto_doc_write_to_bytes(doc, &wopts, NULL, &wire, &err) == PANTO_OK);
    assert(wire.ptr != NULL && wire.len > 0);

    /* Verify both the new header and the verbatim untouched child header are present */
    assert(contains_bytes(wire.ptr, wire.len, "Subject: C99 Smoke\r\n"));
    assert(contains_bytes(wire.ptr, wire.len, "x-keep:   spacing\r\n"));

    panto_bytes_free(NULL, wire);
    panto_doc_destroy(doc);
    return 0;
}
