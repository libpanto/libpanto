/*
 * compose_with_attachments.c
 *
 * Demonstrates building a complete RFC-compliant MIME message from scratch
 * using libpanto's C99 ABI:
 *
 *   multipart/mixed (root)
 *   ├── multipart/alternative
 *   │   ├── text/plain; charset="utf-8"       (PANTO_CTE_AUTO -> 7bit)
 *   │   └── text/html; charset="utf-8"        (PANTO_CTE_QUOTED_PRINTABLE)
 *   ├── text/csv attachment (report.csv)      (PANTO_CTE_BASE64)
 *   └── image/png attachment (pixel.png)      (PANTO_CTE_AUTO -> base64)
 *
 * Build & run (after `zig build`):
 *   cc -std=c99 -Wall -Wextra -Werror -pedantic \
 *      -Izig-out/include examples/compose_with_attachments.c \
 *      zig-out/lib/libpanto.a -o /tmp/compose_example && /tmp/compose_example
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "panto.h"

static panto_slice_t slice_cstr(const char *s) {
    panto_slice_t out;
    out.ptr = (const uint8_t *)s;
    out.len = strlen(s);
    return out;
}

static panto_slice_t slice_bytes(const uint8_t *data, size_t len) {
    panto_slice_t out;
    out.ptr = data;
    out.len = len;
    return out;
}

static void fail(const char *step, panto_status_t st, const panto_error_t *err) {
    fprintf(stderr, "Error in %s: %s", step, panto_status_string(st));
    if (err != NULL && err->message[0] != '\0') {
        fprintf(stderr, " (%s)", err->message);
    }
    fprintf(stderr, "\n");
    exit(1);
}

static void add_header(panto_part_t *part, const char *name, const char *value, panto_error_t *err) {
    panto_status_t st = panto_part_header_add(part, slice_cstr(name), slice_cstr(value), err);
    if (st != PANTO_OK) {
        fail(name, st, err);
    }
}

static panto_part_t *create_text_part(
    panto_doc_t *doc,
    const char *content_type,
    const char *body,
    panto_cte_t cte,
    panto_error_t *err
) {
    panto_part_t *part = NULL;
    panto_status_t st = panto_part_new(doc, PANTO_PART_LEAF, &part, err);
    if (st != PANTO_OK) {
        fail("panto_part_new(leaf)", st, err);
    }

    add_header(part, "Content-Type", content_type, err);

    st = panto_part_set_body_decoded(part, slice_cstr(body), cte, err);
    if (st != PANTO_OK) {
        fail("panto_part_set_body_decoded(text)", st, err);
    }
    return part;
}

static panto_part_t *create_attachment(
    panto_doc_t *doc,
    const char *mime_type,
    const char *filename,
    const uint8_t *data,
    size_t len,
    panto_cte_t cte,
    panto_error_t *err
) {
    panto_part_t *part = NULL;
    panto_status_t st = panto_part_new(doc, PANTO_PART_LEAF, &part, err);
    if (st != PANTO_OK) {
        fail("panto_part_new(attachment)", st, err);
    }

    char ct_buf[256];
    char cd_buf[256];
    snprintf(ct_buf, sizeof(ct_buf), "%s; name=\"%s\"", mime_type, filename);
    snprintf(cd_buf, sizeof(cd_buf), "attachment; filename=\"%s\"", filename);

    add_header(part, "Content-Type", ct_buf, err);
    add_header(part, "Content-Disposition", cd_buf, err);

    /* panto_part_set_body_decoded also sets Content-Transfer-Encoding automatically. */
    st = panto_part_set_body_decoded(part, slice_bytes(data, len), cte, err);
    if (st != PANTO_OK) {
        fail("panto_part_set_body_decoded(attachment)", st, err);
    }
    return part;
}

static bool on_validation_diag(void *ctx, const panto_diagnostic_t *diag) {
    (void)ctx;
    const char *sev = (diag->severity == PANTO_DIAG_ERROR) ? "ERROR" : "WARN";
    fprintf(stderr, "[%s] %.*s\n", sev, (int)diag->message.len, (const char *)diag->message.ptr);
    return true;
}

int main(void) {
    panto_error_t err;
    panto_error_init(&err);

    /* 1. Create the root multipart/mixed document. */
    panto_doc_t *doc = NULL;
    panto_status_t st = panto_doc_new(NULL, PANTO_PART_MULTIPART, &doc, &err);
    if (st != PANTO_OK) {
        fail("panto_doc_new", st, &err);
    }

    panto_part_t *root = panto_doc_root(doc);
    add_header(root, "From", "Alice <alice@example.com>", &err);
    add_header(root, "To", "Bob <bob@example.org>", &err);
    add_header(root, "Date", "Fri, 04 Dec 2026 08:00:00 -0500", &err);
    add_header(root, "Subject", "Q4 Metrics & Attachments", &err);
    add_header(root, "MIME-Version", "1.0", &err);
    /* Leaving boundary unset lets libpanto auto-generate a collision-free boundary. */
    add_header(root, "Content-Type", "multipart/mixed", &err);

    /* 2. Build a nested multipart/alternative container for plain + HTML body. */
    panto_part_t *alt = NULL;
    st = panto_part_new(doc, PANTO_PART_MULTIPART, &alt, &err);
    if (st != PANTO_OK) {
        fail("panto_part_new(multipart/alternative)", st, &err);
    }
    add_header(alt, "Content-Type", "multipart/alternative", &err);

    panto_part_t *plain = create_text_part(
        doc,
        "text/plain; charset=\"utf-8\"",
        "Hi Bob,\r\n\r\nPlease find the Q4 report and preview image attached.\r\n",
        PANTO_CTE_AUTO,
        &err
    );
    panto_part_t *html = create_text_part(
        doc,
        "text/html; charset=\"utf-8\"",
        "<html><body><p>Hi Bob,</p><p>Please find the <b>Q4 report</b> (caf\xC3\xA9 edition) attached.</p></body></html>\r\n",
        PANTO_CTE_QUOTED_PRINTABLE,
        &err
    );

    st = panto_part_insert_child(alt, 0, plain, &err);
    if (st != PANTO_OK) {
        fail("insert plain", st, &err);
    }
    st = panto_part_insert_child(alt, 1, html, &err);
    if (st != PANTO_OK) {
        fail("insert html", st, &err);
    }

    /* 3. Create attachments (CSV + binary 1x1 transparent PNG). */
    const char *csv_data = "quarter,revenue,growth\r\nQ3,120000,12%\r\nQ4,148500,24%\r\n";
    panto_part_t *csv_att = create_attachment(
        doc,
        "text/csv; charset=\"utf-8\"",
        "report.csv",
        (const uint8_t *)csv_data,
        strlen(csv_data),
        PANTO_CTE_BASE64,
        &err
    );

    /* Minimal 1x1 PNG binary payload (contains NUL and >0x7F bytes -> PANTO_CTE_AUTO picks base64). */
    static const uint8_t png_bytes[] = {
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
        0x89, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
        0x44, 0xAE, 0x42, 0x60, 0x82
    };
    panto_part_t *png_att = create_attachment(
        doc,
        "image/png",
        "pixel.png",
        png_bytes,
        sizeof(png_bytes),
        PANTO_CTE_AUTO,
        &err
    );

    /* 4. Attach multipart/alternative and both attachments to root. */
    st = panto_part_insert_child(root, 0, alt, &err);
    if (st != PANTO_OK) {
        fail("insert alt", st, &err);
    }
    st = panto_part_insert_child(root, 1, csv_att, &err);
    if (st != PANTO_OK) {
        fail("insert csv_att", st, &err);
    }
    st = panto_part_insert_child(root, 2, png_att, &err);
    if (st != PANTO_OK) {
        fail("insert png_att", st, &err);
    }

    /* 5. Validate the document for strict RFC compliance before serializing. */
    st = panto_doc_validate(doc, on_validation_diag, NULL, &err);
    if (st != PANTO_OK) {
        fail("panto_doc_validate", st, &err);
    }

    /* 6. Serialize to an owned byte buffer and write to stdout. */
    panto_write_options_t wopts;
    panto_write_options_init(&wopts);

    panto_bytes_t wire = { NULL, 0 };
    st = panto_doc_write_to_bytes(doc, &wopts, NULL, &wire, &err);
    if (st != PANTO_OK) {
        fail("panto_doc_write_to_bytes", st, &err);
    }

    fwrite(wire.ptr, 1, wire.len, stdout);

    /* 7. Clean up. */
    panto_bytes_free(NULL, wire);
    panto_doc_destroy(doc);
    return 0;
}
