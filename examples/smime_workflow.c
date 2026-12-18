/*
 * smime_workflow.c
 *
 * Demonstrates a complete zero-crypto S/MIME (RFC 1847 / RFC 8551) and Header
 * Protection (RFC 9788) send + receive workflow using libpanto's C99 ABI:
 *
 *   Outbound (compose_signed_and_encrypted):
 *     text/plain (UTF-8, LF, "From " hazard, trailing space)
 *       -> panto_hp_compose_payload      (hp="cipher", HP-Outer, legacy display)
 *       -> panto_smime_prepare_for_signing
 *       -> panto_smime_serialize_for_signing_to_bytes -> [mock sign]
 *       -> panto_smime_wrap_multipart_signed
 *       -> panto_doc_write_to_bytes -> [mock encrypt]
 *       -> panto_smime_wrap_pkcs7_mime   (smime-type=enveloped-data)
 *       -> panto_doc_validate -> panto_doc_write_to_bytes
 *
 *   Inbound (receive_unknown_message):
 *     unknown raw email bytes
 *       -> loop over panto_smime_inspect_part():
 *            pkcs7-mime         -> decode DER -> [mock unwrap CMS] -> re-parse
 *            multipart/signed   -> panto_smime_signed_bytes_to_bytes -> [mock verify]
 *            multipart/encrypted -> decode control & ciphertext -> [mock decrypt]
 *            none               -> final MIME payload reached
 *       -> panto_hp_inspect_payload + panto_hp_header_protection_state
 *       -> panto_hp_part_has_legacy_display + panto_hp_strip_plain_legacy_display
 *
 * Build & run (after `zig build`):
 *   cc -std=c99 -Wall -Wextra -Werror -pedantic -DPANTO_STATIC \
 *      -Izig-out/include examples/smime_workflow.c \
 *      zig-out/lib/libpanto.a -o /tmp/smime_workflow_c && /tmp/smime_workflow_c
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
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

static panto_hp_header_t make_hp_header(const char *name, const char *value) {
    panto_hp_header_t h;
    h.struct_size = sizeof(panto_hp_header_t);
    h.name = slice_cstr(name);
    h.value = slice_cstr(value);
    return h;
}

/* ========================================================================= *
 *  Mock Crypto Layer (replace with OpenSSL / crypto library in real apps)   *
 * ========================================================================= */

#define MOCK_SIG_PREFIX "MOCK-SIG:"
#define MOCK_SIG_PREFIX_LEN 9u
#define MOCK_SIG_LEN (MOCK_SIG_PREFIX_LEN + 8u)
#define MOCK_CMS_ENV_PREFIX "MOCK-CMS-ENVELOPED:"
#define MOCK_CMS_ENV_PREFIX_LEN 19u

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static void mock_compute_sig(const uint8_t *data, size_t len, uint8_t out_sig[MOCK_SIG_LEN]) {
    uint64_t tag = fnv1a_64(data, len);
    memcpy(out_sig, MOCK_SIG_PREFIX, MOCK_SIG_PREFIX_LEN);
    for (size_t i = 0; i < 8; i++) {
        out_sig[MOCK_SIG_PREFIX_LEN + i] = (uint8_t)((tag >> ((7u - i) * 8u)) & 0xffu);
    }
}

static bool mock_verify_sig(const uint8_t *data, size_t len, const uint8_t *sig, size_t sig_len) {
    if (sig_len != MOCK_SIG_LEN) {
        return false;
    }
    uint8_t expected[MOCK_SIG_LEN];
    mock_compute_sig(data, len, expected);
    return memcmp(sig, expected, MOCK_SIG_LEN) == 0;
}

static uint8_t *mock_encrypt_cms(const uint8_t *plain, size_t plain_len, size_t *out_len) {
    size_t total = MOCK_CMS_ENV_PREFIX_LEN + plain_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    assert(buf != NULL);
    memcpy(buf, MOCK_CMS_ENV_PREFIX, MOCK_CMS_ENV_PREFIX_LEN);
    if (plain_len > 0) {
        memcpy(buf + MOCK_CMS_ENV_PREFIX_LEN, plain, plain_len);
    }
    *out_len = total;
    return buf;
}

typedef struct {
    bool was_encrypted;
    bool sig_valid;
    bool has_inner_mime;
    const uint8_t *inner_ptr;
    size_t inner_len;
} mock_cms_unwrap_t;

static mock_cms_unwrap_t mock_unwrap_cms(const uint8_t *cms, size_t cms_len) {
    mock_cms_unwrap_t res = { false, false, false, NULL, 0 };
    if (cms_len >= MOCK_CMS_ENV_PREFIX_LEN &&
        memcmp(cms, MOCK_CMS_ENV_PREFIX, MOCK_CMS_ENV_PREFIX_LEN) == 0) {
        res.was_encrypted = true;
        res.has_inner_mime = true;
        res.inner_ptr = cms + MOCK_CMS_ENV_PREFIX_LEN;
        res.inner_len = cms_len - MOCK_CMS_ENV_PREFIX_LEN;
    }
    return res;
}

/* ========================================================================= *
 *  Outbound Composition: Signed + Encrypted + RFC 9788 Header Protection    *
 * ========================================================================= */

static panto_bytes_t compose_signed_and_encrypted(const char *plain_body_utf8) {
    panto_error_t err;
    panto_error_init(&err);

    /* 1. Build the inner plaintext MIME payload with RFC 9788 Header Protection. */
    panto_doc_t *inner_doc = NULL;
    panto_status_t st = panto_doc_new(NULL, PANTO_PART_LEAF, &inner_doc, &err);
    if (st != PANTO_OK) fail("panto_doc_new(inner)", st, &err);

    panto_part_t *payload = NULL;
    st = panto_part_new(inner_doc, PANTO_PART_LEAF, &payload, &err);
    if (st != PANTO_OK) fail("panto_part_new(payload)", st, &err);

    add_header(payload, "Content-Type", "text/plain; charset=\"utf-8\"", &err);
    st = panto_part_set_body_decoded(payload, slice_cstr(plain_body_utf8), PANTO_CTE_8BIT, &err);
    if (st != PANTO_OK) fail("set_body_decoded", st, &err);

    panto_hp_header_t orig_headers[2];
    orig_headers[0] = make_hp_header("Subject", "Q4 Board Forecast");
    orig_headers[1] = make_hp_header("From", "Alice <alice@example.com>");

    panto_hp_header_t outer_headers[2];
    outer_headers[0] = make_hp_header("From", "Alice <alice@example.com>");
    outer_headers[1] = make_hp_header("Subject", "[...]");

    panto_hp_compose_options_t hp_opts;
    panto_hp_compose_options_init(&hp_opts);
    hp_opts.is_encrypted = true;
    hp_opts.orig_headers = orig_headers;
    hp_opts.orig_header_count = 2;
    hp_opts.outer_headers = outer_headers;
    hp_opts.outer_header_count = 2;
    hp_opts.add_plain_legacy_display = true;

    st = panto_hp_compose_payload(payload, &hp_opts, &err);
    if (st != PANTO_OK) fail("panto_hp_compose_payload", st, &err);

    /* 2. Canonicalize per RFC 8551 Section 3.1, serialize, and sign externally. */
    panto_signing_prep_options_t prep_opts;
    panto_signing_prep_options_init(&prep_opts);
    st = panto_smime_prepare_for_signing(payload, &prep_opts, &err);
    if (st != PANTO_OK) fail("prepare_for_signing", st, &err);

    panto_bytes_t sign_input = { NULL, 0 };
    st = panto_smime_serialize_for_signing_to_bytes(payload, NULL, &sign_input, &err);
    if (st != PANTO_OK) fail("serialize_for_signing", st, &err);

    uint8_t sig_der[MOCK_SIG_LEN];
    mock_compute_sig(sign_input.ptr, sign_input.len, sig_der);
    panto_bytes_free(NULL, sign_input);

    /* 3. Wrap signed entity + detached signature into multipart/signed. */
    panto_wrap_signed_options_t ws_opts;
    panto_wrap_signed_options_init(&ws_opts);
    ws_opts.micalg = slice_cstr("sha-256");

    panto_part_t *mp_signed = NULL;
    panto_slice_t sig_slice = { sig_der, sizeof(sig_der) };
    st = panto_smime_wrap_multipart_signed(inner_doc, payload, sig_slice, &ws_opts, &mp_signed, &err);
    if (st != PANTO_OK) fail("wrap_multipart_signed", st, &err);

    panto_part_t *placeholder = NULL;
    st = panto_doc_set_root(inner_doc, mp_signed, &placeholder, &err);
    if (st != PANTO_OK) fail("doc_set_root(inner)", st, &err);
    assert(panto_part_destroy(placeholder, &err) == PANTO_OK);

    panto_write_options_t wopts;
    panto_write_options_init(&wopts);

    panto_bytes_t signed_entity_wire = { NULL, 0 };
    st = panto_doc_write_to_bytes(inner_doc, &wopts, NULL, &signed_entity_wire, &err);
    if (st != PANTO_OK) fail("write inner signed doc", st, &err);

    /* 4. Encrypt externally and wrap as application/pkcs7-mime + outer headers. */
    size_t cms_len = 0;
    uint8_t *cms_der = mock_encrypt_cms(signed_entity_wire.ptr, signed_entity_wire.len, &cms_len);
    panto_bytes_free(NULL, signed_entity_wire);
    panto_doc_destroy(inner_doc);

    panto_doc_t *outer_doc = NULL;
    st = panto_doc_new(NULL, PANTO_PART_LEAF, &outer_doc, &err);
    if (st != PANTO_OK) fail("panto_doc_new(outer)", st, &err);

    panto_wrap_pkcs7_options_t wp_opts;
    panto_wrap_pkcs7_options_init(&wp_opts);
    wp_opts.smime_type = PANTO_SMIME_TYPE_ENVELOPED_DATA;

    panto_part_t *p7m = NULL;
    panto_slice_t cms_slice = { cms_der, cms_len };
    st = panto_smime_wrap_pkcs7_mime(outer_doc, cms_slice, &wp_opts, &p7m, &err);
    free(cms_der);
    if (st != PANTO_OK) fail("wrap_pkcs7_mime", st, &err);

    panto_part_t *outer_placeholder = NULL;
    st = panto_doc_set_root(outer_doc, p7m, &outer_placeholder, &err);
    if (st != PANTO_OK) fail("doc_set_root(outer)", st, &err);
    assert(panto_part_destroy(outer_placeholder, &err) == PANTO_OK);

    add_header(p7m, "MIME-Version", "1.0", &err);
    add_header(p7m, "From", "Alice <alice@example.com>", &err);
    add_header(p7m, "To", "Bob <bob@example.org>", &err);
    add_header(p7m, "Subject", "[...]", &err);

    st = panto_doc_validate(outer_doc, NULL, NULL, &err);
    if (st != PANTO_OK) fail("validate outer doc", st, &err);

    panto_bytes_t wire = { NULL, 0 };
    st = panto_doc_write_to_bytes(outer_doc, &wopts, NULL, &wire, &err);
    if (st != PANTO_OK) fail("write outer doc", st, &err);

    panto_doc_destroy(outer_doc);
    return wire;
}

/* ========================================================================= *
 *  Inbound Handling: Unknown Message Inspection & Layer Peeling             *
 * ========================================================================= */

typedef struct {
    bool is_encrypted;
    bool is_sig_valid;
    panto_hp_state_t subject_state;
    panto_hp_state_t from_state;
    char body[512];
    size_t body_len;
} receive_summary_t;

static receive_summary_t receive_unknown_message(const uint8_t *raw, size_t raw_len, const char *label) {
    panto_error_t err;
    panto_error_init(&err);

    panto_parse_options_t popts;
    panto_parse_options_init(&popts);
    popts.flags = PANTO_PARSE_FLAG_ALLOW_BARE_LF | PANTO_PARSE_FLAG_RECURSIVE_MESSAGE;

    panto_doc_t *outer_doc = NULL;
    panto_slice_t raw_slice = { raw, raw_len };
    panto_status_t st = panto_parse_bytes(raw_slice, &popts, &outer_doc, &err);
    if (st != PANTO_OK) fail("parse_bytes(incoming)", st, &err);

    /* Keep outer_doc alive until header protection finishes (needed for RFC8551HP). */
    panto_doc_t *cur_doc = outer_doc;
    const panto_part_t *cur_part = panto_doc_root_const(cur_doc);

    receive_summary_t summary;
    memset(&summary, 0, sizeof(summary));
    summary.subject_state = PANTO_HP_STATE_UNPROTECTED;
    summary.from_state = PANTO_HP_STATE_UNPROTECTED;

    for (int depth = 0; depth < 8; depth++) {
        panto_smime_info_t info;
        panto_smime_info_init(&info);
        st = panto_smime_inspect_part(cur_part, &info, &err);
        if (st != PANTO_OK) fail("smime_inspect_part", st, &err);

        if (info.kind == PANTO_SMIME_NONE || info.kind == PANTO_SMIME_PKCS7_SIGNATURE) {
            break;
        }

        if (info.kind == PANTO_SMIME_MULTIPART_SIGNED) {
            panto_bytes_t signed_bytes = { NULL, 0 };
            panto_bytes_t sig_der = { NULL, 0 };

            st = panto_smime_signed_bytes_to_bytes(
                cur_part, PANTO_SIGNED_BYTES_CANONICAL_CRLF, NULL, &signed_bytes, &err
            );
            if (st != PANTO_OK) fail("signed_bytes_to_bytes", st, &err);

            st = panto_part_decode_body_to_bytes(info.control_part, NULL, &sig_der, &err);
            if (st != PANTO_OK) fail("decode sig control_part", st, &err);

            if (mock_verify_sig(signed_bytes.ptr, signed_bytes.len, sig_der.ptr, sig_der.len)) {
                summary.is_sig_valid = true;
            }
            panto_bytes_free(NULL, signed_bytes);
            panto_bytes_free(NULL, sig_der);

            cur_part = info.signed_part;
            continue;
        }

        if (info.kind == PANTO_SMIME_PKCS7_MIME) {
            /*
             * smime-type is optional in RFC 8551; let the crypto layer inspect the
             * actual CMS ContentInfo OID to distinguish EnvelopedData vs SignedData.
             */
            panto_bytes_t cms_der = { NULL, 0 };
            st = panto_part_decode_body_to_bytes(info.payload_part, NULL, &cms_der, &err);
            if (st != PANTO_OK) fail("decode pkcs7-mime payload", st, &err);

            mock_cms_unwrap_t unwrapped = mock_unwrap_cms(cms_der.ptr, cms_der.len);
            if (unwrapped.was_encrypted) summary.is_encrypted = true;
            if (unwrapped.sig_valid) summary.is_sig_valid = true;

            if (!unwrapped.has_inner_mime) {
                panto_bytes_free(NULL, cms_der);
                break;
            }

            panto_doc_t *next_doc = NULL;
            panto_slice_t inner_slice = { unwrapped.inner_ptr, unwrapped.inner_len };
            st = panto_parse_bytes(inner_slice, &popts, &next_doc, &err);
            panto_bytes_free(NULL, cms_der);
            if (st != PANTO_OK) fail("parse inner decrypted MIME", st, &err);

            if (cur_doc != outer_doc) {
                panto_doc_destroy(cur_doc);
            }
            cur_doc = next_doc;
            cur_part = panto_doc_root_const(cur_doc);
            continue;
        }

        if (info.kind == PANTO_SMIME_MULTIPART_ENCRYPTED) {
            /* Decode info.control_part & info.payload_part, decrypt externally, re-parse. */
            summary.is_encrypted = true;
            break;
        }
    }

    panto_hp_info_t hp_info;
    panto_hp_info_init(&hp_info);
    st = panto_hp_inspect_payload(cur_part, summary.is_encrypted, summary.is_sig_valid, &hp_info, &err);
    if (st != PANTO_OK) fail("hp_inspect_payload", st, &err);

    const panto_part_t *hdr_part = hp_info.protected_headers_part != NULL
        ? hp_info.protected_headers_part
        : panto_doc_root_const(outer_doc);

    size_t idx = 0;
    if (panto_part_header_find(hdr_part, slice_cstr("Subject"), 0, &idx) == PANTO_OK) {
        panto_header_t hdr;
        hdr.struct_size = sizeof(panto_header_t);
        if (panto_part_header_at(hdr_part, idx, &hdr) == PANTO_OK) {
            summary.subject_state = panto_hp_header_protection_state(
                cur_part, panto_doc_root_const(outer_doc),
                hdr.name, hdr.value, summary.is_encrypted, summary.is_sig_valid
            );
        }
    }
    if (panto_part_header_find(hdr_part, slice_cstr("From"), 0, &idx) == PANTO_OK) {
        panto_header_t hdr;
        hdr.struct_size = sizeof(panto_header_t);
        if (panto_part_header_at(hdr_part, idx, &hdr) == PANTO_OK) {
            summary.from_state = panto_hp_header_protection_state(
                cur_part, panto_doc_root_const(outer_doc),
                hdr.name, hdr.value, summary.is_encrypted, summary.is_sig_valid
            );
        }
    }

    const panto_part_t *body_part = hp_info.body_part != NULL ? hp_info.body_part : cur_part;
    if (panto_part_kind(body_part) == PANTO_PART_LEAF) {
        panto_bytes_t decoded = { NULL, 0 };
        st = panto_part_decode_body_to_bytes(body_part, NULL, &decoded, &err);
        if (st != PANTO_OK) fail("decode final body", st, &err);

        panto_slice_t view = { decoded.ptr, decoded.len };
        if (panto_hp_part_has_legacy_display(body_part, summary.is_encrypted)) {
            view = panto_hp_strip_plain_legacy_display(view);
        }
        size_t copy_len = view.len < sizeof(summary.body) - 1 ? view.len : sizeof(summary.body) - 1;
        if (copy_len > 0) {
            memcpy(summary.body, view.ptr, copy_len);
        }
        summary.body[copy_len] = '\0';
        summary.body_len = copy_len;
        panto_bytes_free(NULL, decoded);
    }

    printf("[%s] encrypted=%s sig_valid=%s subject_hp=%u from_hp=%u body=\"%s\"\n",
           label,
           summary.is_encrypted ? "yes" : "no",
           summary.is_sig_valid ? "yes" : "no",
           (unsigned)summary.subject_state,
           (unsigned)summary.from_state,
           summary.body);

    if (cur_doc != outer_doc) {
        panto_doc_destroy(cur_doc);
    }
    panto_doc_destroy(outer_doc);
    return summary;
}

int main(void) {
    /* 1. Signed + encrypted RFC 9788 message with trailing-space & "From " hazards */
    const char *secret_body = "Hello S/MIME caf\xC3\xA9!\nFrom trailing ";
    panto_bytes_t protected_wire = compose_signed_and_encrypted(secret_body);

    receive_summary_t s1 = receive_unknown_message(
        protected_wire.ptr, protected_wire.len, "signed+encrypted+HP"
    );
    assert(s1.is_encrypted);
    assert(s1.is_sig_valid);
    assert(s1.subject_state == PANTO_HP_STATE_SIGNED_AND_ENCRYPTED);
    assert(s1.from_state == PANTO_HP_STATE_SIGNED_ONLY);
    assert(strcmp(s1.body, "Hello S/MIME caf\xC3\xA9!\r\nFrom trailing ") == 0);
    panto_bytes_free(NULL, protected_wire);

    /* 2. Plain non-S/MIME message flows through the exact same receiver cleanly */
    const char *plain_raw =
        "MIME-Version: 1.0\r\n"
        "From: alice@example.com\r\n"
        "Subject: Unprotected Hello\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "Plaintext body.";
    receive_summary_t s2 = receive_unknown_message(
        (const uint8_t *)plain_raw, strlen(plain_raw), "plain-email"
    );
    assert(!s2.is_encrypted);
    assert(!s2.is_sig_valid);
    assert(s2.subject_state == PANTO_HP_STATE_UNPROTECTED);
    assert(s2.from_state == PANTO_HP_STATE_UNPROTECTED);
    assert(strcmp(s2.body, "Plaintext body.") == 0);

    return 0;
}
