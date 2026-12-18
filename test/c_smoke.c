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

static void test_smime_c_flow(void) {
    panto_error_t err;
    panto_error_init(&err);

    panto_doc_t *doc = NULL;
    assert(panto_doc_new(NULL, PANTO_PART_LEAF, &doc, &err) == PANTO_OK);

    panto_part_t *signed_part = NULL;
    assert(panto_part_new(doc, PANTO_PART_LEAF, &signed_part, &err) == PANTO_OK);
    assert(panto_part_header_set(signed_part, slice_from_cstr("Content-Type"), slice_from_cstr("text/plain; charset=utf-8"), &err) == PANTO_OK);
    assert(panto_part_set_body_decoded(signed_part, slice_from_cstr("Hello S/MIME\nFrom trailing "), PANTO_CTE_8BIT, &err) == PANTO_OK);

    panto_signing_prep_options_t prep_opts;
    panto_signing_prep_options_init(&prep_opts);
    assert(panto_smime_prepare_for_signing(signed_part, &prep_opts, &err) == PANTO_OK);

    panto_bytes_t sign_input = { NULL, 0 };
    assert(panto_smime_serialize_for_signing_to_bytes(signed_part, NULL, &sign_input, &err) == PANTO_OK);
    assert(sign_input.ptr != NULL && sign_input.len > 0);

    const uint8_t fake_der[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x05, 0x00 };
    panto_slice_t sig_slice = { fake_der, sizeof(fake_der) };

    panto_wrap_signed_options_t ws_opts;
    panto_wrap_signed_options_init(&ws_opts);
    ws_opts.micalg = slice_from_cstr("sha-256");

    panto_part_t *mp_signed = NULL;
    assert(panto_smime_wrap_multipart_signed(doc, signed_part, sig_slice, &ws_opts, &mp_signed, &err) == PANTO_OK);
    assert(panto_doc_set_root(doc, mp_signed, NULL, &err) == PANTO_OK);

    panto_write_options_t wopts;
    panto_write_options_init(&wopts);
    wopts.flags = PANTO_WRITE_FLAG_ENSURE_MIME_VERSION;

    panto_bytes_t wire = { NULL, 0 };
    assert(panto_doc_write_to_bytes(doc, &wopts, NULL, &wire, &err) == PANTO_OK);
    assert(wire.ptr != NULL && wire.len > 0);

    panto_parse_options_t popts;
    panto_parse_options_init(&popts);
    popts.mode = PANTO_PARSE_STRICT;

    panto_doc_t *reparsed = NULL;
    panto_slice_t wire_slice = { wire.ptr, wire.len };
    assert(panto_parse_bytes(wire_slice, &popts, &reparsed, &err) == PANTO_OK);
    assert(panto_doc_parse_diagnostic_count(reparsed) == 0);

    diag_counter_t dc = { 0 };
    assert(panto_doc_validate(reparsed, on_diag, &dc, &err) == PANTO_OK);
    assert(dc.count == 0);

    const panto_part_t *rroot = panto_doc_root_const(reparsed);
    panto_smime_info_t sinfo;
    panto_smime_info_init(&sinfo);
    assert(panto_smime_inspect_part(rroot, &sinfo, &err) == PANTO_OK);
    assert(sinfo.kind == PANTO_SMIME_MULTIPART_SIGNED);
    assert(sinfo.signed_part != NULL && sinfo.control_part != NULL);
    assert(sinfo.micalg_raw.len == 7 && memcmp(sinfo.micalg_raw.ptr, "sha-256", 7) == 0);

    panto_bytes_t extracted = { NULL, 0 };
    assert(panto_smime_signed_bytes_to_bytes(rroot, PANTO_SIGNED_BYTES_WIRE, NULL, &extracted, &err) == PANTO_OK);
    assert(extracted.len == sign_input.len);
    assert(memcmp(extracted.ptr, sign_input.ptr, sign_input.len) == 0);

    panto_wrap_pkcs7_options_t wp_opts;
    panto_wrap_pkcs7_options_init(&wp_opts);
    wp_opts.smime_type = PANTO_SMIME_TYPE_ENVELOPED_DATA;

    panto_part_t *p7m = NULL;
    assert(panto_smime_wrap_pkcs7_mime(doc, sig_slice, &wp_opts, &p7m, &err) == PANTO_OK);

    panto_smime_info_t p7_info;
    panto_smime_info_init(&p7_info);
    assert(panto_smime_inspect_part(p7m, &p7_info, &err) == PANTO_OK);
    assert(p7_info.kind == PANTO_SMIME_PKCS7_MIME);
    assert(p7_info.smime_type == PANTO_SMIME_TYPE_ENVELOPED_DATA);
    assert(panto_part_destroy(p7m, &err) == PANTO_OK);

    panto_bytes_free(NULL, extracted);
    panto_bytes_free(NULL, wire);
    panto_bytes_free(NULL, sign_input);
    panto_doc_destroy(reparsed);
    panto_doc_destroy(doc);
}

static void test_hp_c_flow(void) {
    panto_error_t err;
    panto_error_init(&err);

    panto_doc_t *doc = NULL;
    assert(panto_doc_new(NULL, PANTO_PART_LEAF, &doc, &err) == PANTO_OK);
    panto_part_t *root = panto_doc_root(doc);

    assert(panto_part_header_set(root, slice_from_cstr("Content-Type"), slice_from_cstr("text/plain; charset=utf-8"), &err) == PANTO_OK);
    assert(panto_part_set_body_decoded(root, slice_from_cstr("Secret body text."), PANTO_CTE_AUTO, &err) == PANTO_OK);

    panto_hp_header_t orig_headers[2];
    orig_headers[0].struct_size = sizeof(panto_hp_header_t);
    orig_headers[0].name = slice_from_cstr("Subject");
    orig_headers[0].value = slice_from_cstr("Confidential");
    orig_headers[1].struct_size = sizeof(panto_hp_header_t);
    orig_headers[1].name = slice_from_cstr("From");
    orig_headers[1].value = slice_from_cstr("alice@example.com");

    panto_hp_header_t outer_headers[1];
    outer_headers[0].struct_size = sizeof(panto_hp_header_t);
    outer_headers[0].name = slice_from_cstr("From");
    outer_headers[0].value = slice_from_cstr("alice@example.com");

    panto_hp_compose_options_t hc_opts;
    panto_hp_compose_options_init(&hc_opts);
    hc_opts.is_encrypted = true;
    hc_opts.orig_headers = orig_headers;
    hc_opts.orig_header_count = 2;
    hc_opts.outer_headers = outer_headers;
    hc_opts.outer_header_count = 1;
    hc_opts.add_plain_legacy_display = true;

    assert(panto_hp_compose_payload(root, &hc_opts, &err) == PANTO_OK);

    panto_hp_info_t hinfo;
    panto_hp_info_init(&hinfo);
    assert(panto_hp_inspect_payload(root, true, true, &hinfo, &err) == PANTO_OK);
    assert(hinfo.mode == PANTO_HP_CIPHER);
    assert(hinfo.protected_headers_part == root);
    assert(hinfo.body_part == root);
    assert(hinfo.has_hp_outer == true);

    assert(panto_hp_header_protection_state(
        root, NULL, slice_from_cstr("Subject"), slice_from_cstr("Confidential"), true, true
    ) == PANTO_HP_STATE_SIGNED_AND_ENCRYPTED);
    assert(panto_hp_header_protection_state(
        root, NULL, slice_from_cstr("From"), slice_from_cstr("alice@example.com"), true, true
    ) == PANTO_HP_STATE_SIGNED_ONLY);
    assert(panto_hp_header_protection_state(
        root, NULL, slice_from_cstr("X-Other"), slice_from_cstr("foo"), true, true
    ) == PANTO_HP_STATE_UNPROTECTED);

    assert(panto_hp_part_has_legacy_display(root, true) == true);
    assert(panto_hp_part_has_legacy_display(root, false) == false);

    panto_bytes_t decoded = { NULL, 0 };
    assert(panto_part_decode_body_to_bytes(root, NULL, &decoded, &err) == PANTO_OK);
    panto_slice_t dec_slice = { decoded.ptr, decoded.len };
    panto_slice_t stripped = panto_hp_strip_plain_legacy_display(dec_slice);
    assert(stripped.len == 17 && memcmp(stripped.ptr, "Secret body text.", 17) == 0);
    panto_bytes_free(NULL, decoded);

    size_t hp_idx = 0;
    assert(panto_part_header_find(root, slice_from_cstr("HP-Outer"), 0, &hp_idx) == PANTO_OK);
    panto_header_t hdr;
    hdr.struct_size = sizeof(panto_header_t);
    assert(panto_part_header_at(root, hp_idx, &hdr) == PANTO_OK);

    panto_hp_header_t parsed_outer;
    parsed_outer.struct_size = sizeof(panto_hp_header_t);
    assert(panto_hp_parse_outer_header(hdr.value, &parsed_outer) == PANTO_OK);
    assert(parsed_outer.name.len == 4 && memcmp(parsed_outer.name.ptr, "From", 4) == 0);
    assert(parsed_outer.value.len == 17 && memcmp(parsed_outer.value.ptr, "alice@example.com", 17) == 0);

    panto_doc_destroy(doc);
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

    test_smime_c_flow();
    test_hp_c_flow();
    return 0;
}
