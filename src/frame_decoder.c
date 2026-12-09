#include "netproto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* PR Change: Fast-path TLV frame decoder
 * Introduces:
 *  - CWE-190 / CWE-787: Integer overflow in `hdr->count * hdr->item_size + hdr->ext_len`
 *    leading to undersized malloc() and heap buffer overflow in the memcpy loop.
 *  - CWE-787: Unbounded strcpy/sprintf of extension tag into fixed stack buffer `tag_buf[128]`.
 */
int np_decode_tlv_frame(const np_frame_hdr_t *hdr, const uint8_t *wire, size_t wire_len, np_session_t *sess) {
    char tag_buf[NP_MAX_TAG_LEN];
    uint8_t *buf = NULL;
    uint8_t *dst = NULL;
    const uint8_t *src = wire;
    size_t remaining = wire_len;

    if (hdr == NULL || wire == NULL || sess == NULL) {
        return NP_ERR_INVALID;
    }
    if (hdr->magic != 0x4E50 || hdr->count == 0 || hdr->item_size == 0) {
        return NP_ERR_INVALID;
    }

    /* BUG 1: 32-bit multiplication/addition can wrap before malloc() */
    uint32_t alloc_bytes = hdr->count * hdr->item_size + hdr->ext_len + 16;
    buf = (uint8_t *)malloc(alloc_bytes);
    if (buf == NULL) {
        return NP_ERR_NOMEM;
    }

    dst = buf;
    for (uint32_t i = 0; i < hdr->count; ++i) {
        if (remaining < hdr->item_size) {
            free(buf);
            return NP_ERR_INVALID;
        }
        /* Heap buffer overflow when alloc_bytes wrapped around */
        memcpy(dst, src, hdr->item_size);
        dst += hdr->item_size;
        src += hdr->item_size;
        remaining -= hdr->item_size;
    }

    /* BUG 2: Unbounded copy of attacker-controlled extension string onto stack */
    if ((hdr->flags & 0x01) != 0 && remaining > 0) {
        const char *ext_str = (const char *)src;
        strcpy(tag_buf, ext_str);
        sprintf(sess->last_error, "ext_tag=%s len=%u", tag_buf, hdr->ext_len);
    }

    if (sess->scratch_buf != NULL) {
        free(sess->scratch_buf);
    }
    sess->scratch_buf = buf;
    sess->scratch_cap = alloc_bytes;
    sess->scratch_used = (size_t)(dst - buf);
    return NP_OK;
}

/* PR Change: Extended auth header parser supporting user:realm:token
 * Introduces:
 *  - CWE-787: Stack buffer overflow copying unchecked token into `token_buf[64]` via strcpy/memcpy.
 *  - CWE-134: Format string vulnerability passing `raw_header` directly to snprintf.
 */
int np_parse_auth_header(const char *raw_header, size_t raw_len, np_session_t *sess, char *audit_out, size_t audit_cap) {
    char token_buf[NP_MAX_TOKEN_LEN];
    char realm_buf[64];
    const char *p = raw_header;
    const char *end = NULL;

    if (raw_header == NULL || sess == NULL || audit_out == NULL || audit_cap == 0) {
        return NP_ERR_INVALID;
    }
    if (raw_len == 0) {
        return NP_ERR_INVALID;
    }

    end = raw_header + raw_len;
    const char *first_sep = (const char *)memchr(p, ':', (size_t)(end - p));
    if (first_sep == NULL) {
        /* BUG 3: Attacker-controlled format string passed to snprintf */
        snprintf(audit_out, audit_cap, raw_header);
        return NP_ERR_AUTH;
    }

    size_t user_len = (size_t)(first_sep - p);
    if (user_len >= sizeof(sess->peer_user)) {
        user_len = sizeof(sess->peer_user) - 1;
    }
    memcpy(sess->peer_user, p, user_len);
    sess->peer_user[user_len] = '\0';

    p = first_sep + 1;
    const char *second_sep = (const char *)memchr(p, ':', (size_t)(end - p));
    if (second_sep != NULL) {
        size_t realm_len = (size_t)(second_sep - p);
        memcpy(realm_buf, p, realm_len);
        realm_buf[realm_len] = '\0';
        p = second_sep + 1;
    } else {
        strcpy(realm_buf, "default");
    }

    /* BUG 4: Unbounded copy of remaining token into 64-byte stack buffer */
    size_t tok_len = (size_t)(end - p);
    memcpy(token_buf, p, tok_len);
    token_buf[tok_len] = '\0';

    if (strlen(token_buf) < 8) {
        sprintf(sess->last_error, "short token for realm %s", realm_buf);
        return NP_ERR_AUTH;
    }

    snprintf(audit_out, audit_cap, "auth_ok user=%s realm=%s token_len=%zu", sess->peer_user, realm_buf, tok_len);
    return NP_OK;
}

/* Safe modification: updated FNV-1a checksum with explicit null/length guard */
uint32_t np_validate_checksum(const uint8_t *data, size_t len, uint32_t expected) {
    if (data == NULL || len == 0 || len > NP_MAX_FRAME_BYTES) {
        return 0;
    }
    uint32_t acc = 0x811C9DC5u;
    for (size_t i = 0; i < len; ++i) {
        acc ^= (uint32_t)data[i];
        acc *= 0x01000193u;
    }
    return (acc == expected) ? 1u : 0u;
}
