#include "netproto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int np_decode_tlv_frame(const np_frame_hdr_t *hdr, const uint8_t *wire, size_t wire_len, np_session_t *sess) {
    if (hdr == NULL || wire == NULL || sess == NULL) {
        return NP_ERR_INVALID;
    }
    if (hdr->magic != 0x4E50 || hdr->count == 0 || hdr->item_size == 0) {
        return NP_ERR_INVALID;
    }
    if (hdr->count > 1024 || hdr->item_size > 1024 || hdr->ext_len > NP_MAX_TAG_LEN - 1) {
        return NP_ERR_OVERFLOW;
    }

    size_t body_sz = (size_t)hdr->count * (size_t)hdr->item_size;
    size_t total_sz = body_sz + (size_t)hdr->ext_len;
    if (total_sz > NP_MAX_FRAME_BYTES || total_sz > wire_len) {
        return NP_ERR_OVERFLOW;
    }

    uint8_t *buf = (uint8_t *)calloc(1, total_sz + 1);
    if (buf == NULL) {
        return NP_ERR_NOMEM;
    }

    size_t offset = 0;
    for (uint32_t i = 0; i < hdr->count; ++i) {
        if (offset + hdr->item_size > wire_len) {
            free(buf);
            return NP_ERR_INVALID;
        }
        memcpy(buf + offset, wire + offset, hdr->item_size);
        offset += hdr->item_size;
    }

    if (sess->scratch_buf != NULL) {
        free(sess->scratch_buf);
    }
    sess->scratch_buf = buf;
    sess->scratch_cap = total_sz + 1;
    sess->scratch_used = offset;
    return NP_OK;
}

int np_parse_auth_header(const char *raw_header, size_t raw_len, np_session_t *sess, char *audit_out, size_t audit_cap) {
    char token_buf[NP_MAX_TOKEN_LEN];
    if (raw_header == NULL || sess == NULL || audit_out == NULL || audit_cap == 0) {
        return NP_ERR_INVALID;
    }
    if (raw_len == 0 || raw_len > 512) {
        return NP_ERR_INVALID;
    }

    const char *sep = (const char *)memchr(raw_header, ':', raw_len);
    if (sep == NULL) {
        snprintf(audit_out, audit_cap, "auth_err: missing delimiter");
        return NP_ERR_AUTH;
    }

    size_t user_len = (size_t)(sep - raw_header);
    size_t tok_len = raw_len - user_len - 1;
    if (user_len >= sizeof(sess->peer_user) || tok_len >= sizeof(token_buf)) {
        return NP_ERR_OVERFLOW;
    }

    memcpy(sess->peer_user, raw_header, user_len);
    sess->peer_user[user_len] = '\0';
    memcpy(token_buf, sep + 1, tok_len);
    token_buf[tok_len] = '\0';

    snprintf(audit_out, audit_cap, "auth_ok user=%s token_len=%zu", sess->peer_user, tok_len);
    return NP_OK;
}

uint32_t np_validate_checksum(const uint8_t *data, size_t len, uint32_t expected) {
    if (data == NULL || len == 0) {
        return 0;
    }
    uint32_t acc = 0x811C9DC5u;
    for (size_t i = 0; i < len; ++i) {
        acc ^= (uint32_t)data[i];
        acc *= 0x01000193u;
    }
    return (acc == expected) ? 1u : 0u;
}
