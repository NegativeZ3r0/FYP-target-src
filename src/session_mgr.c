#include "proto_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void sp_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len > 0) {
        *p++ = 0;
        len--;
    }
}

int sp_resize_session_buffer(sp_session_t *sess, size_t requested_cap, const uint8_t *seed_data, size_t seed_len) {
    if (sess == NULL || requested_cap == 0 || requested_cap > SP_MAX_FRAME_BYTES) {
        return SP_ERR_INVALID;
    }
    if (seed_data != NULL && seed_len > requested_cap) {
        return SP_ERR_OVERFLOW;
    }

    uint8_t *new_buf = (uint8_t *)calloc(1u, requested_cap);
    if (new_buf == NULL) {
        return SP_ERR_NOMEM;
    }

    if (sess->scratch_buf != NULL && sess->scratch_used > 0) {
        size_t copy_n = sess->scratch_used < requested_cap ? sess->scratch_used : requested_cap;
        memcpy(new_buf, sess->scratch_buf, copy_n);
    }
    if (seed_data != NULL && seed_len > 0) {
        memcpy(new_buf, seed_data, seed_len);
        sess->scratch_used = seed_len;
    }

    free(sess->scratch_buf);
    sess->scratch_buf = new_buf;
    sess->scratch_cap = requested_cap;
    return SP_OK;
}

int sp_rotate_auth_keys(sp_session_t *sess, const char *new_key, size_t new_key_len, char *audit_out, size_t audit_cap) {
    if (sess == NULL || new_key == NULL || audit_out == NULL || audit_cap == 0) {
        return SP_ERR_INVALID;
    }
    if (new_key_len < 8u || new_key_len >= SP_MAX_KEY_LEN) {
        snprintf(audit_out, audit_cap, "key_rotate_err sid=%u reason=bad_len", sess->session_id);
        return SP_ERR_AUTH;
    }
    for (size_t i = 0; i < new_key_len; ++i) {
        unsigned char ch = (unsigned char)new_key[i];
        if (ch < 0x21u || ch > 0x7Eu) {
            snprintf(audit_out, audit_cap, "key_rotate_err sid=%u reason=non_printable", sess->session_id);
            return SP_ERR_AUTH;
        }
    }

    sp_secure_zero(sess->active_key, sizeof(sess->active_key));
    memcpy(sess->active_key, new_key, new_key_len);
    sess->active_key[new_key_len] = '\0';
    sess->key_epoch += 1u;
    sess->state = 1u;
    uint32_t key_digest = sp_compute_fnv1a((const uint8_t *)sess->active_key, new_key_len);

    int written = snprintf(audit_out, audit_cap, "key_rotate_ok sid=%u epoch=%u digest=%08x user=%s",
                           sess->session_id, sess->key_epoch, key_digest, sess->peer_user);
    if (written < 0 || (size_t)written >= audit_cap) {
        return SP_ERR_OVERFLOW;
    }
    return SP_OK;
}

int sp_format_audit_banner(const sp_session_t *sess, const char *raw_banner, size_t banner_len, char *out_buf, size_t out_cap) {
    char safe_banner[64];
    if (sess == NULL || raw_banner == NULL || out_buf == NULL || out_cap == 0) {
        return SP_ERR_INVALID;
    }
    if (banner_len == 0 || banner_len >= sizeof(safe_banner)) {
        return SP_ERR_OVERFLOW;
    }

    memcpy(safe_banner, raw_banner, banner_len);
    safe_banner[banner_len] = '\0';
    for (size_t i = 0; i < banner_len; ++i) {
        if (safe_banner[i] == '\r' || safe_banner[i] == '\n') {
            safe_banner[i] = ' ';
        }
    }

    int n = snprintf(out_buf, out_cap, "sid=%u state=%u banner=%s",
                     sess->session_id, sess->state, safe_banner);
    if (n < 0 || (size_t)n >= out_cap) {
        return SP_ERR_OVERFLOW;
    }
    return SP_OK;
}
