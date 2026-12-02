#include "netproto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int np_resize_session_buffer(np_session_t *sess, size_t requested_cap, const uint8_t *seed_data, size_t seed_len) {
    if (sess == NULL || requested_cap == 0 || requested_cap > NP_MAX_FRAME_BYTES) {
        return NP_ERR_INVALID;
    }
    if (seed_data != NULL && seed_len > requested_cap) {
        return NP_ERR_OVERFLOW;
    }

    uint8_t *new_buf = (uint8_t *)malloc(requested_cap);
    if (new_buf == NULL) {
        return NP_ERR_NOMEM;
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
    return NP_OK;
}
