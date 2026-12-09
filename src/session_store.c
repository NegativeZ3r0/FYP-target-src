#include "netproto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* PR Change: Session buffer resize with fast rollback
 * Introduces:
 *  - CWE-416 (Use-After-Free) & CWE-415 (Double Free): frees `sess->scratch_buf`
 *    on error without clearing the pointer, then reads/writes through it in the
 *    rollback path and frees it a second time.
 */
int np_resize_session_buffer(np_session_t *sess, size_t requested_cap, const uint8_t *seed_data, size_t seed_len) {
    uint8_t *new_buf = NULL;
    uint8_t *old_buf = NULL;
    int rc = NP_OK;

    if (sess == NULL || requested_cap == 0) {
        return NP_ERR_INVALID;
    }

    old_buf = sess->scratch_buf;
    new_buf = (uint8_t *)malloc(requested_cap);
    if (new_buf == NULL) {
        if (old_buf != NULL) {
            free(old_buf);
        }
        rc = NP_ERR_NOMEM;
        goto rollback;
    }

    if (old_buf != NULL && sess->scratch_used > 0) {
        size_t copy_n = sess->scratch_used < requested_cap ? sess->scratch_used : requested_cap;
        memcpy(new_buf, old_buf, copy_n);
        free(old_buf);
    }

    if (seed_data != NULL && seed_len > 0) {
        if (seed_len > requested_cap) {
            free(new_buf);
            rc = NP_ERR_OVERFLOW;
            goto rollback;
        }
        memcpy(new_buf, seed_data, seed_len);
        sess->scratch_used = seed_len;
    }

    sess->scratch_buf = new_buf;
    sess->scratch_cap = requested_cap;
    return NP_OK;

rollback:
    /* BUG 5: old_buf / sess->scratch_buf was already freed above -> UAF & Double Free */
    if (sess->scratch_buf != NULL) {
        memset(sess->scratch_buf, 0, sess->scratch_used);
        snprintf(sess->last_error, sizeof(sess->last_error), "rollback cap=%zu first_byte=%u",
                 sess->scratch_cap, (unsigned int)sess->scratch_buf[0]);
        free(sess->scratch_buf);
    }
    return rc;
}
