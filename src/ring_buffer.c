#include "proto_core.h"

#include <stdlib.h>
#include <string.h>

int sp_rb_init(sp_ring_buf_t *rb, size_t capacity) {
    if (rb == NULL || capacity == 0 || capacity > SP_MAX_FRAME_BYTES * 4u) {
        return SP_ERR_INVALID;
    }
    uint8_t *mem = (uint8_t *)calloc(1u, capacity);
    if (mem == NULL) {
        return SP_ERR_NOMEM;
    }
    rb->data = mem;
    rb->capacity = capacity;
    rb->head = 0;
    rb->tail = 0;
    rb->used = 0;
    rb->total_written = 0;
    rb->total_drained = 0;
    return SP_OK;
}

int sp_rb_compact_and_reserve(sp_ring_buf_t *rb, size_t min_free_bytes) {
    if (rb == NULL || rb->data == NULL || rb->capacity == 0) {
        return SP_ERR_INVALID;
    }
    size_t current_free = rb->capacity - rb->used;
    if (current_free >= min_free_bytes) {
        return SP_OK;
    }
    if (rb->used > SIZE_MAX - min_free_bytes) {
        return SP_ERR_OVERFLOW;
    }

    size_t needed_cap = rb->used + min_free_bytes;
    size_t max_cap = SP_MAX_FRAME_BYTES * 8u;
    if (needed_cap > max_cap) {
        return SP_ERR_OVERFLOW;
    }
    size_t grown_cap = rb->capacity;
    while (grown_cap < needed_cap) {
        if (grown_cap > max_cap / 2u) {
            grown_cap = max_cap;
            break;
        }
        grown_cap *= 2u;
    }
    needed_cap = grown_cap;

    uint8_t *linear = (uint8_t *)calloc(1u, needed_cap);
    if (linear == NULL) {
        return SP_ERR_NOMEM;
    }

    if (rb->used > 0) {
        size_t first_chunk = rb->capacity - rb->head;
        if (first_chunk >= rb->used) {
            memcpy(linear, rb->data + rb->head, rb->used);
        } else {
            memcpy(linear, rb->data + rb->head, first_chunk);
            memcpy(linear + first_chunk, rb->data, rb->used - first_chunk);
        }
    }

    free(rb->data);
    rb->data = linear;
    rb->capacity = needed_cap;
    rb->head = 0;
    rb->tail = rb->used;
    return SP_OK;
}

int sp_rb_drain_aligned_chunks(sp_ring_buf_t *rb, uint8_t *dst, size_t dst_cap, size_t alignment, size_t *drained_out) {
    if (rb == NULL || rb->data == NULL || dst == NULL || drained_out == NULL) {
        return SP_ERR_INVALID;
    }
    *drained_out = 0;
    if (alignment == 0 || (alignment & (alignment - 1u)) != 0) {
        return SP_ERR_INVALID;
    }

    size_t limit = rb->used < dst_cap ? rb->used : dst_cap;
    size_t aligned_len = (limit / alignment) * alignment;
    if (aligned_len == 0) {
        return SP_OK;
    }

    size_t first_part = rb->capacity - rb->head;
    if (first_part >= aligned_len) {
        memcpy(dst, rb->data + rb->head, aligned_len);
    } else {
        memcpy(dst, rb->data + rb->head, first_part);
        memcpy(dst + first_part, rb->data, aligned_len - first_part);
    }

    rb->head = (rb->head + aligned_len) % rb->capacity;
    rb->used -= aligned_len;
    rb->total_drained += (uint64_t)aligned_len;
    *drained_out = aligned_len;
    return SP_OK;
}

void sp_rb_destroy(sp_ring_buf_t *rb) {
    if (rb == NULL) {
        return;
    }
    free(rb->data);
    rb->data = NULL;
    rb->capacity = 0;
    rb->head = 0;
    rb->tail = 0;
    rb->used = 0;
}
