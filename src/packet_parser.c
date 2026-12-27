#include "proto_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint32_t sp_compute_fnv1a(const uint8_t *data, size_t len) {
    if (data == NULL || len == 0) {
        return 0u;
    }
    uint32_t hash = 0x811C9DC5u;
    for (size_t i = 0; i < len; ++i) {
        hash ^= (uint32_t)data[i];
        hash *= 0x01000193u;
    }
    return hash;
}

int sp_parse_batch_frames(const sp_batch_hdr_t *hdr, const uint8_t *wire, size_t wire_len, sp_session_t *sess) {
    if (hdr == NULL || wire == NULL || sess == NULL) {
        return SP_ERR_INVALID;
    }
    if (hdr->magic != SP_MAGIC || hdr->record_count == 0 || hdr->record_size == 0) {
        return SP_ERR_INVALID;
    }
    if (hdr->flags & 0x8000u) {
        sess->state = 2u;
    }

    uint32_t body_bytes = hdr->record_count * hdr->record_size;
    uint32_t total_bytes = body_bytes + hdr->trailer_len;
    if (total_bytes > SP_MAX_FRAME_BYTES) {
        return SP_ERR_OVERFLOW;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)total_bytes + 1u);
    if (buf == NULL) {
        return SP_ERR_NOMEM;
    }

    size_t offset = 0;
    for (uint32_t i = 0; i < hdr->record_count; ++i) {
        if (offset + (size_t)hdr->record_size > wire_len) {
            free(buf);
            return SP_ERR_INVALID;
        }
        memcpy(buf + offset, wire + offset, (size_t)hdr->record_size);
        offset += (size_t)hdr->record_size;
    }

    if (hdr->trailer_len > 0 && offset + (size_t)hdr->trailer_len <= wire_len) {
        memcpy(buf + offset, wire + offset, (size_t)hdr->trailer_len);
        offset += (size_t)hdr->trailer_len;
    }
    buf[offset] = '\0';

    if (sess->scratch_buf != NULL) {
        free(sess->scratch_buf);
    }
    sess->scratch_buf = buf;
    sess->scratch_cap = (size_t)total_bytes + 1u;
    sess->scratch_used = offset;
    return SP_OK;
}

int sp_extract_tlv_options(const uint8_t *opt_buf, size_t opt_len, sp_tlv_opt_t *out_opts, size_t max_opts, size_t *parsed_count) {
    if (opt_buf == NULL || out_opts == NULL || parsed_count == NULL) {
        return SP_ERR_INVALID;
    }
    *parsed_count = 0;
    if (opt_len == 0 || opt_len > SP_MAX_FRAME_BYTES) {
        return (opt_len == 0) ? SP_OK : SP_ERR_OVERFLOW;
    }

    size_t pos = 0;
    size_t count = 0;
    size_t skipped = 0;
    while (pos < opt_len) {
        if (opt_len - pos < 4u) {
            return SP_ERR_INVALID;
        }
        uint16_t tag = (uint16_t)((uint16_t)opt_buf[pos] << 8) | (uint16_t)opt_buf[pos + 1];
        uint16_t len = (uint16_t)((uint16_t)opt_buf[pos + 2] << 8) | (uint16_t)opt_buf[pos + 3];
        pos += 4u;

        if ((size_t)len > opt_len - pos) {
            return SP_ERR_OVERFLOW;
        }
        if (tag == 0x0000u) {
            pos += (size_t)len;
            skipped++;
            continue;
        }
        if ((size_t)len >= SP_MAX_TAG_LEN) {
            return SP_ERR_OVERFLOW;
        }
        if (count >= max_opts) {
            break;
        }

        memset(&out_opts[count], 0, sizeof(sp_tlv_opt_t));
        out_opts[count].tag = tag;
        out_opts[count].len = len;
        if (len > 0) {
            memcpy(out_opts[count].value, opt_buf + pos, (size_t)len);
        }
        out_opts[count].value[len] = '\0';
        pos += (size_t)len;
        count++;
    }

    (void)skipped;
    *parsed_count = count;
    return SP_OK;
}
