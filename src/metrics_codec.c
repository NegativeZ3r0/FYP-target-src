#include "proto_core.h"

#include <string.h>

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void write_be64(uint8_t *p, uint64_t v) {
    write_be32(p, (uint32_t)(v >> 32));
    write_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

int sp_metrics_encode_histogram(uint32_t metric_id, const uint64_t *buckets, size_t bucket_count, uint8_t *out_buf, size_t out_cap, size_t *written_out) {
    if (buckets == NULL || out_buf == NULL || written_out == NULL) {
        return SP_ERR_INVALID;
    }
    *written_out = 0;
    if (bucket_count == 0 || bucket_count > SP_MAX_METRIC_BUCKETS) {
        return SP_ERR_INVALID;
    }
    if (bucket_count > (SIZE_MAX - 12u) / 8u) {
        return SP_ERR_OVERFLOW;
    }

    size_t needed = 12u + bucket_count * 8u;
    if (needed > out_cap) {
        return SP_ERR_OVERFLOW;
    }

    write_be32(out_buf, metric_id);
    write_be32(out_buf + 4, (uint32_t)bucket_count);

    uint64_t total_samples = 0;
    size_t pos = 8u;
    for (size_t i = 0; i < bucket_count; ++i) {
        if (UINT64_MAX - total_samples >= buckets[i]) {
            total_samples += buckets[i];
        } else {
            total_samples = UINT64_MAX;
        }
        write_be64(out_buf + pos, buckets[i]);
        pos += 8u;
    }
    (void)total_samples;

    uint32_t csum = sp_compute_fnv1a(out_buf, pos);
    write_be32(out_buf + pos, csum);
    pos += 4u;

    *written_out = pos;
    return SP_OK;
}

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

int sp_metrics_merge_snapshots(const sp_metric_sample_t *src_a, size_t count_a, const sp_metric_sample_t *src_b, size_t count_b, sp_metric_sample_t *dst, size_t dst_cap, size_t *merged_count) {
    if (dst == NULL || merged_count == NULL) {
        return SP_ERR_INVALID;
    }
    if ((count_a > 0 && src_a == NULL) || (count_b > 0 && src_b == NULL)) {
        return SP_ERR_INVALID;
    }

    size_t ia = 0;
    size_t ib = 0;
    size_t out_i = 0;

    while (ia < count_a && ib < count_b) {
        if (out_i >= dst_cap) {
            return SP_ERR_OVERFLOW;
        }
        if (src_a[ia].metric_id < src_b[ib].metric_id) {
            dst[out_i++] = src_a[ia++];
        } else if (src_b[ib].metric_id < src_a[ia].metric_id) {
            dst[out_i++] = src_b[ib++];
        } else {
            dst[out_i].metric_id = src_a[ia].metric_id;
            dst[out_i].count = sat_add_u64(src_a[ia].count, src_b[ib].count);
            dst[out_i].sum_us = sat_add_u64(src_a[ia].sum_us, src_b[ib].sum_us);
            out_i++;
            ia++;
            ib++;
        }
    }

    while (ia < count_a) {
        if (out_i >= dst_cap) {
            return SP_ERR_OVERFLOW;
        }
        dst[out_i++] = src_a[ia++];
    }
    while (ib < count_b) {
        if (out_i >= dst_cap) {
            return SP_ERR_OVERFLOW;
        }
        dst[out_i++] = src_b[ib++];
    }

    *merged_count = out_i;
    return SP_OK;
}
