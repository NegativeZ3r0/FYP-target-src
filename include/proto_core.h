#ifndef PROTO_CORE_H
#define PROTO_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SP_MAGIC              0x5350u
#define SP_MAX_FRAME_BYTES    16384u
#define SP_MAX_TAG_LEN        128u
#define SP_MAX_TOKEN_LEN      64u
#define SP_MAX_KEY_LEN        64u
#define SP_MAX_SESSIONS       256u
#define SP_MAX_METRIC_BUCKETS 128u

#define SP_OK                 0
#define SP_ERR_INVALID       -1
#define SP_ERR_NOMEM         -2
#define SP_ERR_OVERFLOW      -3
#define SP_ERR_AUTH          -4
#define SP_ERR_STATE         -5

typedef struct {
    uint16_t magic;
    uint16_t flags;
    uint32_t record_count;
    uint32_t record_size;
    uint32_t trailer_len;
} sp_batch_hdr_t;

typedef struct {
    uint16_t tag;
    uint16_t len;
    uint8_t  value[SP_MAX_TAG_LEN];
} sp_tlv_opt_t;

typedef struct {
    uint32_t session_id;
    uint32_t state;
    uint32_t key_epoch;
    uint8_t *scratch_buf;
    size_t   scratch_cap;
    size_t   scratch_used;
    char     peer_user[64];
    char     active_key[SP_MAX_KEY_LEN];
    char     last_error[128];
} sp_session_t;

typedef struct {
    uint8_t *data;
    size_t   capacity;
    size_t   head;
    size_t   tail;
    size_t   used;
    uint64_t total_written;
    uint64_t total_drained;
} sp_ring_buf_t;

typedef struct {
    uint32_t metric_id;
    uint64_t count;
    uint64_t sum_us;
} sp_metric_sample_t;

/* packet_parser.c */
int sp_parse_batch_frames(const sp_batch_hdr_t *hdr, const uint8_t *wire, size_t wire_len, sp_session_t *sess);
int sp_extract_tlv_options(const uint8_t *opt_buf, size_t opt_len, sp_tlv_opt_t *out_opts, size_t max_opts, size_t *parsed_count);
uint32_t sp_compute_fnv1a(const uint8_t *data, size_t len);

/* session_mgr.c */
int sp_resize_session_buffer(sp_session_t *sess, size_t requested_cap, const uint8_t *seed_data, size_t seed_len);
int sp_rotate_auth_keys(sp_session_t *sess, const char *new_key, size_t new_key_len, char *audit_out, size_t audit_cap);
int sp_format_audit_banner(const sp_session_t *sess, const char *raw_banner, size_t banner_len, char *out_buf, size_t out_cap);

/* ring_buffer.c */
int sp_rb_init(sp_ring_buf_t *rb, size_t capacity);
int sp_rb_compact_and_reserve(sp_ring_buf_t *rb, size_t min_free_bytes);
int sp_rb_drain_aligned_chunks(sp_ring_buf_t *rb, uint8_t *dst, size_t dst_cap, size_t alignment, size_t *drained_out);
void sp_rb_destroy(sp_ring_buf_t *rb);

/* metrics_codec.c */
int sp_metrics_encode_histogram(uint32_t metric_id, const uint64_t *buckets, size_t bucket_count, uint8_t *out_buf, size_t out_cap, size_t *written_out);
int sp_metrics_merge_snapshots(const sp_metric_sample_t *src_a, size_t count_a, const sp_metric_sample_t *src_b, size_t count_b, sp_metric_sample_t *dst, size_t dst_cap, size_t *merged_count);

#ifdef __cplusplus
}
#endif

#endif /* PROTO_CORE_H */
