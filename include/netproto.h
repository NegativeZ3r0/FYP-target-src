#ifndef NETPROTO_H
#define NETPROTO_H

#include <stddef.h>
#include <stdint.h>

#define NP_MAX_TAG_LEN       128
#define NP_MAX_TOKEN_LEN      64
#define NP_MAX_FRAME_BYTES  8192
#define NP_MAX_SESSIONS      256

#define NP_OK                  0
#define NP_ERR_INVALID        -1
#define NP_ERR_NOMEM          -2
#define NP_ERR_OVERFLOW       -3
#define NP_ERR_AUTH           -4

typedef struct {
    uint16_t magic;
    uint16_t flags;
    uint32_t count;
    uint32_t item_size;
    uint32_t ext_len;
} np_frame_hdr_t;

typedef struct {
    uint32_t session_id;
    uint32_t state;
    uint8_t *scratch_buf;
    size_t   scratch_cap;
    size_t   scratch_used;
    char     peer_user[64];
    char     last_error[128];
} np_session_t;

int np_decode_tlv_frame(const np_frame_hdr_t *hdr, const uint8_t *wire, size_t wire_len, np_session_t *sess);
int np_parse_auth_header(const char *raw_header, size_t raw_len, np_session_t *sess, char *audit_out, size_t audit_cap);
int np_resize_session_buffer(np_session_t *sess, size_t requested_cap, const uint8_t *seed_data, size_t seed_len);
uint32_t np_validate_checksum(const uint8_t *data, size_t len, uint32_t expected);

#endif /* NETPROTO_H */
