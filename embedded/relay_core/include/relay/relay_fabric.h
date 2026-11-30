/* Fabric: 70-byte frame, CRC-32C, 5-byte BLE segmentation, credit flow control, bounded reassembly. */
#ifndef RELAY_FABRIC_H
#define RELAY_FABRIC_H
#include "relay_types.h"
#include "relay_cbor.h"

enum { RELAY_FF_FIRST = 1, RELAY_FF_FINAL = 2, RELAY_FF_RETRANSMIT = 4 };
uint32_t relay_crc32c(const void *p, size_t n);
uint32_t relay_session_id(const uint8_t ini_nonce[32], const uint8_t rsp_nonce[32]);
void relay_transfer_id(const uint8_t oid[32], const uint8_t sender_dev[32], uint32_t session_id, uint8_t tid[16]);

typedef struct { uint8_t flags; uint32_t session_id; uint8_t tid[16], oid[32]; uint32_t total, offset; uint16_t length; const uint8_t *payload; } relay_frame;
size_t relay_frame_encode(const relay_frame *f, uint8_t *out, size_t cap);   /* 0 on overflow */
/* 0, 1205 (total > max_total), 1303 (bad magic/version/flags/length/crc/sha/range) */
int relay_frame_decode(const uint8_t *b, size_t n, uint32_t max_total, relay_frame *f);

/* ---- BLE segmentation (one in-flight value per characteristic/direction) ---- */
typedef struct { const uint8_t *data; size_t len, off; uint16_t seq, next_seq; uint8_t idx, count; size_t att; bool active; } relay_seg_tx;
void relay_seg_tx_init(relay_seg_tx *s);                                   /* frame_sequence starts at 0 */
int  relay_seg_tx_begin(relay_seg_tx *s, const uint8_t *data, size_t len, size_t att_len);  /* 0 / 1206 (count>255) / 1206 att<20 */
size_t relay_seg_tx_next(relay_seg_tx *s, uint8_t *out);                   /* bytes written, 0 when finished */
typedef struct { uint8_t *buf; size_t cap, len; uint16_t seq; uint8_t next_idx, count; bool active; } relay_seg_rx;
void relay_seg_rx_init(relay_seg_rx *s, uint8_t *buf, size_t cap);
/* 1 = complete value in (*val,*n); 0 = in progress; negative = discarded value (code is -(1303|1206)) */
int  relay_seg_rx_push(relay_seg_rx *s, const uint8_t *seg, size_t n, const uint8_t **val, size_t *vn);

/* ---- Status/credit value {0:session_id,1:credit_bytes,2:max_concurrent,3:acks} ---- */
#define RELAY_MAX_RANGES 8
typedef struct { uint8_t tid[16]; uint32_t contiguous; uint32_t nmissing; uint32_t miss[RELAY_MAX_RANGES][2]; } relay_sack;
typedef struct { uint32_t session_id; uint64_t credit; uint32_t max_concurrent; uint8_t nacks; relay_sack acks[2]; } relay_status;   /* credit: CUMULATIVE (s14.2) */
int relay_status_encode(const relay_status *s, uint8_t *out, size_t cap, size_t *n);
int relay_status_decode(const uint8_t *b, size_t n, relay_status *s);       /* 0 / 1201 / 1207 / 1206 */

/* ---- inbound transfer (exactly one) ---- */
typedef int (*relay_persist_fn)(void *u, const uint8_t tid[16], const uint8_t oid[32], uint32_t total, uint32_t offset, const uint8_t *d, size_t n);
typedef struct {
  bool active; uint32_t session_id; uint8_t tid[16], oid[32]; uint32_t total; uint32_t max_total;
  uint32_t r[RELAY_MAX_RANGES][2]; uint8_t nr;            /* received ranges [start,end) sorted, merged */
  uint32_t credit;                                        /* bytes the peer may still send */
  uint32_t durable;                                       /* contiguous durable offset */
  uint8_t buf[RELAY_MAX_OBJECT_RECORD];
  relay_persist_fn persist; void *pu;
} relay_xfer_rx;
void relay_xfer_rx_init(relay_xfer_rx *x, uint32_t max_total, relay_persist_fn pf, void *pu);
void relay_xfer_rx_abort(relay_xfer_rx *x);
void relay_xfer_rx_grant(relay_xfer_rx *x, uint32_t more);
/* resume: preload durable prefix recovered from storage */
int  relay_xfer_rx_resume(relay_xfer_rx *x, uint32_t session_id, const uint8_t tid[16], const uint8_t oid[32], uint32_t total, const uint8_t *prefix, uint32_t n);
/* returns 0 accepted/in-progress, 1 complete (buf has [0,total)), or error 1303/1304/1205/1204 ; local persist failure -1 */
int relay_xfer_rx_frame(relay_xfer_rx *x, const relay_frame *f);
void relay_xfer_rx_sack(const relay_xfer_rx *x, relay_sack *s);

/* ---- outbound transfer ---- */
typedef struct { bool active; uint32_t session_id; uint8_t tid[16], oid[32]; const uint8_t *rec; uint32_t total, next, hi; uint64_t credit_limit, first_sent; uint32_t frag; bool retransmit; } relay_xfer_tx;   /* cumulative credit accounting (s14.2) */
void relay_xfer_tx_begin(relay_xfer_tx *x, uint32_t session_id, const uint8_t sender_dev[32], const uint8_t oid[32], const uint8_t *rec, uint32_t total, uint32_t frag, uint32_t resume_off);
/* next frame bytes into out (cap>=RELAY_FRAME_MAX); returns 0 when blocked on credit or finished */
size_t relay_xfer_tx_next(relay_xfer_tx *x, uint8_t *out, size_t cap);
#endif
