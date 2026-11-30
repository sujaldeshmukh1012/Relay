#include "relay/relay_fabric.h"
#include "relay/relay_crypto.h"
#include <string.h>

uint32_t relay_crc32c(const void *p, size_t n) {
  const uint8_t *b = p; uint32_t z = 0xFFFFFFFFu;
  while (n--) { z ^= *b++; for (int i = 0; i < 8; i++) z = (z >> 1) ^ (0x82F63B78u & (uint32_t)-(int32_t)(z & 1)); }
  return ~z;
}
uint32_t relay_session_id(const uint8_t a[32], const uint8_t b[32]) {
  uint8_t t[64], h[32]; memcpy(t, a, 32); memcpy(t + 32, b, 32); relay_sha256(t, 64, h);
  return ((uint32_t)h[0] << 24) | ((uint32_t)h[1] << 16) | ((uint32_t)h[2] << 8) | h[3];
}
void relay_transfer_id(const uint8_t oid[32], const uint8_t dev[32], uint32_t sid, uint8_t tid[16]) {
  uint8_t t[68], h[32]; memcpy(t, oid, 32); memcpy(t + 32, dev, 32);
  t[64] = (uint8_t)(sid >> 24); t[65] = (uint8_t)(sid >> 16); t[66] = (uint8_t)(sid >> 8); t[67] = (uint8_t)sid;
  relay_sha256(t, 68, h); memcpy(tid, h, 16);
}
static void p32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t g32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

size_t relay_frame_encode(const relay_frame *f, uint8_t *o, size_t cap) {
  size_t need = RELAY_FRAME_HDR + f->length + 32; if (cap < need) return 0;
  o[0] = 'R'; o[1] = 'L'; o[2] = 1; o[3] = f->flags; p32(o + 4, f->session_id); memcpy(o + 8, f->tid, 16); memcpy(o + 24, f->oid, 32);
  p32(o + 56, f->total); p32(o + 60, f->offset); o[64] = (uint8_t)(f->length >> 8); o[65] = (uint8_t)f->length;
  p32(o + 66, relay_crc32c(o, 66)); memcpy(o + 70, f->payload, f->length); relay_sha256(f->payload, f->length, o + 70 + f->length);
  return need;
}
int relay_frame_decode(const uint8_t *b, size_t n, uint32_t max_total, relay_frame *f) {
  if (n < RELAY_FRAME_HDR + 32) return RELAY_E_FRAGMENT_INTEGRITY_FAILED;
  if (b[0] != 'R' || b[1] != 'L' || b[2] != 1) return RELAY_E_FRAGMENT_INTEGRITY_FAILED;
  if (relay_crc32c(b, 66) != g32(b + 66)) return RELAY_E_FRAGMENT_INTEGRITY_FAILED;
  if (b[3] & 0xF8) return RELAY_E_FRAGMENT_INTEGRITY_FAILED;
  f->flags = b[3]; f->session_id = g32(b + 4); memcpy(f->tid, b + 8, 16); memcpy(f->oid, b + 24, 32);
  f->total = g32(b + 56); f->offset = g32(b + 60); f->length = (uint16_t)((b[64] << 8) | b[65]);
  if (f->total > max_total) return RELAY_E_OBJECT_TOO_LARGE;                 /* checked before any buffering */
  if (n != (size_t)RELAY_FRAME_HDR + f->length + 32) return RELAY_E_FRAGMENT_INTEGRITY_FAILED;
  if ((uint64_t)f->offset + f->length > f->total || f->length == 0) return RELAY_E_FRAGMENT_INTEGRITY_FAILED;
  uint8_t h[32]; f->payload = b + RELAY_FRAME_HDR; relay_sha256(f->payload, f->length, h);
  if (memcmp(h, b + RELAY_FRAME_HDR + f->length, 32)) return RELAY_E_FRAGMENT_INTEGRITY_FAILED;
  return 0;
}

/* ------------------------------ segmentation ------------------------------ */
void relay_seg_tx_init(relay_seg_tx *s) { memset(s, 0, sizeof *s); }
int relay_seg_tx_begin(relay_seg_tx *s, const uint8_t *d, size_t len, size_t att) {
  if (att < RELAY_MIN_ATT_VALUE || len == 0) return RELAY_E_LIMIT_EXCEEDED;
  size_t pl = att - RELAY_SEG_HDR, cnt = (len + pl - 1) / pl; if (cnt > 255) return RELAY_E_LIMIT_EXCEEDED;
  s->data = d; s->len = len; s->off = 0; s->idx = 0; s->count = (uint8_t)cnt; s->att = att; s->seq = s->next_seq++; s->active = true; return 0;
}
size_t relay_seg_tx_next(relay_seg_tx *s, uint8_t *out) {
  if (!s->active) return 0;
  size_t pl = s->att - RELAY_SEG_HDR, n = s->len - s->off < pl ? s->len - s->off : pl;
  out[0] = (uint8_t)((s->idx == 0 ? 1 : 0) | (s->idx == s->count - 1 ? 2 : 0)); out[1] = (uint8_t)(s->seq >> 8); out[2] = (uint8_t)s->seq;
  out[3] = s->idx; out[4] = s->count; memcpy(out + 5, s->data + s->off, n); s->off += n; s->idx++;
  if (s->idx == s->count) s->active = false;
  return n + RELAY_SEG_HDR;
}
void relay_seg_rx_init(relay_seg_rx *s, uint8_t *buf, size_t cap) { memset(s, 0, sizeof *s); s->buf = buf; s->cap = cap; }
int relay_seg_rx_push(relay_seg_rx *s, const uint8_t *g, size_t n, const uint8_t **val, size_t *vn) {
  if (n < RELAY_SEG_HDR + 1) { s->active = false; return -RELAY_E_FRAGMENT_INTEGRITY_FAILED; }
  uint8_t fl = g[0]; uint16_t seq = (uint16_t)((g[1] << 8) | g[2]); uint8_t idx = g[3], cnt = g[4]; size_t pl = n - RELAY_SEG_HDR;
  if ((fl & 0xFC) || cnt == 0 || idx >= cnt || ((fl & 1) != 0) != (idx == 0) || ((fl & 2) != 0) != (idx == cnt - 1)) { s->active = false; return -RELAY_E_FRAGMENT_INTEGRITY_FAILED; }
  if (idx == 0) { s->active = true; s->len = 0; s->seq = seq; s->count = cnt; s->next_idx = 0; }  /* new value replaces any partial one */
  else if (!s->active || seq != s->seq || cnt != s->count || idx != s->next_idx) { s->active = false; return -RELAY_E_FRAGMENT_INTEGRITY_FAILED; }
  if (s->len + pl > s->cap) { s->active = false; return -RELAY_E_LIMIT_EXCEEDED; }
  memcpy(s->buf + s->len, g + RELAY_SEG_HDR, pl); s->len += pl; s->next_idx++;
  if (s->next_idx == s->count) { s->active = false; *val = s->buf; *vn = s->len; return 1; }
  return 0;
}

/* ------------------------------ status ------------------------------ */
int relay_status_encode(const relay_status *s, uint8_t *out, size_t cap, size_t *n) {
  relay_w w; relay_w_init(&w, out, cap);
  relay_w_map(&w, 4); relay_w_uint(&w, 0); relay_w_uint(&w, s->session_id); relay_w_uint(&w, 1); relay_w_uint(&w, s->credit);
  relay_w_uint(&w, 2); relay_w_uint(&w, s->max_concurrent); relay_w_uint(&w, 3); relay_w_arr(&w, s->nacks);
  for (int i = 0; i < s->nacks; i++) {
    const relay_sack *a = &s->acks[i]; relay_w_arr(&w, 3); relay_w_bstr(&w, a->tid, 16); relay_w_uint(&w, a->contiguous);
    relay_w_arr(&w, a->nmissing); for (uint32_t j = 0; j < a->nmissing; j++) { relay_w_arr(&w, 2); relay_w_uint(&w, a->miss[j][0]); relay_w_uint(&w, a->miss[j][1]); }
  }
  if (w.ovf) return RELAY_L_BUFFER;
  *n = w.len;
  return 0;
}
int relay_status_decode(const uint8_t *b, size_t n, relay_status *s) {
  int rc = relay_cbor_validate(b, n, 0); if (rc) return rc;
  relay_cur c = relay_cur_make(b, n); size_t m, k; uint64_t u; const uint8_t *p; size_t pn; memset(s, 0, sizeof *s);
  if (!rc_map(&c, &m) || m != 4) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(&c, &u) || u != 0 || !rc_uint(&c, &u) || u > 0xFFFFFFFFu) return RELAY_E_INVALID_OBJECT;
  s->session_id = (uint32_t)u;
  if (!rc_uint(&c, &u) || u != 1 || !rc_uint(&c, &u)) return RELAY_E_INVALID_OBJECT;
  s->credit = u;
  if (!rc_uint(&c, &u) || u != 2 || !rc_uint(&c, &u) || u > 255) return RELAY_E_INVALID_OBJECT;
  s->max_concurrent = (uint32_t)u;
  if (!rc_uint(&c, &u) || u != 3 || !rc_arr(&c, &k) || k > 32) return RELAY_E_INVALID_OBJECT;
  for (size_t i = 0; i < k; i++) {
    relay_sack t; size_t a, r; memset(&t, 0, sizeof t);
    if (!rc_arr(&c, &a) || a != 3 || !rc_bstr(&c, &p, &pn) || pn != 16) return RELAY_E_INVALID_OBJECT;
    memcpy(t.tid, p, 16);
    if (!rc_uint(&c, &u) || u > 0xFFFFFFFFu) return RELAY_E_INVALID_OBJECT;
    t.contiguous = (uint32_t)u;
    if (!rc_arr(&c, &r)) return RELAY_E_INVALID_OBJECT;
    uint64_t prev = 0;
    for (size_t j = 0; j < r; j++) {
      uint64_t x, y; if (!rc_arr(&c, &a) || a != 2 || !rc_uint(&c, &x) || !rc_uint(&c, &y) || x >= y || (j && x < prev)) return RELAY_E_INVALID_OBJECT;
      prev = y; if (j < RELAY_MAX_RANGES) { t.miss[j][0] = (uint32_t)x; t.miss[j][1] = (uint32_t)y; t.nmissing = (uint32_t)j + 1; }
    }
    if (i < 2) { s->acks[i] = t; s->nacks = (uint8_t)(i + 1); }   /* MIP-1: one inbound transfer; extras are parsed and dropped */
  }
  return 0;
}

/* ------------------------------ inbound transfer ------------------------------ */
void relay_xfer_rx_init(relay_xfer_rx *x, uint32_t max_total, relay_persist_fn pf, void *pu) { memset(x, 0, offsetof(relay_xfer_rx, buf)); x->max_total = max_total; x->persist = pf; x->pu = pu; }
void relay_xfer_rx_abort(relay_xfer_rx *x) { x->active = false; x->nr = 0; x->durable = 0; }
void relay_xfer_rx_grant(relay_xfer_rx *x, uint32_t more) { uint64_t c = (uint64_t)x->credit + more; x->credit = c > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)c; }
static uint32_t covered(const relay_xfer_rx *x, uint32_t s, uint32_t e) {
  uint32_t c = 0; for (int i = 0; i < x->nr; i++) { uint32_t a = x->r[i][0] > s ? x->r[i][0] : s, b = x->r[i][1] < e ? x->r[i][1] : e; if (b > a) c += b - a; } return c;
}
static void add_range(relay_xfer_rx *x, uint32_t s, uint32_t e) {
  uint32_t t[RELAY_MAX_RANGES + 1][2]; int n = 0; bool placed = false;
  for (int i = 0; i < x->nr; i++) {
    if (x->r[i][1] < s) { t[n][0] = x->r[i][0]; t[n++][1] = x->r[i][1]; }
    else if (x->r[i][0] > e) { if (!placed) { t[n][0] = s; t[n++][1] = e; placed = true; } t[n][0] = x->r[i][0]; t[n++][1] = x->r[i][1]; }
    else { if (x->r[i][0] < s) s = x->r[i][0]; if (x->r[i][1] > e) e = x->r[i][1]; }
  }
  if (!placed) { t[n][0] = s; t[n++][1] = e; }
  /* keep sorted: insertion order above preserves order */
  if (n > RELAY_MAX_RANGES) n = RELAY_MAX_RANGES;   /* bounded metadata; extra gaps are re-requested via contiguous offset */
  memcpy(x->r, t, (size_t)n * sizeof t[0]); x->nr = (uint8_t)n;
  x->durable = (x->nr && x->r[0][0] == 0) ? x->r[0][1] : 0;
}
int relay_xfer_rx_resume(relay_xfer_rx *x, uint32_t sid, const uint8_t tid[16], const uint8_t oid[32], uint32_t total, const uint8_t *prefix, uint32_t n) {
  if (total > x->max_total || n > total) return RELAY_E_OBJECT_TOO_LARGE;
  x->active = true; x->session_id = sid; memcpy(x->tid, tid, 16); memcpy(x->oid, oid, 32); x->total = total; x->nr = 0; x->durable = 0;
  if (n) { if (prefix != x->buf) memcpy(x->buf, prefix, n); x->r[0][0] = 0; x->r[0][1] = n; x->nr = 1; x->durable = n; }
  return 0;
}
int relay_xfer_rx_frame(relay_xfer_rx *x, const relay_frame *f) {
  if (!x->active) {
    if (f->total > x->max_total) return RELAY_E_OBJECT_TOO_LARGE;
    x->active = true; x->session_id = f->session_id; memcpy(x->tid, f->tid, 16); memcpy(x->oid, f->oid, 32); x->total = f->total; x->nr = 0; x->durable = 0;
  } else if (f->session_id != x->session_id || memcmp(f->tid, x->tid, 16) || memcmp(f->oid, x->oid, 32) || f->total != x->total) {
    return RELAY_E_FLOW_CONTROL_VIOLATION;                          /* second concurrent transfer / identity change */
  }
  uint32_t s = f->offset, e = f->offset + f->length, cov = covered(x, s, e), fresh = f->length - cov;
  if (cov) {  /* overlap allowed only when bytes match */
    for (int i = 0; i < x->nr; i++) {
      uint32_t a = x->r[i][0] > s ? x->r[i][0] : s, b = x->r[i][1] < e ? x->r[i][1] : e;
      if (b > a && memcmp(x->buf + a, f->payload + (a - s), b - a)) { relay_xfer_rx_abort(x); return RELAY_E_FRAGMENT_INTEGRITY_FAILED; }
    }
  }
  if (fresh == 0) return x->nr == 1 && x->r[0][0] == 0 && x->r[0][1] == x->total ? 1 : 0;   /* duplicate: idempotent, no credit */
  if (fresh > x->credit) return RELAY_E_FLOW_CONTROL_VIOLATION;       /* initial credit is zero */
  memcpy(x->buf + s, f->payload, f->length);
  if (x->persist && x->persist(x->pu, x->tid, x->oid, x->total, s, f->payload, f->length) != 0) return RELAY_L_FAULT;  /* checkpoint before counting */
  x->credit -= fresh; add_range(x, s, e);
  return (x->nr == 1 && x->r[0][0] == 0 && x->r[0][1] == x->total) ? 1 : 0;
}
void relay_xfer_rx_sack(const relay_xfer_rx *x, relay_sack *s) {
  memset(s, 0, sizeof *s); memcpy(s->tid, x->tid, 16); s->contiguous = x->durable;
  uint32_t pos = x->durable;
  for (int i = 0; i < x->nr; i++) { if (x->r[i][0] == 0) continue; if (x->r[i][0] > pos && s->nmissing < RELAY_MAX_RANGES) { s->miss[s->nmissing][0] = pos; s->miss[s->nmissing][1] = x->r[i][0]; s->nmissing++; } pos = x->r[i][1]; }
}

/* ------------------------------ outbound transfer ------------------------------ */
void relay_xfer_tx_begin(relay_xfer_tx *x, uint32_t sid, const uint8_t dev[32], const uint8_t oid[32], const uint8_t *rec, uint32_t total, uint32_t frag, uint32_t resume_off) {
  memset(x, 0, sizeof *x); x->active = true; x->session_id = sid; memcpy(x->oid, oid, 32); relay_transfer_id(oid, dev, sid, x->tid);
  x->rec = rec; x->total = total; x->frag = frag; x->next = resume_off > total ? 0 : resume_off; x->hi = x->next; x->retransmit = false;
}
size_t relay_xfer_tx_next(relay_xfer_tx *x, uint8_t *out, size_t cap) {
  if (!x->active || x->next >= x->total) return 0;
  uint32_t len = x->total - x->next < x->frag ? x->total - x->next : x->frag;
  /* bytes below the high-water mark were already paid for with credit (the receiver consumes credit only for NEW bytes) */
  bool paid = x->retransmit && x->next + len <= x->hi;
  if (!paid && x->first_sent + len > x->credit_limit) return 0;       /* first-time bytes only while first_sent+len <= credit_bytes (cumulative) */
  relay_frame f; f.flags = (uint8_t)((x->next == 0 ? RELAY_FF_FIRST : 0) | (x->next + len == x->total ? RELAY_FF_FINAL : 0) | (x->retransmit ? RELAY_FF_RETRANSMIT : 0));
  f.session_id = x->session_id; memcpy(f.tid, x->tid, 16); memcpy(f.oid, x->oid, 32); f.total = x->total; f.offset = x->next; f.length = (uint16_t)len; f.payload = x->rec + x->next;
  size_t n = relay_frame_encode(&f, out, cap); if (!n) return 0;
  if (!paid) x->first_sent += len;
  x->next += len; if (x->next > x->hi) { x->hi = x->next; x->retransmit = false; }
  if (x->next >= x->total) x->active = false;
  return n;
}
