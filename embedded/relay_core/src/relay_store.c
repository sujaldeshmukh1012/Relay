#include "relay/relay_storage.h"
#include "relay/relay_fabric.h"   /* crc32c */
#include <string.h>

#define MAGIC 0x52534C31u /* "RSL1" */
#define HDR 16u
enum { K_OBJ = 1, K_IDX = 2, K_COMMIT = 3, K_PART = 4, K_PART_DEL = 5, K_KV = 6, K_STATE = 7, K_DEL = 8 };
#define IDX_FIXED 82u
#define MAXPAY (RELAY_MAX_OBJECT_RECORD + 64u)
#define RESERVE 512u   /* keep room so trust/identity KV updates remain possible */

static uint32_t al4(uint32_t n) { return (n + 3u) & ~3u; }
static void w32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t r32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)(v >> 32)); w32(p + 4, (uint32_t)v); }
static uint64_t r64(const uint8_t *p) { return ((uint64_t)r32(p) << 32) | r32(p + 4); }

/* ---- record I/O. One device write per record. Scratch is static: store API is single-threaded. ---- */
static uint8_t g_rec[HDR + MAXPAY + 4];
static int rec_write(relay_store *s, uint8_t kind, uint32_t txn, const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
  size_t len = an + bn; if (len > MAXPAY) return RELAY_E_OBJECT_TOO_LARGE;
  uint32_t total = HDR + al4((uint32_t)len);
  if (s->faulted) return RELAY_L_FAULT;
  if (s->wp + total > s->dev.capacity) return RELAY_E_INSUFFICIENT_STORAGE;
  memset(g_rec, 0, total);
  w32(g_rec, MAGIC); g_rec[4] = kind; g_rec[6] = (uint8_t)(len >> 8); g_rec[7] = (uint8_t)len; w32(g_rec + 8, txn);
  if (an) memcpy(g_rec + HDR, a, an);
  if (bn) memcpy(g_rec + HDR + an, b, bn);
  uint32_t crc = relay_crc32c(g_rec + 4, 8); /* kind,rsv,len,txn */
  { uint32_t c2 = relay_crc32c(g_rec + HDR, len); crc ^= c2 * 2654435761u + (uint32_t)len; }
  w32(g_rec + 12, crc);
  if (s->dev.write(s->dev.u, s->wp, g_rec, total) != 0) { s->faulted = true; return RELAY_L_FAULT; }
  s->wp += total; return 0;
}
/* returns 1 valid, 0 end/invalid. payload copied into g_rec+HDR region of caller buffer `pay` */
static int rec_read(relay_store *s, uint32_t off, uint8_t *kind, uint32_t *txn, uint8_t *pay, uint32_t *len, uint32_t *end) {
  uint8_t h[HDR];
  if (off + HDR > s->dev.capacity || s->dev.read(s->dev.u, off, h, HDR) != 0) return 0;
  if (r32(h) != MAGIC) return 0;
  uint32_t l = ((uint32_t)h[6] << 8) | h[7]; if (l > MAXPAY || off + HDR + al4(l) > s->dev.capacity) return 0;
  if (l && s->dev.read(s->dev.u, off + HDR, pay, l) != 0) return 0;
  uint32_t crc = relay_crc32c(h + 4, 8); { uint32_t c2 = relay_crc32c(pay, l); crc ^= c2 * 2654435761u + l; }
  if (crc != r32(h + 12)) return 0;
  *kind = h[4]; *txn = r32(h + 8); *len = l; *end = off + HDR + al4(l); return 1;
}

/* ---- index helpers ---- */
static int idx_pos(const relay_store *s, const uint8_t oid[32], bool *found) {
  int lo = 0, hi = s->nidx;
  while (lo < hi) { int m = (lo + hi) / 2; int c = memcmp(s->idx[m].oid, oid, 32); if (!c) { *found = true; return m; } if (c < 0) lo = m + 1; else hi = m; }
  *found = false; return lo;
}
static void idx_insert(relay_store *s, const relay_obj_info *e) {
  bool f; int p = idx_pos(s, e->oid, &f); if (f) { s->idx[p] = *e; return; }
  if (s->nidx >= RELAY_STORE_MAX_OBJECTS) return;
  memmove(&s->idx[p + 1], &s->idx[p], (size_t)(s->nidx - p) * sizeof s->idx[0]); s->idx[p] = *e; s->nidx++;
}
static void idx_remove(relay_store *s, const uint8_t oid[32]) {
  bool f; int p = idx_pos(s, oid, &f); if (!f) return;
  memmove(&s->idx[p], &s->idx[p + 1], (size_t)(s->nidx - p - 1) * sizeof s->idx[0]); s->nidx--;
}
const relay_obj_info *relay_store_find(const relay_store *s, const uint8_t oid[32]) { bool f; int p = idx_pos(s, oid, &f); return f ? &s->idx[p] : NULL; }

/* Compacting is deliberately implemented in the store rather than the flash driver: the store knows which records are live.
 * Scratch is static because the entire embedded core is single-threaded by contract. */
int relay_store_compact(relay_store *s) {
  static relay_store dst;
  static uint8_t objpay[MAXPAY], idxpay[MAXPAY], kvbuf[RELAY_KV_VALMAX], partbuf[RELAY_MAX_OBJECT_RECORD];
  relay_logdev nd; memset(&nd, 0, sizeof nd);
  if (!s || !s->dev.compact_begin || !s->dev.compact_commit) return RELAY_L_STATE;
  uint32_t old_wp = s->wp, old_count = s->compactions;
  int rc = s->dev.compact_begin(s->dev.u, &nd); if (rc) return rc;
  memset(&dst, 0, sizeof dst); dst.dev = nd;

  /* Latest committed value for each KV key. */
  for (int i = 0; i < RELAY_STORE_MAX_KV; i++) if (s->kv[i].used) {
    size_t n = 0; rc = relay_kv_get(s, s->kv[i].key, kvbuf, sizeof kvbuf, &n);
    if (rc || (rc = relay_kv_set(&dst, s->kv[i].key, kvbuf, n)) != 0) goto fail;
  }

  /* Copy the original object DATA+INDEX transaction so dependency bytes are preserved, then append the current state. */
  for (int i = 0; i < s->nidx; i++) {
    const relay_obj_info *e = &s->idx[i]; uint8_t k1, k2; uint32_t tx1, tx2, n1, n2, end1, end2;
    if (!rec_read(s, e->off, &k1, &tx1, objpay, &n1, &end1) || k1 != K_OBJ || n1 < 32 || memcmp(objpay, e->oid, 32) ||
        !rec_read(s, end1, &k2, &tx2, idxpay, &n2, &end2) || k2 != K_IDX || tx2 != tx1 || n2 < IDX_FIXED || memcmp(idxpay, e->oid, 32)) {
      rc = RELAY_L_FAULT; goto fail;
    }
    uint32_t txn = ++dst.txn, doff = dst.wp;
    if ((rc = rec_write(&dst, K_OBJ, txn, objpay, n1, NULL, 0)) != 0 ||
        (rc = rec_write(&dst, K_IDX, txn, idxpay, n2, NULL, 0)) != 0 ||
        (rc = rec_write(&dst, K_COMMIT, txn, e->oid, 32, NULL, 0)) != 0) goto fail;
    relay_obj_info ne = *e; ne.off = doff; idx_insert(&dst, &ne);
    if (e->state != idxpay[39] && (rc = relay_store_set_state(&dst, e->oid, e->state)) != 0) goto fail;
  }

  /* At most one inbound transfer exists. Preserve only its contiguous recoverable prefix. */
  if (s->part.active) {
    uint32_t n = 0, total = 0; uint8_t tid[16];
    rc = relay_store_partial_load(s, s->part.oid, partbuf, sizeof partbuf, &n, &total, tid);
    if (rc) goto fail;
    if (n && (rc = relay_store_partial_put(&dst, tid, s->part.oid, total, 0, partbuf, n)) != 0) goto fail;
  }

  if ((rc = s->dev.compact_commit(s->dev.u, &nd)) != 0) goto fail;
  dst.compactions = old_count + 1; dst.last_compacted_from = old_wp; dst.last_compacted_to = dst.wp;
  *s = dst;
  return 0;
fail:
  if (s->dev.compact_abort) s->dev.compact_abort(s->dev.u, &nd);
  return rc ? rc : RELAY_L_FAULT;
}

static int ensure_room(relay_store *s, uint32_t need, uint32_t reserve) {
  if (s->wp + need + reserve <= s->dev.capacity) return 0;
  int rc = relay_store_compact(s);
  if (rc == 0 && s->wp + need + reserve <= s->dev.capacity) return 0;
  return RELAY_E_INSUFFICIENT_STORAGE;
}

static void part_add(relay_store *s, const uint8_t *pay, uint32_t len, uint32_t loff) {
  if (len < 56) return;
  const uint8_t *tid = pay, *oid = pay + 16;
  uint32_t total = r32(pay + 48), xoff = r32(pay + 52);
  if (!s->part.active || memcmp(s->part.oid, oid, 32)) { memset(&s->part, 0, sizeof s->part); s->part.active = true; memcpy(s->part.tid, tid, 16); memcpy(s->part.oid, oid, 32); s->part.total = total; }
  if (s->part.nch < RELAY_STORE_MAX_CHUNKS) { s->part.ch[s->part.nch].xoff = xoff; s->part.ch[s->part.nch].loff = loff; s->part.ch[s->part.nch].len = (uint16_t)(len - 56); s->part.nch++; }
}
static void kv_note(relay_store *s, const uint8_t *pay, uint32_t len, uint32_t loff) {
  if (len < 1 || pay[0] == 0 || pay[0] >= RELAY_KV_KEYLEN || len < 1u + pay[0]) return;
  char key[RELAY_KV_KEYLEN] = {0}; memcpy(key, pay + 1, pay[0]); relay_kvent *slot = NULL;
  for (int i = 0; i < RELAY_STORE_MAX_KV; i++) { if (s->kv[i].used && !strcmp(s->kv[i].key, key)) { slot = &s->kv[i]; break; } if (!s->kv[i].used && !slot) slot = &s->kv[i]; }
  if (!slot) return;
  slot->used = true;
  memcpy(slot->key, key, RELAY_KV_KEYLEN);
  slot->off = loff + 1 + pay[0];
  slot->len = (uint16_t)(len - 1 - pay[0]);
}

int relay_store_open(relay_store *s, const relay_logdev *dev) {
  static uint8_t pay[MAXPAY]; uint32_t off = 0, last = 0, end = 0, len, txn; uint8_t kind;
  memset(s, 0, sizeof *s); s->dev = *dev;
  struct { bool have; uint32_t txn; uint8_t oid[32]; uint32_t doff, dsize; bool hi; relay_obj_info e; } pend; memset(&pend, 0, sizeof pend);
  uint32_t hi_end = 0;
  for (;;) {
    if (!rec_read(s, off, &kind, &txn, pay, &len, &end)) {
      if (!dev->sector) break;                                  /* byte device: first invalid record ends the log */
      uint32_t nx = (off / dev->sector + 1) * dev->sector;       /* flash: skip torn bytes, resync at the next sector start */
      if (nx >= dev->capacity) break;
      memset(&pend, 0, sizeof pend); off = nx; continue;        /* a torn txn is never completed across the hole */
    }
    hi_end = end;
    if (txn > s->txn) s->txn = txn;
    switch (kind) {
      case K_OBJ: if (len >= 32) { memset(&pend, 0, sizeof pend); pend.have = true; pend.txn = txn; memcpy(pend.oid, pay, 32); pend.doff = off; pend.dsize = len - 32; } break;
      case K_IDX: if (pend.have && pend.txn == txn && len >= IDX_FIXED && !memcmp(pend.oid, pay, 32)) {
          relay_obj_info *e = &pend.e; memcpy(e->oid, pay, 32); e->type = (uint16_t)((pay[32] << 8) | pay[33]); e->size = r32(pay + 34); e->priority = pay[38]; e->state = pay[39];
          e->protected_ = pay[40]; memcpy(e->origin, pay + 41, 32); e->seq = r64(pay + 73); e->off = pend.doff; pend.hi = true; } break;
      case K_COMMIT: if (pend.have && pend.hi && pend.txn == txn && len >= 32 && !memcmp(pend.oid, pay, 32)) { idx_insert(s, &pend.e); last = end; }
        memset(&pend, 0, sizeof pend); break;
      case K_PART: part_add(s, pay, len, off); last = end; break;
      case K_PART_DEL: if (len >= 32 && s->part.active && !memcmp(s->part.oid, pay, 32)) memset(&s->part, 0, sizeof s->part); last = end; break;
      case K_KV: kv_note(s, pay, len, off + HDR); last = end; break;
      case K_STATE: if (len >= 33) { bool f; int p = idx_pos(s, pay, &f); if (f) s->idx[p].state = pay[32]; } last = end; break;
      case K_DEL: if (len >= 32) idx_remove(s, pay); last = end; break;
      default: break;
    }
    off = end;
  }
  /* Byte device: everything after `last` (torn record or valid-but-uncommitted object records) is truncated away.
   * Flash: valid-but-uncommitted records cannot be erased individually; they stay (never committed: txn ids are unique) and
   * writing resumes at the next clean sector. */
  uint32_t keep = dev->sector ? (hi_end > last ? hi_end : last) : last;
  s->recovered_discarded = hi_end > last ? hi_end - last : 0;
  s->wp = dev->trim(dev->u, keep); if (s->wp < keep) s->wp = keep;
  return 0;
}

int relay_store_seq_check(const relay_store *s, const uint8_t origin[32], uint64_t seq, const uint8_t oid[32]) {
  for (int i = 0; i < s->nidx; i++) if (s->idx[i].seq == seq && !memcmp(s->idx[i].origin, origin, 32) && s->idx[i].type >= 256) {
    return memcmp(s->idx[i].oid, oid, 32) ? RELAY_E_REPLAY_OR_SEQUENCE_ROLLBACK : RELAY_L_DUPLICATE; }
  return 0;
}
int relay_store_evict_one(relay_store *s, uint8_t ev[32]) {
  for (int pass = 0; pass < 3; pass++)
    for (int i = 0; i < s->nidx; i++) {
      const relay_obj_info *e = &s->idx[i]; if (e->protected_) continue;
      bool ok = (pass == 0 && e->state == RELAY_OS_EXPIRED) || (pass == 1 && e->state == RELAY_OS_DEST_ACKED) || (pass == 2 && e->type == RELAY_MT_MESSAGE && e->state == RELAY_OS_DEST_ACKED);
      if (!ok) continue;
      memcpy(ev, e->oid, 32); uint8_t k[32]; memcpy(k, e->oid, 32);
      int rc = ensure_room(s, HDR + al4(32), RESERVE); if (rc) return rc;
      rc = rec_write(s, K_DEL, ++s->txn, k, 32, NULL, 0); if (rc) return rc;
      idx_remove(s, k); return 0;
    }
  return RELAY_E_INSUFFICIENT_STORAGE;
}
int relay_store_commit_object(relay_store *s, const relay_obj_meta *m, const uint8_t *rec, size_t n) {
  if (n > RELAY_MAX_OBJECT_RECORD) return RELAY_E_OBJECT_TOO_LARGE;
  if (relay_store_find(s, m->oid)) return RELAY_L_DUPLICATE;
  int sc = relay_store_seq_check(s, m->origin, m->seq, m->oid); if (sc == RELAY_E_REPLAY_OR_SEQUENCE_ROLLBACK) return sc;
  uint32_t need = (HDR + al4(32 + (uint32_t)n)) + (HDR + al4(IDX_FIXED + 32u * m->ndeps)) + (HDR + al4(32));
  if (ensure_room(s, need, RESERVE) != 0) return RELAY_E_INSUFFICIENT_STORAGE;
  if (s->nidx >= RELAY_STORE_MAX_OBJECTS) { uint8_t ev[32]; if (relay_store_evict_one(s, ev)) return RELAY_E_INSUFFICIENT_STORAGE; }
  uint32_t txn = ++s->txn, doff = s->wp; int rc;
  if ((rc = rec_write(s, K_OBJ, txn, m->oid, 32, rec, n)) != 0) return rc;                       /* 1. verified immutable bytes */
  uint8_t ix[IDX_FIXED]; memcpy(ix, m->oid, 32); ix[32] = (uint8_t)(m->type >> 8); ix[33] = (uint8_t)m->type; w32(ix + 34, (uint32_t)n);
  ix[38] = m->priority; ix[39] = RELAY_OS_STORED; ix[40] = m->protected_; memcpy(ix + 41, m->origin, 32); w64(ix + 73, m->seq); ix[81] = m->ndeps;
  if ((rc = rec_write(s, K_IDX, txn, ix, IDX_FIXED, m->deps, 32u * m->ndeps)) != 0) return rc;   /* 2/3. dedupe + sequence + dependency index */
  if ((rc = rec_write(s, K_COMMIT, txn, m->oid, 32, NULL, 0)) != 0) return rc;                   /* 4. commit marker */
  relay_obj_info e; memset(&e, 0, sizeof e); memcpy(e.oid, m->oid, 32); memcpy(e.origin, m->origin, 32); e.type = m->type; e.size = (uint32_t)n;
  e.priority = m->priority; e.state = RELAY_OS_STORED; e.seq = m->seq; e.off = doff; e.protected_ = m->protected_; idx_insert(s, &e);
  return 0;                                                                                       /* only now may DURABLY_STORED be ACKed */
}
int relay_store_read(relay_store *s, const uint8_t oid[32], uint8_t *buf, size_t cap, size_t *n) {
  const relay_obj_info *e = relay_store_find(s, oid); if (!e) return RELAY_L_NOTFOUND;
  if (e->size > cap) return RELAY_L_BUFFER;
  if (s->dev.read(s->dev.u, e->off + HDR + 32, buf, e->size) != 0) return RELAY_L_FAULT;
  *n = e->size; return 0;
}
size_t relay_store_list(const relay_store *s, const relay_obj_info **out, size_t cap) { size_t n = s->nidx < cap ? s->nidx : cap; for (size_t i = 0; i < n; i++) out[i] = &s->idx[i]; return n; }
int relay_store_set_state(relay_store *s, const uint8_t oid[32], uint8_t st) {
  bool f; int p = idx_pos(s, oid, &f); if (!f) return RELAY_L_NOTFOUND;
  uint8_t b[33]; memcpy(b, oid, 32); b[32] = st; int rc = ensure_room(s, HDR + al4(33), RESERVE); if (rc) return rc;
  /* compaction can replace the in-memory store, so resolve the index again. */
  p = idx_pos(s, oid, &f); if (!f) return RELAY_L_NOTFOUND;
  rc = rec_write(s, K_STATE, ++s->txn, b, 33, NULL, 0); if (rc) return rc; s->idx[p].state = st; return 0;
}

int relay_store_partial_put(relay_store *s, const uint8_t tid[16], const uint8_t oid[32], uint32_t total, uint32_t off, const uint8_t *d, size_t n) {
  if (relay_store_find(s, oid)) return RELAY_L_DUPLICATE;
  if (s->part.active && memcmp(s->part.oid, oid, 32)) { relay_store_partial_clear(s, s->part.oid); }
  if (s->part.active && s->part.nch >= RELAY_STORE_MAX_CHUNKS) return RELAY_E_LIMIT_EXCEEDED;
  if (ensure_room(s, HDR + al4(56 + (uint32_t)n), RESERVE) != 0) return RELAY_E_INSUFFICIENT_STORAGE;
  uint8_t h[56]; memcpy(h, tid, 16); memcpy(h + 16, oid, 32); w32(h + 48, total); w32(h + 52, off);
  uint32_t loff = s->wp; int rc = rec_write(s, K_PART, ++s->txn, h, 56, d, n); if (rc) return rc;
  uint8_t full[56]; memcpy(full, h, 56); part_add(s, full, 56 + (uint32_t)n, loff); return 0;
}
static uint32_t contiguous(const relay_store *s) {
  uint32_t pos = 0; bool prog = true;
  while (prog) { prog = false; for (int i = 0; i < s->part.nch; i++) { uint32_t a = s->part.ch[i].xoff, e = a + s->part.ch[i].len; if (a <= pos && e > pos) { pos = e; prog = true; } } }
  return pos;
}
uint32_t relay_store_partial_offset(const relay_store *s, const uint8_t oid[32]) { return (s->part.active && !memcmp(s->part.oid, oid, 32)) ? contiguous(s) : 0; }
int relay_store_partial_load(relay_store *s, const uint8_t oid[32], uint8_t *buf, uint32_t cap, uint32_t *n, uint32_t *total, uint8_t tid[16]) {
  if (!s->part.active || memcmp(s->part.oid, oid, 32)) return RELAY_L_NOTFOUND;
  uint32_t c = contiguous(s); if (c > cap) return RELAY_L_BUFFER;
  for (int i = 0; i < s->part.nch; i++) { uint32_t a = s->part.ch[i].xoff, l = s->part.ch[i].len; if (a >= c) continue; if (a + l > c) l = c - a;
    if (s->dev.read(s->dev.u, s->part.ch[i].loff + HDR + 56, buf + a, l) != 0) return RELAY_L_FAULT; }
  *n = c; *total = s->part.total; memcpy(tid, s->part.tid, 16); return 0;
}
int relay_store_partial_clear(relay_store *s, const uint8_t oid[32]) {
  if (!s->part.active || memcmp(s->part.oid, oid, 32)) return 0;
  int rc = ensure_room(s, HDR + al4(32), RESERVE); if (rc) return rc;
  rc = rec_write(s, K_PART_DEL, ++s->txn, oid, 32, NULL, 0); if (rc) return rc; memset(&s->part, 0, sizeof s->part); return 0;
}

int relay_kv_set(relay_store *s, const char *key, const uint8_t *v, size_t n) {
  size_t kl = strlen(key); if (kl == 0 || kl >= RELAY_KV_KEYLEN || n > RELAY_KV_VALMAX) return RELAY_E_LIMIT_EXCEEDED;
  if (ensure_room(s, HDR + al4((uint32_t)(1 + kl + n)), 0) != 0) return RELAY_E_INSUFFICIENT_STORAGE;
  uint8_t h[1 + RELAY_KV_KEYLEN]; h[0] = (uint8_t)kl; memcpy(h + 1, key, kl);
  uint32_t loff = s->wp; int rc = rec_write(s, K_KV, ++s->txn, h, 1 + kl, v, n); if (rc) return rc;
  { uint8_t pay[1 + RELAY_KV_KEYLEN + RELAY_KV_VALMAX]; memcpy(pay, h, 1 + kl); memcpy(pay + 1 + kl, v, n); kv_note(s, pay, (uint32_t)(1 + kl + n), loff + HDR); }
  return 0;
}
int relay_kv_get(relay_store *s, const char *key, uint8_t *v, size_t cap, size_t *n) {
  for (int i = 0; i < RELAY_STORE_MAX_KV; i++) if (s->kv[i].used && !strcmp(s->kv[i].key, key)) {
    if (s->kv[i].len > cap) return RELAY_L_BUFFER;
    if (s->kv[i].len && s->dev.read(s->dev.u, s->kv[i].off, v, s->kv[i].len) != 0) return RELAY_L_FAULT;
    *n = s->kv[i].len; return 0; }
  return RELAY_L_NOTFOUND;
}
