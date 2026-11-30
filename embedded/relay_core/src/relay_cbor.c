#include "relay/relay_cbor.h"
#include <string.h>

/* ------------------------------ writer ------------------------------ */
void relay_w_init(relay_w *w, uint8_t *buf, size_t cap) { w->buf = buf; w->cap = cap; w->len = 0; w->ovf = false; }
static void wb(relay_w *w, uint8_t b) { if (w->len < w->cap) w->buf[w->len++] = b; else w->ovf = true; }
static void whead(relay_w *w, unsigned m, uint64_t v) {
  uint8_t t = (uint8_t)(m << 5);
  if (v < 24) wb(w, t | (uint8_t)v);
  else if (v <= 0xFF) { wb(w, t | 24); wb(w, (uint8_t)v); }
  else if (v <= 0xFFFF) { wb(w, t | 25); wb(w, (uint8_t)(v >> 8)); wb(w, (uint8_t)v); }
  else if (v <= 0xFFFFFFFFu) { wb(w, t | 26); for (int i = 3; i >= 0; i--) wb(w, (uint8_t)(v >> (8 * i))); }
  else { wb(w, t | 27); for (int i = 7; i >= 0; i--) wb(w, (uint8_t)(v >> (8 * i))); }
}
void relay_w_uint(relay_w *w, uint64_t v) { whead(w, 0, v); }
void relay_w_int(relay_w *w, int64_t v) { if (v >= 0) whead(w, 0, (uint64_t)v); else whead(w, 1, (uint64_t)(-1 - v)); }
void relay_w_raw(relay_w *w, const void *p, size_t n) {
  if (w->len + n > w->cap) { w->ovf = true; return; }
  if (n) memcpy(w->buf + w->len, p, n);
  w->len += n;
}
void relay_w_bstr(relay_w *w, const void *p, size_t n) { whead(w, 2, n); relay_w_raw(w, p, n); }
void relay_w_tstr(relay_w *w, const char *s) { size_t n = strlen(s); whead(w, 3, n); relay_w_raw(w, s, n); }
void relay_w_arr(relay_w *w, size_t n) { whead(w, 4, n); }
void relay_w_map(relay_w *w, size_t n) { whead(w, 5, n); }
void relay_w_bool(relay_w *w, bool b) { wb(w, b ? 0xF5 : 0xF4); }
void relay_w_null(relay_w *w) { wb(w, 0xF6); }
void relay_w_tag18(relay_w *w) { wb(w, 0xD2); }

/* ------------------------------ validator ------------------------------ */
typedef struct { uint32_t rem; uint8_t is_map; const uint8_t *prev; size_t prevn; } vframe;

/* reads a head at *i. returns 0 or error. ai 28..31 => indefinite/reserved => 1207 */
static int vhead(const uint8_t *b, size_t n, size_t *i, unsigned *maj, uint64_t *val, unsigned *ai_out) {
  if (*i >= n) return RELAY_E_INVALID_OBJECT;
  uint8_t ib = b[(*i)++]; unsigned ai = ib & 31; *maj = ib >> 5; *ai_out = ai;
  if (ai < 24) { *val = ai; return 0; }
  if (ai > 27) return RELAY_E_INVALID_CANONICAL_ENCODING;
  size_t sz = (size_t)1 << (ai - 24);
  if (n - *i < sz) return RELAY_E_INVALID_OBJECT;
  uint64_t v = 0; for (size_t k = 0; k < sz; k++) v = (v << 8) | b[(*i)++];
  static const uint64_t lo[4] = { 24, 256, 65536, 0x100000000ull };
  if (v < lo[ai - 24]) return RELAY_E_INVALID_CANONICAL_ENCODING; /* non-shortest */
  *val = v; return 0;
}

int relay_cbor_validate(const uint8_t *b, size_t n, unsigned flags) {
  vframe st[RELAY_CBOR_MAX_DEPTH + 2]; int sp = 0; size_t i = 0; bool tag_pending = false;
  if (!b || n == 0) return RELAY_E_INVALID_OBJECT;
  for (;;) {
    if (sp > RELAY_CBOR_MAX_DEPTH) return RELAY_E_INVALID_OBJECT;       /* item depth > 16 */
    size_t start = i; unsigned maj, ai; uint64_t v; int rc;
    bool in_key = sp > 0 && st[sp - 1].is_map && (st[sp - 1].rem % 2 == 0);
    if ((rc = vhead(b, n, &i, &maj, &v, &ai)) != 0) return rc;
    bool done = true; /* item complete (scalar or empty container) */
    switch (maj) {
      case 0: case 1: break;
      case 2: case 3:
        if (v > n - i || v > RELAY_MAX_OBJECT_RECORD) return RELAY_E_INVALID_OBJECT;
        if (maj == 3) for (uint64_t k = 0; k < v; k++) { uint8_t ch = b[i + k]; if (!((ch >= 0x20 && ch <= 0x7E) || ch == 0x0A)) return RELAY_E_INVALID_OBJECT; }
        i += (size_t)v; break;
      case 4: case 5:
        if (in_key) return RELAY_E_INVALID_OBJECT;
        if (v > RELAY_CBOR_MAX_ITEMS) return RELAY_E_INVALID_OBJECT;
        if (v > 0) {
          if (sp >= RELAY_CBOR_MAX_DEPTH + 1) return RELAY_E_INVALID_OBJECT;
          if (v * (maj == 5 ? 2 : 1) > n - i) return RELAY_E_INVALID_OBJECT; /* cheap truncation guard */
          st[sp].rem = (uint32_t)(v * (maj == 5 ? 2u : 1u)); st[sp].is_map = (maj == 5); st[sp].prev = NULL; st[sp].prevn = 0; sp++;
          done = false;
        }
        break;
      case 6:
        if (!(flags & RELAY_CBOR_ALLOW_TAG18) || v != 18 || tag_pending || in_key) return RELAY_E_INVALID_CANONICAL_ENCODING;
        tag_pending = true; continue; /* next item is the tagged one */
      default: /* 7 */
        if (ai != 20 && ai != 21 && ai != 22) return RELAY_E_INVALID_CANONICAL_ENCODING; /* floats, simple, break */
        if (in_key) return RELAY_E_INVALID_OBJECT;
        break;
    }
    tag_pending = false;
    if (done) {
      if (in_key) { /* key ordering/duplicate check against previous key encoding */
        vframe *f = &st[sp - 1]; size_t kn = i - start;
        if (f->prev) {
          size_t m = f->prevn < kn ? f->prevn : kn; int c = memcmp(f->prev, b + start, m);
          if (c == 0) c = (f->prevn > kn) - (f->prevn < kn);
          if (c == 0) return RELAY_E_INVALID_OBJECT;                    /* duplicate key */
          if (c > 0) return RELAY_E_INVALID_CANONICAL_ENCODING;         /* unsorted */
        }
        f->prev = b + start; f->prevn = kn;
      }
      /* pop completed containers */
      while (sp > 0) {
        if (--st[sp - 1].rem > 0) break;
        sp--;
      }
      if (sp == 0) break;
    }
  }
  return i == n ? 0 : RELAY_E_INVALID_OBJECT;
}

/* ------------------------------ cursor ------------------------------ */
static bool chead(relay_cur *c, unsigned *maj, uint64_t *v) {
  if (c->p >= c->e) return false;
  uint8_t ib = *c->p++; unsigned ai = ib & 31; *maj = ib >> 5;
  if (ai < 24) { *v = ai; return true; }
  if (ai > 27) return false;
  size_t sz = (size_t)1 << (ai - 24);
  if ((size_t)(c->e - c->p) < sz) return false;
  uint64_t x = 0; for (size_t k = 0; k < sz; k++) x = (x << 8) | *c->p++;
  *v = x; return true;
}
int rc_major(const relay_cur *c) { return c->p < c->e ? (*c->p >> 5) : -1; }
bool rc_peek_null(const relay_cur *c) { return c->p < c->e && *c->p == 0xF6; }
bool rc_null(relay_cur *c) { if (rc_peek_null(c)) { c->p++; return true; } return false; }
bool rc_tag18(relay_cur *c) { if (c->p < c->e && *c->p == 0xD2) { c->p++; return true; } return false; }
bool rc_uint(relay_cur *c, uint64_t *v) { relay_cur t = *c; unsigned m; if (!chead(&t, &m, v) || m != 0) return false; *c = t; return true; }
bool rc_int(relay_cur *c, int64_t *v) {
  relay_cur t = *c; unsigned m; uint64_t u;
  if (!chead(&t, &m, &u)) return false;
  if (m == 0) { if (u > (uint64_t)INT64_MAX) return false; *v = (int64_t)u; }
  else if (m == 1) { if (u > (uint64_t)INT64_MAX) return false; *v = -1 - (int64_t)u; }
  else return false;
  *c = t; return true;
}
static bool cstr(relay_cur *c, unsigned want, const uint8_t **p, size_t *n) {
  relay_cur t = *c; unsigned m; uint64_t l;
  if (!chead(&t, &m, &l) || m != want || l > (uint64_t)(t.e - t.p)) return false;
  *p = t.p; *n = (size_t)l; t.p += l; *c = t; return true;
}
bool rc_bstr(relay_cur *c, const uint8_t **p, size_t *n) { return cstr(c, 2, p, n); }
bool rc_tstr(relay_cur *c, const uint8_t **p, size_t *n) { return cstr(c, 3, p, n); }
static bool ccnt(relay_cur *c, unsigned want, size_t *n) {
  relay_cur t = *c; unsigned m; uint64_t l;
  if (!chead(&t, &m, &l) || m != want || l > RELAY_CBOR_MAX_ITEMS) return false;
  *n = (size_t)l; *c = t; return true;
}
bool rc_arr(relay_cur *c, size_t *n) { return ccnt(c, 4, n); }
bool rc_map(relay_cur *c, size_t *n) { return ccnt(c, 5, n); }
bool rc_bool(relay_cur *c, bool *b) {
  if (c->p < c->e && (*c->p == 0xF4 || *c->p == 0xF5)) { *b = (*c->p == 0xF5); c->p++; return true; }
  return false;
}
bool rc_skip(relay_cur *c) {
  uint64_t need = 1;
  while (need--) {
    unsigned m; uint64_t v;
    if (!chead(c, &m, &v)) return false;
    switch (m) {
      case 2: case 3: if (v > (uint64_t)(c->e - c->p)) return false; c->p += v; break;
      case 4: need += v; break;
      case 5: need += 2 * v; break;
      case 6: need++; break;
      default: break;
    }
    if (need > 100000) return false;
  }
  return true;
}
bool rc_span(const relay_cur *c, const uint8_t **p, size_t *n) {
  relay_cur t = *c; if (!rc_skip(&t)) return false; *p = c->p; *n = (size_t)(t.p - c->p); return true;
}
bool rc_map_find(const relay_cur *c, uint64_t key, relay_cur *out) {
  relay_cur t = *c; size_t n;
  if (!rc_map(&t, &n)) return false;
  for (size_t i = 0; i < n; i++) {
    uint64_t k;
    if (rc_uint(&t, &k)) { if (k == key) { *out = t; return true; } }
    else if (!rc_skip(&t)) return false;
    if (!rc_skip(&t)) return false;
  }
  return false;
}
