/* Strict deterministic CBOR (RFC 8949 4.2.1, core subset). No allocation; no recursion on remote input. */
#ifndef RELAY_CBOR_H
#define RELAY_CBOR_H
#include "relay_types.h"

/* ---- writer: caller emits canonical order (ascending keys, shortest ints) ---- */
typedef struct { uint8_t *buf; size_t cap, len; bool ovf; } relay_w;
void relay_w_init(relay_w *w, uint8_t *buf, size_t cap);
void relay_w_uint(relay_w *w, uint64_t v);
void relay_w_int(relay_w *w, int64_t v);
void relay_w_bstr(relay_w *w, const void *p, size_t n);
void relay_w_tstr(relay_w *w, const char *s);
void relay_w_arr(relay_w *w, size_t n);
void relay_w_map(relay_w *w, size_t n);
void relay_w_bool(relay_w *w, bool b);
void relay_w_null(relay_w *w);
void relay_w_raw(relay_w *w, const void *p, size_t n);
void relay_w_tag18(relay_w *w);

/* ---- validator: syntax + canonical form + bounds in a single iterative pass ----
 * Returns 0, 1207 (non-canonical: non-shortest, indefinite, float/simple, unsorted keys, bad tag),
 * or 1201 (duplicate key, trailing/truncated bytes, text outside MIP-1 ASCII/LF rule, depth/size). */
#define RELAY_CBOR_ALLOW_TAG18 1u
int relay_cbor_validate(const uint8_t *b, size_t n, unsigned flags);

/* ---- cursor over ALREADY VALIDATED bytes (all functions bounds-check; false on type mismatch) ---- */
typedef struct { const uint8_t *p, *e; } relay_cur;
static inline relay_cur relay_cur_make(const uint8_t *p, size_t n) { relay_cur c = { p, p + n }; return c; }
bool rc_uint(relay_cur *c, uint64_t *v);
bool rc_int(relay_cur *c, int64_t *v);          /* major 0/1 within int64 */
bool rc_bstr(relay_cur *c, const uint8_t **p, size_t *n);
bool rc_tstr(relay_cur *c, const uint8_t **p, size_t *n);
bool rc_arr(relay_cur *c, size_t *n);
bool rc_map(relay_cur *c, size_t *n);
bool rc_bool(relay_cur *c, bool *b);
bool rc_null(relay_cur *c);                      /* consumes a null if present */
bool rc_skip(relay_cur *c);                      /* skips one whole item, iterative */
int  rc_major(const relay_cur *c);               /* -1 if empty; 7 for simple */
bool rc_peek_null(const relay_cur *c);
bool rc_tag18(relay_cur *c);                     /* consumes optional tag 18; true if consumed */
/* map lookup by unsigned key in a map at cursor start; positions out at the value; c unchanged */
bool rc_map_find(const relay_cur *c, uint64_t key, relay_cur *out);
/* span of the next item without consuming it */
bool rc_span(const relay_cur *c, const uint8_t **p, size_t *n);
#endif
