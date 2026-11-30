#include "relay/relay_prosp.h"
#include "relay/relay_crypto.h"
#include <string.h>

/* ============================ typed values / terms ============================ */
static bool tv_read(relay_cur *c, relay_tv *v) {
  size_t n; uint64_t t; memset(v, 0, sizeof *v);
  if (!rc_arr(c, &n) || n != 2 || !rc_uint(c, &t)) return false;
  v->type = (uint8_t)t;
  switch (t) {
    case 0: { bool b; if (!rc_bool(c, &b)) return false; v->i = b; return true; }
    case 1: return rc_int(c, &v->i);
    case 2: { int64_t e; if (!rc_arr(c, &n) || n != 2 || !rc_int(c, &v->i) || !rc_int(c, &e)) return false; v->exp = (int8_t)e; return true; }
    case 3: { size_t l; if (!rc_tstr(c, &v->p, &l)) return false; v->n = (uint16_t)l; return true; }
    case 4: { size_t l; if (!rc_bstr(c, &v->p, &l)) return false; v->n = (uint16_t)l; return true; }
  }
  return false;
}
static bool sel_read(relay_cur *c, const uint8_t **ent, uint32_t *pred) {
  size_t n, l; uint64_t k, p;
  if (!rc_map(c, &n) || n != 2) return false;
  if (!rc_uint(c, &k) || k != 0 || !rc_bstr(c, ent, &l) || l != 32) return false;
  if (!rc_uint(c, &k) || k != 1 || !rc_uint(c, &p) || p > 0xFFFFFFFFu) return false;
  *pred = (uint32_t)p; return true;
}
static bool term_read(relay_cur *c, relay_term *t) {
  size_t n; memset(t, 0, sizeof *t);
  relay_cur d = *c; if (!rc_arr(&d, &n)) return false;
  if (n == 1) { rc_arr(c, &n); t->is_sel = 1; return sel_read(c, &t->ent, &t->pred); }
  if (n == 2) { uint64_t u; rc_arr(c, &n); if (!tv_read(c, &t->v) || !rc_uint(c, &u) || u > 65535) return false; t->unit = (uint16_t)u; return true; }
  return false;
}

/* ---- exact rational comparison for fixed-point, no floating point, no __int128 ---- */
typedef struct { uint64_t hi, lo; } u128;
static void u128_mul10(u128 *x) {
  const uint64_t M = 0xFFFFFFFFull;
  uint64_t p1 = (x->lo >> 32) * 10, p0 = (x->lo & M) * 10, mid = p1 + (p0 >> 32);
  x->hi = x->hi * 10 + (mid >> 32); x->lo = (mid << 32) | (p0 & M);
}
static int u128_cmp(u128 a, u128 b) { if (a.hi != b.hi) return a.hi < b.hi ? -1 : 1; if (a.lo != b.lo) return a.lo < b.lo ? -1 : 1; return 0; }
static int fixed_cmp(int64_t ca, int ea, int64_t cb, int eb) {
  int sa = ca > 0 ? 1 : ca < 0 ? -1 : 0, sb = cb > 0 ? 1 : cb < 0 ? -1 : 0;
  if (sa != sb) return sa < sb ? -1 : 1;
  if (sa == 0) return 0;
  u128 a = { 0, ca < 0 ? (uint64_t)0 - (uint64_t)ca : (uint64_t)ca }, b = { 0, cb < 0 ? (uint64_t)0 - (uint64_t)cb : (uint64_t)cb };
  for (int d = ea - eb; d > 0; d--) u128_mul10(&a);
  for (int d = eb - ea; d > 0; d--) u128_mul10(&b);
  int r = u128_cmp(a, b); return sa < 0 ? -r : r;
}
static int tv_cmp(const relay_tv *a, const relay_tv *b) { /* same type assumed */
  switch (a->type) {
    case 0: case 1: return (a->i > b->i) - (a->i < b->i);
    case 2: return fixed_cmp(a->i, a->exp, b->i, b->exp);
    default: { size_t m = a->n < b->n ? a->n : b->n; int c = m ? memcmp(a->p, b->p, m) : 0; if (!c) c = (a->n > b->n) - (a->n < b->n); return c; }
  }
}

/* ============================ expression parse ============================ */
static const uint8_t ARGMIN[RELAY_OP_COUNT] = {1,2,2,1,2,2,2,2,2,2,2,1,4,2,2,1};
static const uint8_t ARGMAX[RELAY_OP_COUNT] = {1,32,32,1,2,2,2,2,2,2,33,1,4,2,2,1};

typedef struct { uint8_t node, remaining; const uint8_t *args; uint8_t nelems; } pframe;

static int check_node_id(const relay_xnode *nd, const uint8_t *args, const uint8_t *end) {
  uint8_t h[32], hd[3]; relay_w w; relay_sha256_ctx c;
  relay_w_init(&w, hd, sizeof hd); relay_w_arr(&w, (size_t)nd->nelems - 1); relay_w_uint(&w, nd->op);
  relay_sha256_init(&c); relay_sha256_update(&c, hd, w.len); relay_sha256_update(&c, args, (size_t)(end - args)); relay_sha256_final(&c, h);
  return memcmp(h, nd->id, 16) ? RELAY_E_INVALID_OBJECT : 0;
}
static bool is_cmp(uint8_t op) { return op >= RELAY_OP_EQ && op <= RELAY_OP_GE; }
static bool is_obl(uint8_t op) { return is_cmp(op) || (op >= RELAY_OP_PRESENT && op <= RELAY_OP_COVERED); }

static int open_node(relay_cur *c, relay_expr *ex, pframe *st, int *sp, int parent) {
  int depth = *sp + 1;
  if (depth > RELAY_MAX_DEPTH || ex->count >= RELAY_MAX_NODES) return RELAY_E_LIMIT_EXCEEDED;
  size_t n, l; uint64_t op; const uint8_t *idp;
  if (!rc_arr(c, &n) || n < 2) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(c, &op)) return RELAY_E_INVALID_OBJECT;
  if (op >= RELAY_OP_COUNT) return RELAY_E_UNSUPPORTED_OPERATOR;
  if (!rc_bstr(c, &idp, &l) || l != 16) return RELAY_E_INVALID_OBJECT;
  size_t nargs = n - 2;
  if (nargs < ARGMIN[op] || nargs > ARGMAX[op]) return RELAY_E_INVALID_OBJECT;
  uint8_t idx = ex->count++; relay_xnode *nd = &ex->n[idx]; memset(nd, 0, sizeof *nd);
  nd->op = (uint8_t)op; nd->depth = (uint8_t)(depth - 1); nd->parent = parent < 0 ? 255 : (uint8_t)parent; nd->nelems = (uint8_t)n;
  memcpy(nd->id, idp, 16);
  if (depth > ex->max_depth) ex->max_depth = (uint8_t)depth;
  const uint8_t *args = c->p; size_t kids = 0;
  switch (op) {
    case RELAY_OP_CONST: { uint64_t v; if (!rc_uint(c, &v) || v > 6) return RELAY_E_INVALID_OBJECT; nd->cval = (uint8_t)v; break; }
    case RELAY_OP_AND: case RELAY_OP_OR: kids = nargs; break;
    case RELAY_OP_NOT: case RELAY_OP_BLOCK: kids = 1; break;
    case RELAY_OP_THRESHOLD: { uint64_t k; const uint8_t *s0 = c->p; if (!rc_uint(c, &k) || k > 255) return RELAY_E_INVALID_OBJECT; nd->k = (uint32_t)k; nd->raw = s0; nd->rawn = (uint16_t)(c->p - s0); kids = nargs - 1; break; }
    default: {
      relay_term t; uint64_t u; const uint8_t *p; const uint8_t *e; uint32_t pr;
      if (is_cmp((uint8_t)op)) { for (int i = 0; i < 2; i++) { if (!term_read(c, &t)) return RELAY_E_INVALID_OBJECT; } }
      else {
        if (!sel_read(c, &e, &pr)) return RELAY_E_INVALID_OBJECT;
        if (op == RELAY_OP_FRESH) { uint64_t a, k2, m; if (!rc_uint(c, &a) || !rc_uint(c, &k2) || k2 > 2 || !rc_uint(c, &m) || m > 2) return RELAY_E_INVALID_OBJECT; }
        else if (op == RELAY_OP_AUTH_SOURCE) { if (!rc_uint(c, &u) || u > 0xFFFFFFFFu) return RELAY_E_INVALID_OBJECT; }
        else if (op == RELAY_OP_COVERED) { size_t pn; if (!rc_bstr(c, &p, &pn) || pn != 32) return RELAY_E_INVALID_OBJECT; }
      }
      nd->raw = args; nd->rawn = (uint16_t)(c->p - args);
      ex->obligations++;                 /* spec/05 s12.1: each evidence-consuming node counts once */
    }
  }
  if (kids) {
    if (*sp >= RELAY_MAX_DEPTH) return RELAY_E_LIMIT_EXCEEDED;
    st[*sp].node = idx; st[*sp].remaining = (uint8_t)kids; st[*sp].args = args; st[*sp].nelems = (uint8_t)n; (*sp)++;
    return 0;
  }
  return check_node_id(nd, args, c->p);
}

int relay_expr_parse(relay_cur c, relay_expr *ex) {
  pframe st[RELAY_MAX_DEPTH + 1]; int sp = 0, parent = -1, rc; bool open = true;
  memset(ex, 0, sizeof *ex);
  for (;;) {
    if (open) { rc = open_node(&c, ex, st, &sp, parent); if (rc) return rc; open = false; }
    if (sp == 0) break;
    pframe *f = &st[sp - 1];
    if (f->remaining == 0) { rc = check_node_id(&ex->n[f->node], f->args, c.p); if (rc) return rc; sp--; if (sp == 0) break; continue; }
    f->remaining--; parent = f->node; open = true;
  }
  return 0;
}
bool relay_expr_syntax_ok(relay_cur c, int *err) {
  static relay_expr scratch; /* NOT reentrant; 128 nodes ~5 KiB static */
  int rc = relay_expr_parse(c, &scratch); if (rc) { *err = rc; return false; } return true;
}
void relay_const_node_id(uint8_t value, uint8_t id[16]) {
  uint8_t b[3], h[32]; relay_w w; relay_w_init(&w, b, sizeof b); relay_w_arr(&w, 2); relay_w_uint(&w, 0); relay_w_uint(&w, value);
  relay_sha256(b, w.len, h); memcpy(id, h, 16);
}
int relay_expr_encode(const relay_expr *ex, const uint8_t *repl, uint8_t *out, size_t cap, size_t *n) {
  relay_w w; relay_w_init(&w, out, cap);
  for (int i = 0; i < ex->count;) {
    const relay_xnode *nd = &ex->n[i];
    if (repl && repl[i]) {
      uint8_t id[16]; relay_const_node_id((uint8_t)(repl[i] - 1), id);
      relay_w_arr(&w, 3); relay_w_uint(&w, 0); relay_w_bstr(&w, id, 16); relay_w_uint(&w, (uint64_t)(repl[i] - 1));
      int j = i + 1; while (j < ex->count && ex->n[j].depth > nd->depth) j++; i = j; continue;
    }
    relay_w_arr(&w, nd->nelems); relay_w_uint(&w, nd->op); relay_w_bstr(&w, nd->id, 16);
    if (nd->raw) relay_w_raw(&w, nd->raw, nd->rawn);
    i++;
  }
  if (w.ovf) return RELAY_L_BUFFER;
  *n = w.len;
  return 0;
}

/* ============================ object -> structures ============================ */
static bool read_scope(relay_cur c, const uint8_t **id, relay_cur *ents, uint8_t *n) {
  size_t m, l, k; uint64_t key;
  if (!rc_map(&c, &m) || m != 2 || !rc_uint(&c, &key) || key != 0 || !rc_bstr(&c, id, &l) || l != 32) return false;
  if (!rc_uint(&c, &key) || key != 1) return false;
  *ents = c; if (!rc_arr(&c, &k)) return false; *n = (uint8_t)k; return true;
}
static bool ent_in(relay_cur ents, uint8_t n, const uint8_t *e) {
  size_t k; const uint8_t *p; size_t pn; if (!rc_arr(&ents, &k)) return false;
  for (uint8_t i = 0; i < n; i++) { if (!rc_bstr(&ents, &p, &pn)) return false; if (!memcmp(p, e, 32)) return true; }
  return false;
}
int relay_evalctx_read(relay_cur c, relay_evalctx *x) {
  size_t m, l; uint64_t k, u; const uint8_t *p, *sid; uint8_t ne;
  memset(x, 0, sizeof *x);
  if (!rc_map(&c, &m) || m != 5) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(&c, &k) || k != 0) return RELAY_E_INVALID_OBJECT;
  { const uint8_t *sp; size_t sn; if (!rc_span(&c, &sp, &sn) || !read_scope(c, &sid, &x->ents, &ne)) return RELAY_E_INVALID_OBJECT; rc_skip(&c); memcpy(x->scope_id, sid, 32); x->nents = ne; }
  if (!rc_uint(&c, &k) || k != 1 || !relay_epoch_read(&c, &x->epoch)) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(&c, &k) || k != 2 || !rc_uint(&c, &u) || u > 2) return RELAY_E_INVALID_OBJECT;
  x->conf = (uint8_t)u;
  if (!rc_uint(&c, &k) || k != 3 || !rc_uint(&c, &x->policy_epoch)) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(&c, &k) || k != 4 || !rc_bstr(&c, &p, &l) || l != 32) return RELAY_E_INVALID_OBJECT;
  memcpy(x->trust, p, 32);
  return 0;
}
static void write_evalctx(relay_w *w, const relay_evalctx *x) {
  const uint8_t *sp; size_t sn; relay_cur t = x->ents;
  relay_w_map(w, 5); relay_w_uint(w, 0); relay_w_map(w, 2); relay_w_uint(w, 0); relay_w_bstr(w, x->scope_id, 32); relay_w_uint(w, 1);
  if (rc_span(&t, &sp, &sn)) relay_w_raw(w, sp, sn); else relay_w_arr(w, 0);
  relay_w_uint(w, 1); relay_w_epoch(w, &x->epoch); relay_w_uint(w, 2); relay_w_uint(w, x->conf); relay_w_uint(w, 3); relay_w_uint(w, x->policy_epoch);
  relay_w_uint(w, 4); relay_w_bstr(w, x->trust, 32);
}
void relay_evalctx_hash(const relay_evalctx *x, uint8_t h[32]) {
  uint8_t b[512]; relay_w w; relay_w_init(&w, b, sizeof b); write_evalctx(&w, x); relay_sha256(b, w.len, h);
}

static const uint8_t *map_bstr(const relay_cur *pl, uint64_t key) { relay_cur f; const uint8_t *p; size_t n; if (rc_map_find(pl, key, &f) && rc_bstr(&f, &p, &n)) return p; return NULL; }
static uint64_t map_uint(const relay_cur *pl, uint64_t key) { relay_cur f; uint64_t u = 0; if (rc_map_find(pl, key, &f)) rc_uint(&f, &u); return u; }

int relay_atom_from_object(const relay_env *e, const uint8_t oid[32], relay_atom *a) {
  if (e->type != RELAY_MT_EVIDENCE_ATOM) return RELAY_E_INVALID_OBJECT;
  relay_cur f; const relay_cur *pl = &e->payload; memset(a, 0, sizeof *a);
  memcpy(a->id, oid, 32); memcpy(a->ws, e->ws, 32);
  memcpy(a->entity, map_bstr(pl, 0), 32); a->pred = (uint32_t)map_uint(pl, 1);
  if (!rc_map_find(pl, 2, &f) || !tv_read(&f, &a->v)) return RELAY_E_INVALID_OBJECT;
  a->unit = (uint16_t)map_uint(pl, 3); memcpy(a->source, map_bstr(pl, 4), 32); a->seq = map_uint(pl, 5);
  if (!rc_map_find(pl, 6, &f) || !relay_epoch_read(&f, &a->obs)) return RELAY_E_INVALID_OBJECT;
  a->confirmation = (uint8_t)map_uint(pl, 8); memcpy(a->auth_ctx, map_bstr(pl, 11), 32);
  if (!rc_map_find(pl, 10, &f)) return RELAY_E_INVALID_OBJECT;
  a->deps = f; { relay_cur t = f; size_t n; rc_arr(&t, &n); a->ndeps = (uint8_t)n; }
  a->origin_matches_source = !memcmp(e->origin, a->source, 32);
  return 0;
}
int relay_cov_from_object(const relay_env *e, const uint8_t oid[32], relay_cov *c) {
  if (e->type != RELAY_MT_COVERAGE_ATTESTATION) return RELAY_E_INVALID_OBJECT;
  relay_cur f; const relay_cur *pl = &e->payload; const uint8_t *sid; memset(c, 0, sizeof *c);
  memcpy(c->id, oid, 32); memcpy(c->ws, e->ws, 32); memcpy(c->source, map_bstr(pl, 0), 32);
  if (!rc_map_find(pl, 1, &f) || !read_scope(f, &sid, &c->ents, &c->nents)) return RELAY_E_INVALID_OBJECT;
  memcpy(c->scope_id, sid, 32);
  c->seq_start = map_uint(pl, 2); c->seq_end = map_uint(pl, 3);
  if (!rc_map_find(pl, 4, &f) || !relay_epoch_read(&f, &c->es)) return RELAY_E_INVALID_OBJECT;
  if (!rc_map_find(pl, 5, &f) || !relay_epoch_read(&f, &c->ee)) return RELAY_E_INVALID_OBJECT;
  if (rc_map_find(pl, 7, &f)) { size_t n; rc_arr(&f, &n); c->ngaps = (uint8_t)n; }
  return 0;
}
int relay_inval_from_object(const relay_env *e, const uint8_t oid[32], relay_inval *v) {
  if (e->type != RELAY_MT_INVALIDATION) return RELAY_E_INVALID_OBJECT;
  relay_cur f; const uint8_t *sid; relay_cur ec; uint8_t ne; memset(v, 0, sizeof *v);
  memcpy(v->id, oid, 32); memcpy(v->issuer, e->origin, 32);
  if (!rc_map_find(&e->payload, 0, &f)) return RELAY_E_INVALID_OBJECT;
  v->targets = f;
  { size_t n; rc_arr(&f, &n); v->ntargets = (uint8_t)n; }
  if (!rc_map_find(&e->payload, 1, &f) || !read_scope(f, &sid, &ec, &ne)) return RELAY_E_INVALID_OBJECT;
  memcpy(v->scope_id, sid, 32);
  if (!rc_map_find(&e->payload, 4, &f) || !relay_epoch_read(&f, &v->eff)) return RELAY_E_INVALID_OBJECT;
  return 0;
}

/* leaf-argument helpers */
int relay_contract_from_object(const relay_env *env, const uint8_t oid[32], relay_contract *k) {
  relay_cur f; int rc; size_t n, l; const uint8_t *p;
  memset(k, 0, sizeof *k); memcpy(k->id, oid, 32); memcpy(k->ws, env->ws, 32); memcpy(k->origin, env->origin, 32);
  const relay_cur *pl = &env->payload; k->version = (uint32_t)map_uint(pl, 0);
  { const uint8_t *sid; rc_map_find(pl, 2, &f); if (!read_scope(f, &sid, &k->ents_cur, &k->nents)) return RELAY_E_INVALID_OBJECT; k->scope_id = sid; }
  rc_map_find(pl, 3, &f);
  if ((rc = relay_expr_parse(f, &k->ex)) != 0) return rc;
  if (k->ex.obligations > RELAY_MAX_OBLIGATIONS) return RELAY_E_LIMIT_EXCEEDED;
  rc_map_find(pl, 4, &f); rc_arr(&f, &n); k->nsr = (uint8_t)n;
  for (size_t i = 0; i < n; i++) { size_t t; uint64_t a, b; rc_arr(&f, &t); rc_uint(&f, &a); rc_uint(&f, &b); k->sr[i].pred = (uint32_t)a; k->sr[i].role = (uint32_t)b; }
  rc_map_find(pl, 5, &f); rc_arr(&f, &n); k->nfr = (uint8_t)n;
  for (size_t i = 0; i < n; i++) { size_t t; uint64_t a, b, c2, d; rc_arr(&f, &t); rc_uint(&f, &a); rc_uint(&f, &b); rc_uint(&f, &c2); rc_uint(&f, &d);
    k->fr[i].pred = (uint32_t)a; k->fr[i].max_age = b; k->fr[i].kind = (uint8_t)c2; k->fr[i].minc = (uint8_t)d; }
  rc_map_find(pl, 6, &f); rc_arr(&f, &n); k->ncr = (uint8_t)n;
  for (size_t i = 0; i < n; i++) { size_t t; uint64_t a; bool cl; rc_arr(&f, &t); rc_uint(&f, &a); rc_bstr(&f, &p, &l); rc_bool(&f, &cl);
    k->cr[i].pred = (uint32_t)a; k->cr[i].src = p; k->cr[i].closed = cl; }
  memcpy(k->trust_policy, map_bstr(pl, 7), 32);
  rc_map_find(pl, 9, &f); { size_t t; uint64_t a, b, c2; rc_arr(&f, &t); rc_uint(&f, &a); rc_uint(&f, &b); rc_uint(&f, &c2); k->lim_nodes = (uint16_t)a; k->lim_depth = (uint8_t)b; k->lim_obl = (uint16_t)c2; }
  k->valid = true;
  /* semantic validity */
  if (memcmp(k->trust_policy, RELAY_TRUST_POLICY_ID, 32)) k->valid = false;
  if (k->lim_nodes > RELAY_MAX_NODES || k->lim_depth > RELAY_MAX_DEPTH || k->lim_obl > RELAY_MAX_OBLIGATIONS) k->unsupported = true;
  else if (k->ex.count > k->lim_nodes || k->ex.max_depth > k->lim_depth || k->ex.obligations > k->lim_obl) k->valid = false;
  rc_map_find(pl, 10, &f); rc_arr(&f, &n); k->nblk = 0;
  for (size_t i = 0; i < n; i++) {
    rc_bstr(&f, &p, &l); int found = -1;
    for (int j = 0; j < k->ex.count; j++) if (!memcmp(k->ex.n[j].id, p, 16)) { found = j; break; }
    if (found < 0 || k->ex.n[found].op != RELAY_OP_BLOCK) { k->valid = false; continue; }
    k->blockers[k->nblk++] = (uint8_t)found;
  }
  for (int j = 0; j < k->ex.count; j++) {
    const relay_xnode *nd = &k->ex.n[j]; relay_cur a = relay_cur_make(nd->raw, nd->rawn); relay_term t[2]; int nt = 0; const uint8_t *e; uint32_t pr;
    if (nd->raw == NULL) continue;
    if (is_cmp(nd->op)) { term_read(&a, &t[0]); term_read(&a, &t[1]); nt = 2; }
    else if (nd->op >= RELAY_OP_PRESENT) { sel_read(&a, &e, &pr); t[0].is_sel = 1; t[0].pred = pr; nt = 1; }
    for (int q = 0; q < nt; q++) if (t[q].is_sel) {
      bool has = false; for (int s = 0; s < k->nsr; s++) if (k->sr[s].pred == t[q].pred) has = true;
      if (!has) k->valid = false;                   /* every predicate needs a source rule */
    }
  }
  for (int j = 0; j < k->ex.count; j++) if (k->ex.n[j].op == RELAY_OP_NOT) { /* NOT child: PRESENT or comparison with closed-world selectors */
    int ch = j + 1; if (ch >= k->ex.count) { k->valid = false; continue; }
    const relay_xnode *cn = &k->ex.n[ch]; relay_cur a = relay_cur_make(cn->raw, cn->rawn); relay_term t[2]; int nt = 0;
    if (cn->op == RELAY_OP_PRESENT) { const uint8_t *e; uint32_t pr; sel_read(&a, &e, &pr); t[0].is_sel = 1; t[0].pred = pr; nt = 1; }
    else if (is_cmp(cn->op)) { term_read(&a, &t[0]); term_read(&a, &t[1]); nt = 2; }
    else { k->valid = false; continue; }
    for (int q = 0; q < nt; q++) if (t[q].is_sel) {
      bool closed = false; for (int s = 0; s < k->ncr; s++) if (k->cr[s].pred == t[q].pred && k->cr[s].closed) closed = true;
      if (!closed) k->valid = false;
    }
  }
  return 0;
}

/* ============================ evaluation ============================ */
typedef struct {
  const relay_contract *k; const relay_evalctx *x; const relay_evset *e; relay_result *r;
  bool adm[RELAY_MAX_EVIDENCE]; bool cov_ok[RELAY_MAX_COVERAGE]; bool atom_inactive[RELAY_MAX_EVIDENCE]; bool cov_inactive[RELAY_MAX_COVERAGE];
} ectx;

static bool idset_add(uint8_t (*ids)[32], uint8_t *n, const uint8_t id[32]) {
  int lo = 0, hi = *n;
  while (lo < hi) { int mid = (lo + hi) / 2; int c = memcmp(ids[mid], id, 32); if (c == 0) return true; if (c < 0) lo = mid + 1; else hi = mid; }
  if (*n >= RELAY_MAX_OUT_IDS) return false;
  memmove(ids[lo + 1], ids[lo], (size_t)(*n - lo) * 32); memcpy(ids[lo], id, 32); (*n)++; return true;
}
static uint32_t roles_of(const relay_evset *e, const uint8_t id[32]) {
  for (size_t i = 0; i < e->nmembers; i++) if (!memcmp(e->members[i].id, id, 32)) return e->members[i].roles;
  return 0;
}
static bool dep_exists(const ectx *c, const uint8_t id[32]) {
  const relay_evset *e = c->e;
  for (size_t i = 0; i < e->natoms; i++) if (!memcmp(e->atoms[i].id, id, 32)) return true;
  for (size_t i = 0; i < e->ncovs; i++) if (!memcmp(e->covs[i].id, id, 32)) return true;
  for (size_t i = 0; i < e->ninvs; i++) if (!memcmp(e->invs[i].id, id, 32)) return true;
  return e->exists ? e->exists(e->eu, id) : false;
}
static bool dep_ok(const ectx *c, const uint8_t id[32]) {
  if (!dep_exists(c, id)) return false;
  for (size_t i = 0; i < c->e->natoms && i < RELAY_MAX_EVIDENCE; i++) if (!memcmp(c->e->atoms[i].id, id, 32) && c->atom_inactive[i]) return false;
  for (size_t i = 0; i < c->e->ncovs && i < RELAY_MAX_COVERAGE; i++) if (!memcmp(c->e->covs[i].id, id, 32) && c->cov_inactive[i]) return false;
  return true;
}
static void compute_inactive(ectx *c) {
  const relay_evset *e = c->e; const relay_evalctx *x = c->x;
  for (size_t v = 0; v < e->ninvs && v < RELAY_MAX_INVALIDATIONS; v++) {
    const relay_inval *iv = &e->invs[v];
    if (memcmp(iv->scope_id, x->scope_id, 32) || iv->eff.kind != x->epoch.kind || iv->eff.value > x->epoch.value) continue; /* scope/epoch must cover */
    uint32_t ir = roles_of(e, iv->issuer); if (!ir) continue;
    bool all_ok = true; relay_cur t = iv->targets; size_t n; const uint8_t *p; size_t pn; rc_arr(&t, &n);
    for (size_t i = 0; i < n && all_ok; i++) {
      rc_bstr(&t, &p, &pn);
      for (size_t a = 0; a < e->natoms; a++) if (!memcmp(e->atoms[a].id, p, 32))
        if (memcmp(e->atoms[a].source, iv->issuer, 32) && !(ir & (RELAY_ROLE_WORKSPACE_AUTHORITY | RELAY_ROLE_EVIDENCE_AUTHORITY))) all_ok = false;
      for (size_t a = 0; a < e->ncovs; a++) if (!memcmp(e->covs[a].id, p, 32))
        if (memcmp(e->covs[a].source, iv->issuer, 32) && !(ir & (RELAY_ROLE_WORKSPACE_AUTHORITY | RELAY_ROLE_EVIDENCE_AUTHORITY))) all_ok = false;
    }
    if (!all_ok) continue;
    t = iv->targets; rc_arr(&t, &n);
    for (size_t i = 0; i < n; i++) {
      rc_bstr(&t, &p, &pn);
      for (size_t a = 0; a < e->natoms && a < RELAY_MAX_EVIDENCE; a++) if (!memcmp(e->atoms[a].id, p, 32)) c->atom_inactive[a] = true;
      for (size_t a = 0; a < e->ncovs && a < RELAY_MAX_COVERAGE; a++) if (!memcmp(e->covs[a].id, p, 32)) c->cov_inactive[a] = true;
    }
  }
}
static void compute_admissible(ectx *c) {
  const relay_evset *e = c->e; const relay_contract *k = c->k;
  for (size_t i = 0; i < e->natoms && i < RELAY_MAX_EVIDENCE; i++) {
    const relay_atom *a = &e->atoms[i]; bool ok = true;
    if (memcmp(a->ws, k->ws, 32)) ok = false;
    if (ok && k->nents && !ent_in(c->x->ents, c->x->nents, a->entity)) ok = false;           /* scope */
    if (ok && !a->origin_matches_source) ok = false;
    if (ok) { uint32_t roles = roles_of(e, a->source); bool auth = false;
      for (int s = 0; s < k->nsr; s++) if (k->sr[s].pred == a->pred && (roles & k->sr[s].role) == k->sr[s].role && k->sr[s].role) auth = true;   /* all bits of the rule role (s14.4) */
      ok = auth; }
    if (ok) { relay_cur d = a->deps; size_t n; const uint8_t *p; size_t pn; rc_arr(&d, &n);
      for (size_t j = 0; j < n && ok; j++) { rc_bstr(&d, &p, &pn); if (!dep_ok(c, p)) ok = false; }
      if (ok && !dep_ok(c, a->auth_ctx)) ok = false; }   /* dependencies and authorization_context: known and not directly invalidated (non-transitive) */
    if (ok && c->atom_inactive[i]) { ok = false; c->r->excluded_inactive++; continue; }
    if (ok && (a->confirmation != 1 && a->confirmation != 2)) ok = false;                      /* CANDIDATE never admissible */
    if (ok && a->unit > 255) ok = false;                                                       /* 256..65535 reserved */
    c->adm[i] = ok; if (!ok) c->r->excluded_inadmissible++;
  }
}

typedef struct { uint8_t status; const relay_atom *best[RELAY_MAX_MEMBERS]; uint8_t nb; const relay_atom *tie[RELAY_MAX_MEMBERS]; const relay_atom *rep; } relres;
static void resolve(ectx *c, const uint8_t *ent, uint32_t pred, relres *o) {
  const relay_evset *e = c->e; memset(o, 0, sizeof *o); bool tie_conf = false;
  for (size_t i = 0; i < e->natoms && i < RELAY_MAX_EVIDENCE; i++) {
    const relay_atom *a = &e->atoms[i];
    if (!c->adm[i] || a->pred != pred || memcmp(a->entity, ent, 32)) continue;
    int s = -1; for (int j = 0; j < o->nb; j++) if (!memcmp(o->best[j]->source, a->source, 32)) { s = j; break; }
    if (s < 0) { if (o->nb >= RELAY_MAX_MEMBERS) continue; o->best[o->nb] = a; o->tie[o->nb] = NULL; o->nb++; continue; }
    if (a->seq > o->best[s]->seq) { o->best[s] = a; o->tie[s] = NULL; }
    else if (a->seq == o->best[s]->seq && memcmp(a->id, o->best[s]->id, 32)) { o->tie[s] = a; }
  }
  for (int j = 0; j < o->nb; j++) if (o->tie[j]) tie_conf = true;   /* tie survives only if no higher sequence arrived */
  if (o->nb == 0) { o->status = 0; return; }
  o->rep = o->best[0]; o->status = 1;
  if (tie_conf) o->status = 2;
  for (int j = 1; j < o->nb && o->status == 1; j++)
    if (o->best[j]->v.type != o->rep->v.type || tv_cmp(&o->best[j]->v, &o->rep->v) != 0) o->status = 2;
  for (int j = 0; j < o->nb; j++) {
    idset_add(c->r->evidence_ids, &c->r->n_ev, o->best[j]->id);
    if (o->status == 2) { idset_add(c->r->conflict_ids, &c->r->n_conf, o->best[j]->id); if (o->tie[j]) idset_add(c->r->conflict_ids, &c->r->n_conf, o->tie[j]->id); }
  }
}
/* coverage state for (source, entity): 0 none applicable, 1 gap-free applicable, 2 applicable with gaps */
static int cov_state(ectx *c, const uint8_t *src, const uint8_t *ent) {
  const relay_evset *e = c->e; int st = 0;
  for (size_t i = 0; i < e->ncovs && i < RELAY_MAX_COVERAGE; i++) {
    const relay_cov *v = &e->covs[i];
    if (c->cov_inactive[i] || memcmp(v->source, src, 32) || memcmp(v->ws, c->k->ws, 32) || !roles_of(e, v->source)) continue;
    if (memcmp(v->scope_id, c->x->scope_id, 32)) continue;
    if (v->nents && !ent_in(v->ents, v->nents, ent)) continue;
    if (v->es.kind != c->x->epoch.kind || v->ee.kind != c->x->epoch.kind || c->x->epoch.value < v->es.value || c->x->epoch.value > v->ee.value) continue;
    idset_add(c->r->coverage_ids, &c->r->n_cov, v->id);
    if (v->ngaps == 0) return 1;
    st = 2;
  }
  return st;
}
static bool closed_world(ectx *c, uint32_t pred, const uint8_t *ent) {
  bool any = false;
  for (int s = 0; s < c->k->ncr; s++) if (c->k->cr[s].pred == pred && c->k->cr[s].closed) { any = true; if (cov_state(c, c->k->cr[s].src, ent) != 1) return false; }
  return any;
}
static uint8_t comb(uint8_t mask, const uint8_t *order) { for (int i = 0; i < 7; i++) if (mask & (1u << order[i])) return order[i]; return RELAY_V_UNKNOWN; }
static const uint8_t AND_ORD[7] = { RELAY_V_INVALID, RELAY_V_CONFLICT, RELAY_V_UNSUPPORTED, RELAY_V_FALSE, RELAY_V_STALE, RELAY_V_UNKNOWN, RELAY_V_TRUE };
static const uint8_t OR_ORD[7]  = { RELAY_V_INVALID, RELAY_V_CONFLICT, RELAY_V_UNSUPPORTED, RELAY_V_TRUE, RELAY_V_STALE, RELAY_V_UNKNOWN, RELAY_V_FALSE };
static uint8_t swap_tf(uint8_t v) { return v == RELAY_V_TRUE ? RELAY_V_FALSE : v == RELAY_V_FALSE ? RELAY_V_TRUE : v; }

static uint8_t term_resolve(ectx *c, const relay_term *t, relay_tv *v, uint16_t *unit, relres *rr) {
  if (!t->is_sel) { *v = t->v; *unit = t->unit; return 1; }
  resolve(c, t->ent, t->pred, rr);
  if (rr->status == 1) { *v = rr->rep->v; *unit = rr->rep->unit; }
  return rr->status;
}
static uint8_t eval_cmp(ectx *c, const relay_xnode *nd) {
  relay_cur a = relay_cur_make(nd->raw, nd->rawn); relay_term t0, t1; relres r0, r1; relay_tv v0, v1; uint16_t u0 = 0, u1 = 0;
  term_read(&a, &t0); term_read(&a, &t1);
  uint8_t s0 = term_resolve(c, &t0, &v0, &u0, &r0), s1 = term_resolve(c, &t1, &v1, &u1, &r1);
  bool ordering = nd->op >= RELAY_OP_LT && nd->op <= RELAY_OP_GE;
  if (ordering) { if ((s0 == 1 && v0.type != 1 && v0.type != 2) || (s1 == 1 && v1.type != 1 && v1.type != 2)) return RELAY_V_INVALID; }
  if (s0 == 1 && s1 == 1 && (v0.type != v1.type || u0 != u1)) return RELAY_V_INVALID;
  if (s0 == 2 || s1 == 2) return RELAY_V_CONFLICT;
  if (s0 == 0 || s1 == 0) return RELAY_V_UNKNOWN;
  int cmp = tv_cmp(&v0, &v1); bool res = false;
  switch (nd->op) { case RELAY_OP_EQ: res = cmp == 0; break; case RELAY_OP_NE: res = cmp != 0; break; case RELAY_OP_LT: res = cmp < 0; break;
    case RELAY_OP_LE: res = cmp <= 0; break; case RELAY_OP_GT: res = cmp > 0; break; default: res = cmp >= 0; break; }
  return res ? RELAY_V_TRUE : RELAY_V_FALSE;
}
static uint8_t eval_fresh(ectx *c, const relay_xnode *nd, uint8_t *bound_ok, uint64_t *bound) {
  relay_cur a = relay_cur_make(nd->raw, nd->rawn); const uint8_t *ent; uint32_t pred; uint64_t max_age, kind, minc; relres rr;
  sel_read(&a, &ent, &pred); rc_uint(&a, &max_age); rc_uint(&a, &kind); rc_uint(&a, &minc);
  resolve(c, ent, pred, &rr);
  if (rr.status == 2) return RELAY_V_CONFLICT;
  if (rr.status == 0) return RELAY_V_UNKNOWN;
  const relay_atom *ob = NULL;                    /* freshest comparable agreeing atom; ties -> lowest id */
  for (int j = 0; j < rr.nb; j++) { const relay_atom *q = rr.best[j];
    if (q->obs.kind != kind) continue;
    if (!ob || q->obs.value > ob->obs.value || (q->obs.value == ob->obs.value && memcmp(q->id, ob->id, 32) < 0)) ob = q; }
  const relay_epoch *ev = &c->x->epoch;
  if (!ob || ev->kind != kind || c->x->conf < minc) return RELAY_V_UNKNOWN;
  /* signed mathematical integers; fit in 66 bits so use two-word arithmetic via int64 w/ saturating guard */
  int64_t emin = (int64_t)ev->value - (int64_t)ev->uncertainty, emax = (int64_t)ev->value + (int64_t)ev->uncertainty;
  int64_t omin = (int64_t)ob->obs.value - (int64_t)ob->obs.uncertainty, omax = (int64_t)ob->obs.value + (int64_t)ob->obs.uncertainty;
  int64_t age_min = emin - omax, age_max = emax - omin;
  uint8_t v; int64_t m = max_age > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)max_age;
  if (age_max < 0) v = RELAY_V_INVALID; else if (age_min < 0) v = RELAY_V_UNKNOWN;
  else if (age_max <= m) v = RELAY_V_TRUE; else if (age_min > m) v = RELAY_V_STALE; else v = RELAY_V_UNKNOWN;
  if (v == RELAY_V_TRUE) { uint64_t b = ob->obs.value + max_age; if (!*bound_ok || b < *bound) { *bound = b; *bound_ok = 1; } }
  return v;
}
static uint8_t eval_leaf(ectx *c, const relay_xnode *nd, uint8_t *bok, uint64_t *bnd) {
  relay_cur a = relay_cur_make(nd->raw, nd->rawn); const uint8_t *ent; uint32_t pred; relres rr;
  switch (nd->op) {
    case RELAY_OP_CONST: return nd->cval;
    case RELAY_OP_PRESENT: sel_read(&a, &ent, &pred); resolve(c, ent, pred, &rr);
      if (rr.status == 2) return RELAY_V_CONFLICT;
      if (rr.status == 1) return RELAY_V_TRUE;
      return closed_world(c, pred, ent) ? RELAY_V_FALSE : RELAY_V_UNKNOWN;
    case RELAY_OP_FRESH: return eval_fresh(c, nd, bok, bnd);
    case RELAY_OP_AUTH_SOURCE: { uint64_t role; sel_read(&a, &ent, &pred); rc_uint(&a, &role); resolve(c, ent, pred, &rr);
      if (rr.nb == 0) return RELAY_V_UNKNOWN;
      for (int j = 0; j < rr.nb; j++) if ((roles_of(c->e, rr.best[j]->source) & role) != role) return RELAY_V_FALSE;
      return RELAY_V_TRUE; }
    case RELAY_OP_COVERED: { const uint8_t *src; size_t sn; sel_read(&a, &ent, &pred); rc_bstr(&a, &src, &sn);
      int s = cov_state(c, src, ent); return s == 1 ? RELAY_V_TRUE : s == 2 ? RELAY_V_FALSE : RELAY_V_UNKNOWN; }
    default: return eval_cmp(c, nd);
  }
}
const char *relay_state_name(int s) {
  static const char *n[] = { "SUPPORTED", "BLOCKED", "INCOMPLETE", "CONFLICTED", "STALE", "UNSUPPORTED", "INVALID" };
  return s >= 0 && s < 7 ? n[s] : "?";
}
int relay_value_to_state(int v) {
  switch (v) { case RELAY_V_TRUE: return RELAY_S_SUPPORTED; case RELAY_V_FALSE: return RELAY_S_BLOCKED; case RELAY_V_UNKNOWN: return RELAY_S_INCOMPLETE;
    case RELAY_V_CONFLICT: return RELAY_S_CONFLICTED; case RELAY_V_STALE: return RELAY_S_STALE; case RELAY_V_UNSUPPORTED: return RELAY_S_UNSUPPORTED; default: return RELAY_S_INVALID; }
}

static uint8_t eval_nodes(ectx *c, uint8_t *bok, uint64_t *bnd) {
  const relay_expr *ex = &c->k->ex; relay_result *r = c->r;
  uint8_t mask[RELAY_MAX_NODES], nt[RELAY_MAX_NODES], nf[RELAY_MAX_NODES], nc[RELAY_MAX_NODES];
  memset(mask, 0, ex->count); memset(nt, 0, ex->count); memset(nf, 0, ex->count); memset(nc, 0, ex->count);
  for (int i = ex->count - 1; i >= 0; i--) {                 /* children have larger preorder index: reverse order == postorder-safe */
    const relay_xnode *nd = &ex->n[i]; uint8_t v;
    switch (nd->op) {
      case RELAY_OP_AND: v = comb(mask[i], AND_ORD); break;
      case RELAY_OP_OR: v = comb(mask[i], OR_ORD); break;
      case RELAY_OP_NOT: case RELAY_OP_BLOCK: v = nc[i] == 1 ? swap_tf((uint8_t)__builtin_ctz(mask[i])) : RELAY_V_INVALID; break;
      case RELAY_OP_THRESHOLD: {
        if (mask[i] & (1u << RELAY_V_INVALID)) v = RELAY_V_INVALID; else if (mask[i] & (1u << RELAY_V_CONFLICT)) v = RELAY_V_CONFLICT;
        else if (mask[i] & (1u << RELAY_V_UNSUPPORTED)) v = RELAY_V_UNSUPPORTED;
        else if (nd->k < 1 || nd->k > nc[i]) v = RELAY_V_INVALID;
        else if (nt[i] >= nd->k) v = RELAY_V_TRUE; else if (nf[i] > nc[i] - nd->k) v = RELAY_V_FALSE;
        else if (mask[i] & (1u << RELAY_V_STALE)) v = RELAY_V_STALE; else v = RELAY_V_UNKNOWN;
        break; }
      default: v = eval_leaf(c, nd, bok, bnd);
    }
    r->val[i] = v;
    if (nd->parent != 255) { uint8_t p = nd->parent; mask[p] |= (uint8_t)(1u << v); nc[p]++; if (v == RELAY_V_TRUE) nt[p]++; if (v == RELAY_V_FALSE) nf[p]++; }
  }
  return r->val[0];
}

int relay_prosp_eval(const relay_contract *k, const relay_evalctx *x, const relay_evset *e, relay_result *r) {
  static ectx c; /* single-threaded: keeps ~0.5 KiB bookkeeping off the stack */
  memset(r, 0, sizeof *r); memset(&c, 0, sizeof c);
  r->freshness_boundary = x->epoch;
  if (!k->valid || memcmp(x->trust, k->trust_policy, 32) || memcmp(x->scope_id, k->scope_id, 32)) { r->state = RELAY_S_INVALID; r->root_value = RELAY_V_INVALID; return 0; }
  if (k->unsupported) { r->state = RELAY_S_UNSUPPORTED; r->root_value = RELAY_V_UNSUPPORTED; return 0; }
  c.k = k; c.x = x; c.e = e; c.r = r;
  compute_inactive(&c); compute_admissible(&c);
  uint8_t bok = 0; uint64_t bnd = 0;
  uint8_t root = eval_nodes(&c, &bok, &bnd);
  /* global blockers: AND(root, blocker...) */
  uint8_t mask = (uint8_t)(1u << root);
  for (int i = 0; i < k->nblk; i++) mask |= (uint8_t)(1u << r->val[k->blockers[i]]);
  root = comb(mask, AND_ORD);
  r->root_value = root; r->state = (uint8_t)relay_value_to_state(root);
  if (bok) { r->freshness_boundary.kind = x->epoch.kind; r->freshness_boundary.value = bnd; r->freshness_boundary.uncertainty = 0; }
  /* canonical Eval residual (spec/05 s12.7): ONLY obligation nodes valued TRUE/FALSE become CONST; interior nodes keep their ids */
  uint8_t repl[RELAY_MAX_NODES];
  for (int i = 0; i < k->ex.count; i++) { repl[i] = (is_obl(k->ex.n[i].op) && (r->val[i] == RELAY_V_TRUE || r->val[i] == RELAY_V_FALSE)) ? (uint8_t)(r->val[i] + 1) : 0; }
  if (relay_expr_encode(&k->ex, repl, r->residual, sizeof r->residual, &r->residual_n) != 0) { r->state = RELAY_S_INVALID; r->root_value = RELAY_V_INVALID; }
  return 0;
}

/* ============================ merge ============================ */
size_t relay_idset_union(const uint8_t (*a)[32], size_t na, const uint8_t (*b)[32], size_t nb, uint8_t (*out)[32], size_t cap) {
  size_t i = 0, j = 0, n = 0;
  while ((i < na || j < nb) && n < cap) {
    int c = i >= na ? 1 : j >= nb ? -1 : memcmp(a[i], b[j], 32);
    const uint8_t *src = c <= 0 ? a[i] : b[j];
    if (n == 0 || memcmp(out[n - 1], src, 32)) { memcpy(out[n], src, 32); n++; }
    if (c <= 0) i++;
    if (c >= 0) j++;
  }
  return n;
}
int relay_merge_check(const uint8_t ca[32], const uint8_t cb[32], const relay_evalctx *xa, const relay_evalctx *xb) {
  uint8_t ha[32], hb[32];
  if (memcmp(ca, cb, 32)) return RELAY_E_INCOMPATIBLE_CONTRACT;
  relay_evalctx_hash(xa, ha); relay_evalctx_hash(xb, hb);
  return memcmp(ha, hb, 32) ? RELAY_E_INCOMPATIBLE_EVALUATION_CONTEXT : 0;
}

/* ============================ reduction verification ============================ */
int relay_verify_reduction(const relay_contract *k, const relay_evalctx *x, const relay_evset *e, const relay_reduction *rd) {
  static relay_expr parent; static relay_result res; uint8_t h[32], repl[RELAY_MAX_NODES]; static uint8_t out[RELAY_MAX_OBJECT_RECORD]; size_t on;
  ectx tmp; memset(&tmp, 0, sizeof tmp); tmp.e = e;
  for (size_t i = 0; i < rd->nev; i++) if (!dep_exists(&tmp, rd->evidence_ids[i])) return RELAY_E_MISSING_DEPENDENCY;   /* obtain every reference */
  relay_sha256(rd->parent_residual, rd->parent_n, h);
  if (memcmp(h, rd->prior_hash, 32)) return RELAY_E_INVALID_REDUCTION;
  if (relay_cbor_validate(rd->parent_residual, rd->parent_n, 0) || relay_expr_parse(relay_cur_make(rd->parent_residual, rd->parent_n), &parent)) return RELAY_E_INVALID_REDUCTION;
  relay_prosp_eval(k, x, e, &res);                                 /* recompute from the ORIGINAL contract */
  if (res.state == RELAY_S_INVALID || res.state == RELAY_S_UNSUPPORTED) return RELAY_E_INVALID_REDUCTION;
  memset(repl, 0, sizeof repl);
  for (size_t i = 0; i < rd->nreduced; i++) {                        /* outermost first, as listed (spec/05 s12.8) */
    int ci = -1, pi = -1;
    for (int j = 0; j < k->ex.count; j++) if (!memcmp(k->ex.n[j].id, rd->reduced[i], 16)) ci = j;
    for (int j = 0; j < parent.count; j++) if (!memcmp(parent.n[j].id, rd->reduced[i], 16)) pi = j;
    if (ci < 0 || pi < 0 || k->ex.n[ci].op == RELAY_OP_CONST || parent.n[pi].op == RELAY_OP_CONST) return RELAY_E_INVALID_REDUCTION;
    if (res.val[ci] != RELAY_V_TRUE && res.val[ci] != RELAY_V_FALSE) return RELAY_E_INVALID_REDUCTION;  /* only TRUE/FALSE may be replaced */
    if (repl[pi]) return RELAY_E_INVALID_REDUCTION;                  /* already replaced */
    for (int j = pi - 1, d = parent.n[pi].depth; j >= 0 && d > 0; j--) if (parent.n[j].depth < d) { d = parent.n[j].depth; if (repl[j]) return RELAY_E_INVALID_REDUCTION; }
    repl[pi] = (uint8_t)(res.val[ci] + 1);
  }
  if (relay_expr_encode(&parent, repl, out, sizeof out, &on) != 0) return RELAY_E_INVALID_REDUCTION;
  if (on != rd->result_n || memcmp(out, rd->result_bytes, on)) return RELAY_E_INVALID_REDUCTION;
  return 0;
}

/* ============================ witnesses ============================ */
size_t relay_witness_generate(const relay_contract *k, const relay_result *r, relay_witness *out, size_t cap) {
  size_t n = 0;
  for (int i = 0; i < k->ex.count && n < cap; i++) {
    const relay_xnode *nd = &k->ex.n[i]; uint8_t v = r->val[i];
    if (nd->op < RELAY_OP_EQ || nd->op == RELAY_OP_BLOCK || nd->op == RELAY_OP_THRESHOLD) continue;
    if (v != RELAY_V_UNKNOWN && v != RELAY_V_STALE && v != RELAY_V_CONFLICT) continue;
    relay_cur a = relay_cur_make(nd->raw, nd->rawn); relay_witness *w = &out[n]; memset(w, 0, sizeof *w);
    const uint8_t *ent = NULL; uint32_t pred = 0;
    if (is_cmp(nd->op)) { relay_term t; term_read(&a, &t); if (!t.is_sel) term_read(&a, &t); ent = t.ent; pred = t.pred; } else sel_read(&a, &ent, &pred);
    memcpy(w->node_id, nd->id, 16); w->pred = pred; if (ent) memcpy(w->entity, ent, 32); w->reason = v;
    w->klass = v == RELAY_V_CONFLICT ? 1 : v == RELAY_V_STALE ? 3 : 4; n++;
  }
  for (size_t i = 1; i < n; i++) {                         /* insertion sort: class, then node id */
    relay_witness t = out[i]; size_t j = i;
    while (j > 0 && (out[j - 1].klass > t.klass || (out[j - 1].klass == t.klass && memcmp(out[j - 1].node_id, t.node_id, 16) > 0))) { out[j] = out[j - 1]; j--; }
    out[j] = t;
  }
  return n;
}

/* ============================ result payload ============================ */
static void w_ids(relay_w *w, const uint8_t (*ids)[32], uint8_t n) { relay_w_arr(w, n); for (uint8_t i = 0; i < n; i++) relay_w_bstr(w, ids[i], 32); }
int relay_encode_verification_result(const relay_contract *k, const relay_evalctx *x, const relay_result *r, uint8_t *out, size_t cap, size_t *n) {
  relay_w w; relay_w_init(&w, out, cap); const uint8_t *sp; size_t sn; relay_cur t = x->ents;
  relay_w_map(&w, 10);
  relay_w_uint(&w, 0); relay_w_bstr(&w, k->id, 32);
  relay_w_uint(&w, 1); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_bstr(&w, x->scope_id, 32); relay_w_uint(&w, 1);
  if (rc_span(&t, &sp, &sn)) relay_w_raw(&w, sp, sn); else relay_w_arr(&w, 0);
  relay_w_uint(&w, 2); write_evalctx(&w, x);
  relay_w_uint(&w, 3); relay_w_uint(&w, r->state); relay_w_uint(&w, 4); relay_w_uint(&w, r->root_value);
  relay_w_uint(&w, 5); w_ids(&w, r->evidence_ids, r->n_ev);
  relay_w_uint(&w, 6); w_ids(&w, r->coverage_ids, r->n_cov);
  relay_w_uint(&w, 7); w_ids(&w, r->conflict_ids, r->n_conf);
  relay_w_uint(&w, 8); relay_w_null(&w);
  relay_w_uint(&w, 9); relay_w_epoch(&w, &r->freshness_boundary);
  if (w.ovf) return RELAY_L_BUFFER;
  *n = w.len;
  return 0;
}

/* ============================ capsules (spec/05 s12.9) ============================ */
static void sort16(uint8_t (*a)[16], size_t n) { for (size_t i = 1; i < n; i++) for (size_t j = i; j > 0 && memcmp(a[j - 1], a[j], 16) > 0; j--) { uint8_t t[16]; memcpy(t, a[j], 16); memcpy(a[j], a[j - 1], 16); memcpy(a[j - 1], t, 16); } }
size_t relay_residual_node_ids(const uint8_t *res, size_t rn, uint8_t (*ids)[16], size_t cap) {
  static relay_expr px; size_t n = 0;
  if (relay_expr_parse(relay_cur_make(res, rn), &px) != 0) return 0;
  for (int i = 0; i < px.count && n < cap; i++) if (px.n[i].op != RELAY_OP_CONST) memcpy(ids[n++], px.n[i].id, 16);
  sort16(ids, n); return n;
}
size_t relay_satisfied_ids(const relay_contract *k, const relay_result *r, uint8_t (*ids)[16], size_t cap) {
  size_t n = 0;
  for (int i = 0; i < k->ex.count && n < cap; i++) if (is_obl(k->ex.n[i].op) && r->val[i] == RELAY_V_TRUE) memcpy(ids[n++], k->ex.n[i].id, 16);
  sort16(ids, n); return n;
}
static void w_ids16(relay_w *w, const uint8_t (*a)[16], size_t n) { relay_w_arr(w, n); for (size_t i = 0; i < n; i++) relay_w_bstr(w, a[i], 16); }
static void w_ids32(relay_w *w, const uint8_t (*a)[32], size_t n) { relay_w_arr(w, n); for (size_t i = 0; i < n; i++) relay_w_bstr(w, a[i], 32); }
int relay_capsule_encode(const relay_contract *k, const relay_evalctx *x, const uint8_t *res, size_t rn, const relay_capsule_spec *sp, uint8_t *out, size_t cap, size_t *n) {
  relay_w w; relay_w_init(&w, out, cap); const uint8_t *ep; size_t en; relay_cur t = k->ents_cur;
  relay_w_map(&w, 15);
  relay_w_uint(&w, 0); relay_w_bstr(&w, k->id, 32); relay_w_uint(&w, 1); relay_w_uint(&w, k->version);
  relay_w_uint(&w, 2); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_bstr(&w, k->scope_id, 32); relay_w_uint(&w, 1);
  if (rc_span(&t, &ep, &en)) relay_w_raw(&w, ep, en); else relay_w_arr(&w, 0);
  relay_w_uint(&w, 3); write_evalctx(&w, x); relay_w_uint(&w, 4); relay_w_raw(&w, res, rn);
  relay_w_uint(&w, 5); w_ids16(&w, sp->rem, sp->nrem); relay_w_uint(&w, 6); w_ids16(&w, sp->sat, sp->nsat);
  relay_w_uint(&w, 7); w_ids32(&w, sp->req, sp->nreq); relay_w_uint(&w, 8); w_ids32(&w, sp->conf, sp->nconf);
  relay_w_uint(&w, 9); w_ids32(&w, sp->cov, sp->ncov); relay_w_uint(&w, 10); w_ids32(&w, sp->ev, sp->nev);
  relay_w_uint(&w, 11); w_ids32(&w, sp->par, sp->npar); relay_w_uint(&w, 12); relay_w_null(&w);
  relay_w_uint(&w, 13); relay_w_uint(&w, sp->hops); relay_w_uint(&w, 14); w_ids32(&w, sp->inv, sp->ninv);
  if (w.ovf) return RELAY_L_BUFFER;
  *n = w.len;
  return 0;
}
