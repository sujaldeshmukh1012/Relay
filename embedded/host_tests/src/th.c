#include "th.h"
#include <stdarg.h>
#include <unistd.h>

int g_pass[CAT_N], g_fail[CAT_N]; const char *g_catname[CAT_N] = { "unit", "golden-vector", "simulated-transport", "storage-fault-injection" }; int g_verbose;
void th_check(int cat, int ok, const char *file, int line, const char *fmt, ...) {
  va_list ap; va_start(ap, fmt);
  if (ok) g_pass[cat]++; else g_fail[cat]++;
  if (!ok || g_verbose) { printf("%s [%s] ", ok ? "PASS" : "FAIL", g_catname[cat]); vprintf(fmt, ap); if (!ok) printf("  (%s:%d)", file, line); printf("\n"); }
  va_end(ap);
}
size_t hexd(const char *h, uint8_t *out, size_t cap) {
  size_t n = strlen(h) / 2; if (n > cap) n = cap;
  for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); out[i] = (uint8_t)v; } return n;
}
void hexs(const uint8_t *p, size_t n, char *o) { for (size_t i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", p[i]); }

void tkey_gen(tkey *k) { relay_p256_keygen(k->priv, k->x, k->y); relay_device_id_from_key(k->x, k->y, k->id); }
void tworld_init(tworld *w) { tkey_gen(&w->auth); relay_random(w->ws, 32); w->auth_cose_n = relay_cose_key_encode(w->auth.x, w->auth.y, w->auth_cose, sizeof w->auth_cose); }
uint8_t g_authctx[32];
static int tupd_full(const tworld *w, int type, const uint8_t subj[32], const uint8_t *kx, const uint8_t *ky, uint32_t roles, uint64_t pe, uint64_t from, int has_until, uint64_t until, uint8_t *out, size_t cap, size_t *n) {
  uint8_t pay[300], obj[700]; relay_w p; relay_w_init(&p, pay, sizeof pay); relay_epoch vf = { RELAY_EPOCH_WORKSPACE, from, 0 }, vu = { RELAY_EPOCH_WORKSPACE, until, 0 };
  relay_w_map(&p, 8); relay_w_uint(&p, 0); relay_w_uint(&p, (uint64_t)type); relay_w_uint(&p, 1); relay_w_uint(&p, pe); relay_w_uint(&p, 2); relay_w_bstr(&p, subj, 32);
  relay_w_uint(&p, 3); relay_w_uint(&p, roles); relay_w_uint(&p, 4); relay_w_epoch(&p, &vf); relay_w_uint(&p, 5); if (has_until) relay_w_epoch(&p, &vu); else relay_w_null(&p);
  relay_w_uint(&p, 6); if (kx) { uint8_t kb[80]; size_t kn = relay_cose_key_encode(kx, ky, kb, sizeof kb); relay_w_raw(&p, kb, kn); } else relay_w_null(&p);
  relay_w_uint(&p, 7); relay_w_uint(&p, 0);
  static uint64_t seq = 1; size_t on;
  relay_envspec s = { RELAY_MT_WORKSPACE_UPDATE, w->ws, w->auth.id, seq++, NULL, 0, NULL, NULL, pay, p.len };
  if (relay_env_build(&s, obj, sizeof obj, &on)) return -1;
  return relay_cose_sign(w->auth.priv, w->auth.id, obj, on, out, cap, n);
}
int tcred(const tworld *w, const uint8_t sx[32], const uint8_t sy[32], uint32_t roles, uint64_t pe, uint64_t from, int hu, uint64_t until, uint8_t *out, size_t cap, size_t *n) {
  uint8_t id[32]; relay_device_id_from_key(sx, sy, id); return tupd_full(w, 0, id, sx, sy, roles, pe, from, hu, until, out, cap, n);
}
int tupd(const tworld *w, int type, const uint8_t subj[32], const uint8_t *kx, const uint8_t *ky, uint32_t roles, uint64_t pe, uint8_t *out, size_t cap, size_t *n) {
  return tupd_full(w, type, subj, kx, ky, roles, pe, 0, 0, 0, out, cap, n);
}
int tnode_open(tnode *t, tworld *w, const char *name, bool provision, uint32_t roles, uint32_t cap) {
  memset(t, 0, sizeof *t); snprintf(t->path, sizeof t->path, "/private/tmp/claude-501/relay_host_%d_%s.log", (int)getpid(), name);
  if (relay_host_logdev_open(&t->dev, t->path, cap, true)) return -1;
  relay_logdev d = relay_host_logdev_dev(&t->dev);
  int rc = relay_node_init(&t->node, &d, true, 1); if (rc) return rc;
  if (provision) {
    uint8_t cred[600]; size_t cn;
    if (tcred(w, t->node.id.x, t->node.id.y, roles, 1, 0, 0, 0, cred, sizeof cred, &cn)) return -2;
    rc = relay_node_provision(&t->node, w->ws, w->auth_cose, w->auth_cose_n, cred, cn, 1, 5); if (rc) return rc;
  }
  return 0;
}
void tnode_reopen(tnode *t, tworld *w) {
  (void)w; relay_host_logdev_reopen(&t->dev); relay_logdev d = relay_host_logdev_dev(&t->dev);
  memset(&t->node, 0, sizeof t->node); relay_node_init(&t->node, &d, true, 1);
}
void tnode_close(tnode *t) { relay_host_logdev_close(&t->dev); unlink(t->path); }
int tnode_message(tnode *t, const char *body, uint8_t oid[32]) {
  uint8_t pay[1100], rec[RELAY_MAX_OBJECT_RECORD]; size_t rn; relay_w w; relay_w_init(&w, pay, sizeof pay);
  relay_w_map(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_tstr(&w, body); relay_w_uint(&w, 2); relay_w_null(&w);
  return relay_node_make_object(&t->node, RELAY_MT_MESSAGE, pay, w.len, NULL, oid, rec, sizeof rec, &rn);
}

/* ---------------- object builders ---------------- */
size_t a_uint(uint8_t *o, uint64_t v) { relay_w w; relay_w_init(&w, o, 16); relay_w_uint(&w, v); return w.len; }
size_t a_b32(uint8_t *o, const uint8_t id[32]) { relay_w w; relay_w_init(&w, o, 40); relay_w_bstr(&w, id, 32); return w.len; }
size_t xnc(uint8_t *out, size_t cap, int op, const uint8_t *args, size_t an, size_t nargs) {
  static uint8_t b[4200]; uint8_t h[32]; relay_w w; relay_w_init(&w, b, sizeof b); relay_w_arr(&w, nargs + 1); relay_w_uint(&w, op); relay_w_raw(&w, args, an); relay_sha256(b, w.len, h);
  relay_w o; relay_w_init(&o, out, cap); relay_w_arr(&o, nargs + 2); relay_w_uint(&o, op); relay_w_bstr(&o, h, 16); relay_w_raw(&o, args, an); return o.ovf ? 0 : o.len;
}
size_t xn(uint8_t *out, int op, const uint8_t *args, size_t an, size_t nargs) { return xnc(out, 700, op, args, an, nargs); }
size_t x_const(uint8_t *out, int v) { uint8_t a[4]; size_t n = a_uint(a, v); return xn(out, RELAY_OP_CONST, a, n, 1); }
size_t a_sel(uint8_t *o, const uint8_t e[32], uint32_t p) { relay_w w; relay_w_init(&w, o, 64); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_bstr(&w, e, 32); relay_w_uint(&w, 1); relay_w_uint(&w, p); return w.len; }
size_t a_term_sel(uint8_t *o, const uint8_t e[32], uint32_t p) { relay_w w; relay_w_init(&w, o, 70); relay_w_arr(&w, 1); relay_w_raw(&w, o + 8, 0); size_t n = a_sel(o + 1, e, p); return n + 1; }
size_t a_term_lit(uint8_t *o, int type, long long v, int exp, int unit) {
  relay_w w; relay_w_init(&w, o, 64); relay_w_arr(&w, 2); relay_w_arr(&w, 2); relay_w_uint(&w, type);
  switch (type) { case 0: relay_w_bool(&w, v != 0); break; case 1: relay_w_int(&w, v); break; case 2: relay_w_arr(&w, 2); relay_w_int(&w, v); relay_w_int(&w, exp); break; }
  relay_w_uint(&w, unit); return w.len;
}
static int finish(tobj *o, int type, const uint8_t ws[32], const uint8_t origin[32], const uint8_t *pay, size_t pn) {
  static uint64_t seq = 100; relay_envspec s = { (uint16_t)type, ws, origin, seq++, NULL, 0, NULL, NULL, pay, pn };
  if (relay_env_build(&s, o->b, sizeof o->b, &o->n)) return -1;
  relay_sha256(o->b, o->n, o->oid);
  int rc = relay_env_parse(o->b, o->n, &o->env); if (rc) return rc;
  return relay_payload_check(type, o->env.payload);
}
int tb_contract(tobj *o, const uint8_t ws[32], const uint8_t origin[32], const uint8_t scope[32], const uint8_t (*ents)[32], int ne, const uint8_t *expr, size_t en,
                const tsr *sr, int nsr, const tcr *cr, int ncr, const uint8_t (*blk)[16], int nb, int lim) {
  uint8_t pay[1800]; relay_w w; relay_w_init(&w, pay, sizeof pay);
  relay_w_map(&w, 11); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_uint(&w, 1); relay_w_tstr(&w, "demo question");
  relay_w_uint(&w, 2); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_bstr(&w, scope, 32); relay_w_uint(&w, 1); relay_w_arr(&w, ne); for (int i = 0; i < ne; i++) relay_w_bstr(&w, ents[i], 32);
  relay_w_uint(&w, 3); relay_w_raw(&w, expr, en);
  relay_w_uint(&w, 4); relay_w_arr(&w, nsr); for (int i = 0; i < nsr; i++) { relay_w_arr(&w, 2); relay_w_uint(&w, sr[i].pred); relay_w_uint(&w, sr[i].role); }
  relay_w_uint(&w, 5); relay_w_arr(&w, 0);
  relay_w_uint(&w, 6); relay_w_arr(&w, ncr); for (int i = 0; i < ncr; i++) { relay_w_arr(&w, 3); relay_w_uint(&w, cr[i].pred); relay_w_bstr(&w, cr[i].src, 32); relay_w_bool(&w, cr[i].closed); }
  relay_w_uint(&w, 7); relay_w_bstr(&w, RELAY_TRUST_POLICY_ID, 32); relay_w_uint(&w, 8); relay_w_arr(&w, 0);
  relay_w_uint(&w, 9); relay_w_arr(&w, 3); relay_w_uint(&w, lim); relay_w_uint(&w, 16); relay_w_uint(&w, 32);
  relay_w_uint(&w, 10); relay_w_arr(&w, nb); for (int i = 0; i < nb; i++) relay_w_bstr(&w, blk[i], 16);
  return finish(o, RELAY_MT_MISSION_CONTRACT, ws, origin, pay, w.len);
}
int tb_atom(tobj *o, const uint8_t ws[32], const uint8_t ent[32], uint32_t pred, int vt, long long v, int vexp, int unit, const uint8_t src[32], uint64_t seq,
            int ek, uint64_t ev, uint32_t eu, int conf, const uint8_t (*deps)[32], int nd, const uint8_t origin[32]) {
  uint8_t pay[900], tvb[40]; relay_w w; relay_w_init(&w, pay, sizeof pay); relay_epoch ep = { (uint8_t)ek, ev, eu };
  relay_w t; relay_w_init(&t, tvb, sizeof tvb); relay_w_arr(&t, 2); relay_w_uint(&t, vt);
  switch (vt) { case 0: relay_w_bool(&t, v != 0); break; case 1: relay_w_int(&t, v); break; case 2: relay_w_arr(&t, 2); relay_w_int(&t, v); relay_w_int(&t, vexp); break; }
  uint8_t zero[32] = {0}; if (!g_authctx[0]) memset(g_authctx, 0xAC, 32);
  relay_w_map(&w, 12); relay_w_uint(&w, 0); relay_w_bstr(&w, ent, 32); relay_w_uint(&w, 1); relay_w_uint(&w, pred); relay_w_uint(&w, 2); relay_w_raw(&w, tvb, t.len);
  relay_w_uint(&w, 3); relay_w_uint(&w, unit); relay_w_uint(&w, 4); relay_w_bstr(&w, src, 32); relay_w_uint(&w, 5); relay_w_uint(&w, seq);
  relay_w_uint(&w, 6); relay_w_epoch(&w, &ep); relay_w_uint(&w, 7); relay_w_null(&w); relay_w_uint(&w, 8); relay_w_uint(&w, conf);
  relay_w_uint(&w, 9); relay_w_bstr(&w, zero, 32); relay_w_uint(&w, 10); relay_w_arr(&w, nd); for (int i = 0; i < nd; i++) relay_w_bstr(&w, deps[i], 32);
  relay_w_uint(&w, 11); relay_w_bstr(&w, g_authctx, 32);
  return finish(o, RELAY_MT_EVIDENCE_ATOM, ws, origin, pay, w.len);
}
int tb_cov(tobj *o, const uint8_t ws[32], const uint8_t src[32], const uint8_t scope[32], const uint8_t (*ents)[32], int ne, int ek, uint64_t es, uint64_t ee, int ngaps) {
  uint8_t pay[600], zero[32] = {0}; relay_w w; relay_w_init(&w, pay, sizeof pay); relay_epoch a = { (uint8_t)ek, es, 0 }, b = { (uint8_t)ek, ee, 0 };
  relay_w_map(&w, 8); relay_w_uint(&w, 0); relay_w_bstr(&w, src, 32);
  relay_w_uint(&w, 1); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_bstr(&w, scope, 32); relay_w_uint(&w, 1); relay_w_arr(&w, ne); for (int i = 0; i < ne; i++) relay_w_bstr(&w, ents[i], 32);
  relay_w_uint(&w, 2); relay_w_uint(&w, 0); relay_w_uint(&w, 3); relay_w_uint(&w, 10); relay_w_uint(&w, 4); relay_w_epoch(&w, &a); relay_w_uint(&w, 5); relay_w_epoch(&w, &b);
  relay_w_uint(&w, 6); relay_w_bstr(&w, zero, 32); relay_w_uint(&w, 7); relay_w_arr(&w, ngaps); for (int i = 0; i < ngaps; i++) { relay_w_arr(&w, 2); relay_w_uint(&w, 2 + 4 * i); relay_w_uint(&w, 3 + 4 * i); }
  return finish(o, RELAY_MT_COVERAGE_ATTESTATION, ws, src, pay, w.len);
}
int tb_inval(tobj *o, const uint8_t ws[32], const uint8_t issuer[32], const uint8_t scope[32], const uint8_t (*t)[32], int nt, int ek, uint64_t eff) {
  uint8_t pay[600]; relay_w w; relay_w_init(&w, pay, sizeof pay); relay_epoch e = { (uint8_t)ek, eff, 0 };
  relay_w_map(&w, 7); relay_w_uint(&w, 0); relay_w_arr(&w, nt); for (int i = 0; i < nt; i++) relay_w_bstr(&w, t[i], 32);
  relay_w_uint(&w, 1); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_bstr(&w, scope, 32); relay_w_uint(&w, 1); relay_w_arr(&w, 0);
  relay_w_uint(&w, 2); relay_w_uint(&w, 1); relay_w_uint(&w, 3); relay_w_arr(&w, 0); relay_w_uint(&w, 4); relay_w_epoch(&w, &e); relay_w_uint(&w, 5); relay_w_arr(&w, 0);
  relay_w_uint(&w, 6); relay_w_uint(&w, 0);
  return finish(o, RELAY_MT_INVALIDATION, ws, issuer, pay, w.len);
}
