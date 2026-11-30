#include "t_fixtures.h"

static bool known_ac(void *u, const uint8_t id[32]) { (void)u; uint8_t ac[32]; memset(ac, 0xAC, 32); return !memcmp(id, ac, 32); }
void pw_init(pwld *w, uint32_t rolesA) {
  memset(w, 0, sizeof *w); relay_random(w->ws, 32); relay_random(w->scope, 32);
  relay_random(w->ent[0], 32); relay_random(w->ent[1], 32); if (memcmp(w->ent[0], w->ent[1], 32) > 0) { uint8_t t[32]; memcpy(t, w->ent[0], 32); memcpy(w->ent[0], w->ent[1], 32); memcpy(w->ent[1], t, 32); }
  relay_random(w->srcA, 32); relay_random(w->srcB, 32); relay_random(w->approver, 32); relay_random(w->verifier, 32);
  w->rolesA = rolesA;
  memcpy(w->members[0].id, w->srcA, 32); w->members[0].roles = rolesA;
  memcpy(w->members[1].id, w->srcB, 32); w->members[1].roles = RELAY_ROLE_EVIDENCE_AUTHORITY;
  memcpy(w->members[2].id, w->approver, 32); w->members[2].roles = RELAY_ROLE_CONTRACT_APPROVER;
  memcpy(w->members[3].id, w->verifier, 32); w->members[3].roles = RELAY_ROLE_VERIFY;
}
static int cmp_atom(const void *a, const void *b) { return memcmp(((const relay_atom *)a)->id, ((const relay_atom *)b)->id, 32); }
int pw_eval(const pwld *w, const uint8_t *expr, size_t en, const tsr *sr, int nsr, const tcr *cr, int ncr, const uint8_t (*blk)[16], int nb,
            pobjs *po, int ekind, uint64_t evalue, uint8_t conf, relay_result *res) {
  static tobj ct; static relay_contract K; static relay_atom at[16]; static relay_cov cv[8]; static relay_inval iv[8]; static uint8_t entsbuf[80];
  int rc = tb_contract(&ct, w->ws, w->approver, w->scope, (const uint8_t (*)[32])w->ent, 2, expr, en, sr, nsr, cr, ncr, blk, nb, 128);
  if (rc) return rc;
  if ((rc = relay_contract_from_object(&ct.env, ct.oid, &K)) != 0) return rc;
  int na = 0, nc = 0, ni = 0;
  for (int i = 0; po && i < po->na; i++) if (relay_atom_from_object(&po->atoms[i].env, po->atoms[i].oid, &at[na]) == 0) na++;
  for (int i = 0; po && i < po->nc; i++) if (relay_cov_from_object(&po->covs[i].env, po->covs[i].oid, &cv[nc]) == 0) nc++;
  for (int i = 0; po && i < po->ni; i++) if (relay_inval_from_object(&po->invs[i].env, po->invs[i].oid, &iv[ni]) == 0) ni++;
  qsort(at, na, sizeof at[0], cmp_atom);
  relay_w ew; relay_w_init(&ew, entsbuf, sizeof entsbuf); relay_w_arr(&ew, 2); relay_w_bstr(&ew, w->ent[0], 32); relay_w_bstr(&ew, w->ent[1], 32);
  relay_evalctx x; memset(&x, 0, sizeof x); memcpy(x.scope_id, w->scope, 32); x.ents = relay_cur_make(entsbuf, ew.len); x.nents = 2;
  x.epoch.kind = (uint8_t)ekind; x.epoch.value = evalue; x.conf = conf; x.policy_epoch = 1; memcpy(x.trust, RELAY_TRUST_POLICY_ID, 32);
  relay_member mem[5]; for (int i = 0; i < 4; i++) mem[i] = w->members[i];
  relay_evset es = { at, (size_t)na, cv, (size_t)nc, iv, (size_t)ni, mem, 4, known_ac, NULL };
  relay_prosp_eval(&K, &x, &es, res); return 0;
}

/* Reduction fixture: AND(PRESENT(E0), PRESENT(E1)); evidence only for E0. */
typedef struct { uint8_t expr[900]; size_t en; uint8_t node0[16]; uint8_t prior[32]; uint8_t result[900]; size_t rn; relay_expr px; } redfix;
static int build_red(const pwld *w, redfix *f) {
  uint8_t a0[80], a1[80], kids[800]; size_t n0, n1; uint8_t c0[200], c1[200];
  n0 = a_sel(a0, w->ent[0], 1); n1 = a_sel(a1, w->ent[1], 1);
  size_t l0 = xn(c0, RELAY_OP_PRESENT, a0, n0, 1), l1 = xn(c1, RELAY_OP_PRESENT, a1, n1, 1);
  memcpy(kids, c0, l0); memcpy(kids + l0, c1, l1); f->en = xn(f->expr, RELAY_OP_AND, kids, l0 + l1, 2);
  if (relay_expr_parse(relay_cur_make(f->expr, f->en), &f->px)) return -1;
  memcpy(f->node0, f->px.n[1].id, 16); relay_sha256(f->expr, f->en, f->prior);
  uint8_t repl[RELAY_MAX_NODES] = {0}; repl[1] = 2;       /* node 1 (PRESENT E0) evaluates TRUE */
  return relay_expr_encode(&f->px, repl, f->result, sizeof f->result, &f->rn);
}
static int red_run(const pwld *w, int mode) {
  static redfix f; static tobj ct, atom; static relay_contract K; static relay_atom at[1]; static relay_evalctx x; static uint8_t entsbuf[80];
  if (build_red(w, &f)) return -100;
  tsr sr[1] = { { 1, RELAY_ROLE_EVIDENCE_AUTHORITY } };
  if (tb_contract(&ct, w->ws, w->approver, w->scope, (const uint8_t (*)[32])w->ent, 2, f.expr, f.en, sr, 1, NULL, 0, NULL, 0, 128)) return -101;
  relay_contract_from_object(&ct.env, ct.oid, &K);
  if (tb_atom(&atom, w->ws, w->ent[0], 1, 1, 7, 0, 0, w->srcA, 1, 1, 10, 0, 1, NULL, 0, w->srcA)) return -102;
  relay_atom_from_object(&atom.env, atom.oid, &at[0]);
  relay_w ew; relay_w_init(&ew, entsbuf, sizeof entsbuf); relay_w_arr(&ew, 2); relay_w_bstr(&ew, w->ent[0], 32); relay_w_bstr(&ew, w->ent[1], 32);
  memset(&x, 0, sizeof x); memcpy(x.scope_id, w->scope, 32); x.ents = relay_cur_make(entsbuf, ew.len); x.nents = 2; x.epoch.kind = 1; x.epoch.value = 20; x.conf = 0; x.policy_epoch = 1; memcpy(x.trust, RELAY_TRUST_POLICY_ID, 32);
  relay_member mem[4]; for (int i = 0; i < 4; i++) mem[i] = w->members[i];
  relay_evset es = { at, 1, NULL, 0, NULL, 0, mem, 4, known_ac, NULL };
  uint8_t ids[2][32]; memcpy(ids[0], atom.oid, 32); relay_random(ids[1], 32);
  uint8_t rb[900]; memcpy(rb, f.result, f.rn);
  relay_reduction rd = { f.expr, f.en, (const uint8_t (*)[16])f.node0, 1, f.prior, rb, f.rn, (const uint8_t (*)[32])ids, 1 };
  if (mode == 1) rd.nev = 2;                                   /* reference to an object nobody holds */
  if (mode == 2) rb[f.rn - 1] ^= 1;                            /* altered resulting residual */
  return relay_verify_reduction(&K, &x, &es, &rd);
}
void prosp_negative_codes(int *e1202, int *e1501, int *e1504) {
  pwld w; pw_init(&w, RELAY_ROLE_EVIDENCE_AUTHORITY);
  *e1202 = red_run(&w, 1); *e1501 = red_run(&w, 2);
  relay_evalctx a, b; memset(&a, 0, sizeof a); memset(&b, 0, sizeof b); a.epoch.value = 1; b.epoch.value = 2; uint8_t c[32] = {1};
  *e1504 = relay_merge_check(c, c, &a, &b);
}
int prosp_reduction_ok(void) { pwld w; pw_init(&w, RELAY_ROLE_EVIDENCE_AUTHORITY); return red_run(&w, 0); }
