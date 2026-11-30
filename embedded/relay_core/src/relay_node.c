#include "relay/relay_node.h"
#include "relay/relay_crypto.h"
#include <string.h>

#define SEQ_BLOCK 16u

static void member_persist(relay_node *n, int i) {
  uint8_t b[132]; char key[8]; relay_member_k *m = &n->trust.mem[i];
  memcpy(b, m->id, 32); memcpy(b + 32, m->x, 32); memcpy(b + 64, m->y, 32);
  b[96] = (uint8_t)(m->roles >> 24); b[97] = (uint8_t)(m->roles >> 16); b[98] = (uint8_t)(m->roles >> 8); b[99] = (uint8_t)m->roles;
  key[0] = 'm'; key[1] = (char)('a' + i); key[2] = 0; relay_kv_set(&n->store, key, b, 100);
}
static void trust_persist(relay_node *n) {
  relay_trust *t = &n->trust; uint8_t b[112]; memcpy(b, t->ws, 32); memcpy(b + 32, t->auth_x, 32); memcpy(b + 64, t->auth_y, 32);
  for (int i = 0; i < 8; i++) { b[96 + i] = (uint8_t)(t->policy_epoch >> (56 - 8 * i)); b[104 + i] = (uint8_t)(t->workspace_epoch >> (56 - 8 * i)); }
  relay_kv_set(&n->store, "trust", b, sizeof b);
  relay_kv_set(&n->store, "cred", t->cred, t->cred_n);
}
int relay_trust_add_member(relay_node *n, const uint8_t id[32], const uint8_t x[32], const uint8_t y[32], uint32_t roles) {
  relay_trust *t = &n->trust; int slot = -1;
  for (int i = 0; i < RELAY_MAX_MEMBERS; i++) { if (t->mem[i].used && !memcmp(t->mem[i].id, id, 32)) { slot = i; break; } if (!t->mem[i].used && slot < 0) slot = i; }
  if (slot < 0) return RELAY_E_LIMIT_EXCEEDED;
  relay_member_k *m = &t->mem[slot]; bool same = m->used && !memcmp(m->x, x, 32) && !memcmp(m->y, y, 32) && m->roles == roles;
  m->used = true; memcpy(m->id, id, 32); memcpy(m->x, x, 32); memcpy(m->y, y, 32); m->roles = roles;
  if (!same) member_persist(n, slot);
  return 0;
}
uint32_t relay_node_roles(const relay_node *n, const uint8_t id[32]) {
  if (n->trust.provisioned && !memcmp(id, n->trust.auth_id, 32)) return RELAY_ROLE_WORKSPACE_AUTHORITY;
  if (!memcmp(id, n->id.id, 32)) { /* own roles come from own credential: keep in keyring if known */ }
  for (int i = 0; i < RELAY_MAX_MEMBERS; i++) if (n->trust.mem[i].used && !memcmp(n->trust.mem[i].id, id, 32)) return n->trust.mem[i].roles;
  return 0;
}
bool relay_node_keylookup(void *u, const uint8_t id[32], uint8_t x[32], uint8_t y[32]) {
  relay_node *n = u;
  if (n->trust.provisioned && !memcmp(id, n->trust.auth_id, 32)) { memcpy(x, n->trust.auth_x, 32); memcpy(y, n->trust.auth_y, 32); return true; }
  if (!memcmp(id, n->id.id, 32)) { memcpy(x, n->id.x, 32); memcpy(y, n->id.y, 32); return true; }
  for (int i = 0; i < RELAY_MAX_MEMBERS; i++) if (n->trust.mem[i].used && !memcmp(n->trust.mem[i].id, id, 32)) { memcpy(x, n->trust.mem[i].x, 32); memcpy(y, n->trust.mem[i].y, 32); return true; }
  return false;
}

int relay_node_init(relay_node *n, const relay_logdev *dev, bool entropy_ready, uint64_t manifest_epoch) {
  memset(n, 0, sizeof *n); n->health = RELAY_IS_INITIALIZING; n->entropy_ready = entropy_ready;
  int rc = relay_store_open(&n->store, dev); if (rc) { n->health = RELAY_IS_FAULTED; return rc; }  /* recovery: discards uncommitted tail, no ACKs */
  uint8_t b[160]; size_t bn;
  if (relay_kv_get(&n->store, "idkey", b, sizeof b, &bn) == 0 && bn == 96) {
    memcpy(n->id.priv, b, 32); memcpy(n->id.x, b + 32, 32); memcpy(n->id.y, b + 64, 32);
    uint8_t x[32], y[32];
    if (relay_p256_pub_from_priv(n->id.priv, x, y) != 0 || memcmp(x, n->id.x, 32) || memcmp(y, n->id.y, 32)) { n->health = RELAY_IS_FAULTED; return RELAY_L_CRYPTO; } /* crypto failure is FAULTED, not downgraded */
  } else {
    if (!entropy_ready) { n->health = RELAY_IS_INITIALIZING; return RELAY_L_STATE; }   /* never draw key material before entropy readiness */
    if (relay_p256_keygen(n->id.priv, n->id.x, n->id.y) != 0) { n->health = RELAY_IS_FAULTED; return RELAY_L_CRYPTO; }
    memcpy(b, n->id.priv, 32); memcpy(b + 32, n->id.x, 32); memcpy(b + 64, n->id.y, 32);
    if ((rc = relay_kv_set(&n->store, "idkey", b, 96)) != 0) { n->health = RELAY_IS_FAULTED; return rc; }   /* one atomic checksummed record */
  }
  relay_device_id_from_key(n->id.x, n->id.y, n->id.id);
  if (relay_kv_get(&n->store, "discsec", b, sizeof b, &bn) == 0 && bn == 32) memcpy(n->id.disc_secret, b, 32);
  else { if (!entropy_ready || relay_random(n->id.disc_secret, 32) != 0) { n->health = RELAY_IS_FAULTED; return RELAY_L_CRYPTO; } relay_kv_set(&n->store, "discsec", n->id.disc_secret, 32); }
  if (!entropy_ready || relay_random(n->id.boot_nonce, 16) != 0) { n->health = RELAY_IS_FAULTED; return RELAY_L_CRYPTO; }  /* fresh per boot, not persisted */
  /* trust */
  uint8_t tb[160]; size_t tn;
  if (relay_kv_get(&n->store, "trust", tb, sizeof tb, &tn) == 0 && tn == 112) {
    relay_trust *t = &n->trust; memcpy(t->ws, tb, 32); memcpy(t->auth_x, tb + 32, 32); memcpy(t->auth_y, tb + 64, 32);
    for (int i = 0; i < 8; i++) { t->policy_epoch = (t->policy_epoch << 8) | tb[96 + i]; t->workspace_epoch = (t->workspace_epoch << 8) | tb[104 + i]; }
    relay_device_id_from_key(t->auth_x, t->auth_y, t->auth_id);
    if (relay_kv_get(&n->store, "cred", t->cred, sizeof t->cred, &t->cred_n) == 0) {
      relay_cose c; uint8_t rid[32]; (void)rid;
      if (relay_cose_parse(t->cred, t->cred_n, &c) == 0) relay_sha256(c.payload, c.payload_n, t->cred_oid);
      t->provisioned = true;
    }
    for (int i = 0; i < RELAY_MAX_MEMBERS; i++) { char key[3] = { 'm', (char)('a' + i), 0 }; uint8_t mb[100]; size_t mn;
      if (relay_kv_get(&n->store, key, mb, sizeof mb, &mn) == 0 && mn == 100) { relay_member_k *m = &t->mem[i]; m->used = true; memcpy(m->id, mb, 32); memcpy(m->x, mb + 32, 32); memcpy(m->y, mb + 64, 32);
        m->roles = ((uint32_t)mb[96] << 24) | ((uint32_t)mb[97] << 16) | ((uint32_t)mb[98] << 8) | mb[99]; } }
  }
  uint8_t sb[8]; size_t sn; n->next_seq = 0;
  if (relay_kv_get(&n->store, "seq", sb, sizeof sb, &sn) == 0 && sn == 8) for (int i = 0; i < 8; i++) n->next_seq = (n->next_seq << 8) | sb[i];
  n->seq_persisted = n->next_seq;        /* sequence values below next_seq may have been used: never reused after reset */
  relay_caps_esp32_default(&n->caps, n->id.id, manifest_epoch);
  n->health = RELAY_IS_READY; return 0;
}

int relay_node_provision(relay_node *n, const uint8_t ws[32], const uint8_t *ak, size_t akn, const uint8_t *cred, size_t cn, uint64_t pe, uint64_t we) {
  relay_trust *t = &n->trust; uint8_t ax[32], ay[32]; int rc;
  if (cn > RELAY_CRED_MAX) return RELAY_E_LIMIT_EXCEEDED;
  if ((rc = relay_cbor_validate(ak, akn, 0)) != 0) return rc;
  if ((rc = relay_cose_key_parse(relay_cur_make(ak, akn), ax, ay)) != 0) return rc;
  relay_trust save = *t;
  memcpy(t->ws, ws, 32); memcpy(t->auth_x, ax, 32); memcpy(t->auth_y, ay, 32); relay_device_id_from_key(ax, ay, t->auth_id);
  t->policy_epoch = pe; t->workspace_epoch = we; t->provisioned = true;
  uint32_t roles; uint8_t coid[32];
  rc = relay_node_check_credential(n, cred, cn, n->id.id, ws, pe, &roles, coid);
  if (rc) { *t = save; return rc; }
  memcpy(t->cred, cred, cn); t->cred_n = cn; memcpy(t->cred_oid, coid, 32);
  trust_persist(n); relay_trust_add_member(n, n->id.id, n->id.x, n->id.y, roles); return 0;
}

int relay_node_check_credential(relay_node *n, const uint8_t *cred, size_t cn, const uint8_t subject[32], const uint8_t ws[32], uint64_t pe, uint32_t *roles, uint8_t coid[32]) {
  relay_cose c; relay_env e; int rc; const relay_trust *t = &n->trust;
  if (!t->provisioned || memcmp(ws, t->ws, 32)) return RELAY_E_UNTRUSTED_WORKSPACE;
  if (cn == 0 || cn > RELAY_CRED_MAX) return RELAY_E_AUTHENTICATION_FAILED;
  if (relay_cose_parse(cred, cn, &c) != 0 || memcmp(c.kid, t->auth_id, 32)) return RELAY_E_AUTHENTICATION_FAILED;
  if (relay_cose_verify(&c, t->auth_x, t->auth_y) != 0) return RELAY_E_AUTHENTICATION_FAILED;
  if (relay_env_parse(c.payload, c.payload_n, &e) != 0 || e.type != RELAY_MT_WORKSPACE_UPDATE || relay_payload_check(e.type, e.payload) != 0) return RELAY_E_AUTHENTICATION_FAILED;
  if (memcmp(e.origin, t->auth_id, 32) || memcmp(e.ws, ws, 32)) return RELAY_E_AUTHENTICATION_FAILED;
  uint64_t ut = 0, cpe = 0, rl = 0; relay_cur f; relay_epoch vf, vu; bool has_vu = false;
  if (!rc_map_find(&e.payload, 0, &f) || !rc_uint(&f, &ut) || ut != 0) return RELAY_E_AUTHENTICATION_FAILED;        /* ENROLL */
  const uint8_t *sp; size_t sn;
  if (!rc_map_find(&e.payload, 2, &f) || !rc_bstr(&f, &sp, &sn) || memcmp(sp, subject, 32)) return RELAY_E_AUTHENTICATION_FAILED;
  if (!rc_map_find(&e.payload, 1, &f) || !rc_uint(&f, &cpe) || cpe != pe) return RELAY_E_AUTHENTICATION_FAILED;
  if (!rc_map_find(&e.payload, 3, &f) || !rc_uint(&f, &rl) || (rl & (RELAY_ROLE_TRANSPORT | RELAY_ROLE_VERIFY)) != (RELAY_ROLE_TRANSPORT | RELAY_ROLE_VERIFY)) return RELAY_E_AUTHENTICATION_FAILED;
  if (!rc_map_find(&e.payload, 4, &f) || !relay_epoch_read(&f, &vf)) return RELAY_E_AUTHENTICATION_FAILED;
  if (!rc_map_find(&e.payload, 5, &f)) return RELAY_E_AUTHENTICATION_FAILED;
  if (!rc_peek_null(&f)) { if (!relay_epoch_read(&f, &vu)) return RELAY_E_AUTHENTICATION_FAILED; has_vu = true; }
  /* MIP-1 credentials use WORKSPACE_EPOCH so a device without wall time can decide them */
  if (vf.kind != RELAY_EPOCH_WORKSPACE || (has_vu && vu.kind != RELAY_EPOCH_WORKSPACE)) return RELAY_E_AUTHENTICATION_FAILED;
  if (t->workspace_epoch < vf.value || (has_vu && t->workspace_epoch > vu.value)) return RELAY_E_AUTHENTICATION_FAILED;
  for (int i = 0; i < t->nrevoked; i++) if (!memcmp(t->revoked[i], subject, 32)) return RELAY_E_AUTHENTICATION_FAILED;
  (void)rc; relay_sha256(c.payload, c.payload_n, coid); *roles = (uint32_t)rl; return 0;
}

static int alloc_seq(relay_node *n, uint64_t *out) {
  if (n->next_seq >= n->seq_persisted) {                    /* persist the high-water mark BEFORE handing out values */
    uint64_t hw = n->seq_persisted + SEQ_BLOCK; uint8_t b[8]; for (int i = 0; i < 8; i++) b[i] = (uint8_t)(hw >> (56 - 8 * i));
    int rc = relay_kv_set(&n->store, "seq", b, 8); if (rc) return rc; n->seq_persisted = hw;
  }
  *out = n->next_seq++; return 0;
}
int relay_node_make_object(relay_node *n, uint16_t type, const uint8_t *payload, size_t pn, const relay_epoch *exp, uint8_t oid[32], uint8_t *rec_out, size_t cap, size_t *rec_n) {
  static uint8_t obj[RELAY_MAX_OBJECT_RECORD], cose[RELAY_MAX_OBJECT_RECORD + 200]; size_t on, cn; uint64_t seq; int rc;
  if ((rc = alloc_seq(n, &seq)) != 0) return rc;
  relay_envspec s = { type, n->trust.ws, n->id.id, seq, NULL, 0, NULL, exp, payload, pn };
  if ((rc = relay_env_build(&s, obj, sizeof obj, &on)) != 0) return rc;
  relay_sha256(obj, on, oid);
  if ((rc = relay_cose_sign(n->id.priv, n->id.id, obj, on, cose, sizeof cose, &cn)) != 0) return rc;
  if ((rc = relay_record_encode(oid, cose, cn, rec_out, cap, rec_n)) != 0) return rc;
  if (*rec_n > RELAY_MAX_OBJECT_RECORD) return RELAY_E_OBJECT_TOO_LARGE;
  relay_obj_meta m; memset(&m, 0, sizeof m); memcpy(m.oid, oid, 32); memcpy(m.origin, n->id.id, 32); m.type = type; m.seq = seq; m.priority = 1;
  m.protected_ = type == RELAY_MT_MISSION_CONTRACT || type == RELAY_MT_WORKSPACE_UPDATE;
  return relay_store_commit_object(&n->store, &m, rec_out, *rec_n);
}

static bool authorized_origin(const relay_node *n, const relay_env *e) {
  uint32_t r = relay_node_roles(n, e->origin);
  switch (e->type) {
    case RELAY_MT_WORKSPACE_UPDATE: return !memcmp(e->origin, n->trust.auth_id, 32);
    case RELAY_MT_MISSION_CONTRACT: return (r & RELAY_ROLE_CONTRACT_APPROVER) != 0;
    case RELAY_MT_PROOF_CAPSULE: case RELAY_MT_WITNESS_REQUEST: case RELAY_MT_PROOF_REDUCTION: case RELAY_MT_PROOF_MERGE: case RELAY_MT_VERIFICATION_RESULT:
      return (r & RELAY_ROLE_VERIFY) != 0;
    default: return r != 0;   /* EVIDENCE_ATOM / COVERAGE / INVALIDATION / MESSAGE: member; per-predicate role is enforced by PROSP admissibility */
  }
}
static void apply_workspace_update(relay_node *n, const relay_env *e) {
  uint64_t ut = 0, pe = 0, rl = 0; relay_cur f; const uint8_t *sp; size_t sn;
  rc_map_find(&e->payload, 0, &f); rc_uint(&f, &ut); rc_map_find(&e->payload, 1, &f); rc_uint(&f, &pe);
  rc_map_find(&e->payload, 2, &f); rc_bstr(&f, &sp, &sn); rc_map_find(&e->payload, 3, &f); rc_uint(&f, &rl);
  relay_trust *t = &n->trust;
  switch (ut) {
    case 2: /* REVOKE */ { for (int i = 0; i < RELAY_MAX_MEMBERS; i++) if (t->mem[i].used && !memcmp(t->mem[i].id, sp, 32)) { t->mem[i].roles = 0; member_persist(n, i); }
      if (t->nrevoked < RELAY_MAX_REVOKED) memcpy(t->revoked[t->nrevoked++], sp, 32); break; }
    case 1: /* CHANGE_ROLES */ for (int i = 0; i < RELAY_MAX_MEMBERS; i++) if (t->mem[i].used && !memcmp(t->mem[i].id, sp, 32)) { t->mem[i].roles = (uint32_t)rl; member_persist(n, i); } break;
    case 4: /* POLICY_EPOCH */ break;
    default: break;  /* ENROLL of third parties: key arrives in session HELLO; ROTATE_KEY unsupported in this build (see STATUS.md) */
  }
  if (pe > t->policy_epoch) { t->policy_epoch = pe; trust_persist(n); }
}

int relay_node_accept(relay_node *n, const uint8_t *rec, size_t rn, const uint8_t expect_oid[32], uint8_t oid_out[32], bool *dup) {
  relay_signed s; int rc; if (dup) *dup = false;
  rc = relay_signed_ingest(rec, rn, RELAY_MAX_OBJECT_RECORD, relay_node_keylookup, n, &s); if (rc) return rc;
  if (s.env.type < 256 || !relay_type_is_mip1(s.env.type)) return RELAY_E_INVALID_OBJECT;      /* control types are never durable */
  if (expect_oid && memcmp(expect_oid, s.oid, 32)) return RELAY_E_INVALID_OBJECT;                /* full object id must match transfer */
  if (memcmp(s.env.ws, n->trust.ws, 32)) return RELAY_E_UNTRUSTED_WORKSPACE;
  /* time validity (WORKSPACE_EPOCH only; wall-clock kinds are retained as inactive) */
  if (s.env.has_exp && s.env.exp.kind == RELAY_EPOCH_WORKSPACE && n->trust.workspace_epoch > s.env.exp.value + s.env.exp.uncertainty) return RELAY_E_EXPIRED_OBJECT;
  if (!authorized_origin(n, &s.env)) return RELAY_E_UNAUTHORIZED_SOURCE;
  if (s.env.type == RELAY_MT_INVALIDATION) {   /* may target only Evidence Atoms / Coverage Attestations */
    relay_cur f; size_t cnt; const uint8_t *p; size_t pn; rc_map_find(&s.env.payload, 0, &f); rc_arr(&f, &cnt);
    for (size_t i = 0; i < cnt; i++) { rc_bstr(&f, &p, &pn); const relay_obj_info *t = relay_store_find(&n->store, p);
      if (t && t->type != RELAY_MT_EVIDENCE_ATOM && t->type != RELAY_MT_COVERAGE_ATTESTATION) return RELAY_E_INVALID_OBJECT; }
  }
  /* dependencies: bounded; a missing dependency is reported but the object is retained (spec 1202 consequence) */
  uint8_t deps[RELAY_MAX_DEPENDENCIES * 32]; uint8_t nd = 0; relay_cur f;
  if (s.env.type == RELAY_MT_EVIDENCE_ATOM && rc_map_find(&s.env.payload, 10, &f)) { size_t cnt; const uint8_t *p; size_t pn; rc_arr(&f, &cnt); for (size_t i = 0; i < cnt && nd < RELAY_MAX_DEPENDENCIES; i++) { rc_bstr(&f, &p, &pn); memcpy(deps + 32 * nd++, p, 32); } }
  relay_obj_meta m; memset(&m, 0, sizeof m); memcpy(m.oid, s.oid, 32); memcpy(m.origin, s.env.origin, 32); m.type = s.env.type; m.seq = s.env.seq; m.priority = 1;
  m.protected_ = s.env.type == RELAY_MT_MISSION_CONTRACT || s.env.type == RELAY_MT_WORKSPACE_UPDATE; m.deps = deps; m.ndeps = nd;
  rc = relay_store_commit_object(&n->store, &m, rec, rn);              /* write -> index -> commit marker */
  if (oid_out) memcpy(oid_out, s.oid, 32);
  if (rc == RELAY_L_DUPLICATE) { if (dup) *dup = true; return 0; }       /* idempotent: previously durable status */
  if (rc) return rc;
  if (s.env.type == RELAY_MT_WORKSPACE_UPDATE) apply_workspace_update(n, &s.env);
  return 0;                                                               /* caller may now ACK DURABLY_STORED */
}

void relay_discovery_temp_id(const relay_identity *id, uint64_t secs, uint8_t out[16]) {
  uint8_t m[24], h[32]; uint64_t w = secs / 900; memcpy(m, id->boot_nonce, 16);
  for (int i = 0; i < 8; i++) m[16 + i] = (uint8_t)(w >> (56 - 8 * i));
  relay_hmac_sha256(id->disc_secret, 32, m, 24, h); memcpy(out, h, 16);
}

/* ---- demo-contract evaluation support: load stored objects into PROSP structures and persist a result ---- */
int relay_node_evaluate_contract(relay_node *n, const uint8_t cid[32], const relay_epoch *ee, uint8_t tc, relay_eval_out *out) {
  static uint8_t cbuf[RELAY_MAX_OBJECT_RECORD];
  static relay_contract k; static relay_atom atoms[RELAY_NODE_EVAL_OBJS]; static relay_cov covs[RELAY_MAX_COVERAGE]; static relay_inval invs[RELAY_MAX_INVALIDATIONS];
  static relay_member mem[RELAY_MAX_MEMBERS]; static relay_result res; static uint8_t pbuf[1024], rec[RELAY_MAX_OBJECT_RECORD];
  size_t rn; int rc;
  /* contract */
  if ((rc = relay_store_read(&n->store, cid, cbuf, sizeof cbuf, &rn)) != 0) return rc;
  relay_signed cs; if ((rc = relay_signed_ingest(cbuf, rn, RELAY_MAX_OBJECT_RECORD, relay_node_keylookup, n, &cs)) != 0) return rc;
  if ((rc = relay_contract_from_object(&cs.env, cs.oid, &k)) != 0) return rc;
  relay_evalctx x; memset(&x, 0, sizeof x); memcpy(x.scope_id, k.scope_id, 32); x.ents = k.ents_cur; x.nents = k.nents; x.epoch = *ee; x.conf = tc;
  x.policy_epoch = n->trust.policy_epoch; memcpy(x.trust, RELAY_TRUST_POLICY_ID, 32);
  /* other objects: object bytes must stay resident while pointers into them are used */
  static uint8_t pool[RELAY_NODE_EVAL_OBJS][RELAY_NODE_EVAL_OBJ_BYTES]; size_t na = 0, nc = 0, ni = 0, np = 0;
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t nl = relay_store_list(&n->store, list, RELAY_STORE_MAX_OBJECTS);
  relay_signed sg;
  for (size_t i = 0; i < nl; i++) {
    uint16_t t = list[i]->type; if (t != RELAY_MT_EVIDENCE_ATOM && t != RELAY_MT_COVERAGE_ATTESTATION && t != RELAY_MT_INVALIDATION) continue;
    if (np >= RELAY_NODE_EVAL_OBJS || list[i]->size > RELAY_NODE_EVAL_OBJ_BYTES) continue;
    size_t sz; if (relay_store_read(&n->store, list[i]->oid, pool[np], RELAY_NODE_EVAL_OBJ_BYTES, &sz) != 0) continue;
    if (relay_signed_ingest(pool[np], sz, RELAY_MAX_OBJECT_RECORD, relay_node_keylookup, n, &sg) != 0) continue;
    if (t == RELAY_MT_EVIDENCE_ATOM && na < RELAY_NODE_EVAL_OBJS) { if (relay_atom_from_object(&sg.env, sg.oid, &atoms[na]) == 0) na++; }
    else if (t == RELAY_MT_COVERAGE_ATTESTATION && nc < RELAY_MAX_COVERAGE) { if (relay_cov_from_object(&sg.env, sg.oid, &covs[nc]) == 0) nc++; }
    else if (t == RELAY_MT_INVALIDATION && ni < RELAY_MAX_INVALIDATIONS) { if (relay_inval_from_object(&sg.env, sg.oid, &invs[ni]) == 0) ni++; }
    np++;
  }
  size_t nm = 0; for (int i = 0; i < RELAY_MAX_MEMBERS; i++) if (n->trust.mem[i].used && n->trust.mem[i].roles) { memcpy(mem[nm].id, n->trust.mem[i].id, 32); mem[nm].roles = n->trust.mem[i].roles; nm++; }
  relay_evset es = { atoms, na, covs, nc, invs, ni, mem, nm, NULL, NULL };
  /* atoms must be in ascending id order */
  for (size_t i = 1; i < na; i++) for (size_t j = i; j > 0 && memcmp(atoms[j - 1].id, atoms[j].id, 32) > 0; j--) { relay_atom t = atoms[j]; atoms[j] = atoms[j - 1]; atoms[j - 1] = t; }
  relay_prosp_eval(&k, &x, &es, &res);
  size_t pn; if ((rc = relay_encode_verification_result(&k, &x, &res, pbuf, sizeof pbuf, &pn)) != 0) return rc;
  uint8_t roid[32]; if ((rc = relay_node_make_object(n, RELAY_MT_VERIFICATION_RESULT, pbuf, pn, NULL, roid, rec, sizeof rec, &rn)) != 0) return rc;
  memcpy(out->contract_id, cid, 32); out->state = res.state; memcpy(out->result_oid, roid, 32); return 0;
}
