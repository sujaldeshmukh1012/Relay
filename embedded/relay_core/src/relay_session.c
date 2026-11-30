#include "relay/relay_session.h"
#include "relay/relay_crypto.h"
#include <string.h>

static const uint8_t ZERO32[32];
void (*relay_debug_hook)(const char *fmt, ...) = NULL;
#define DBG(...) do { if (relay_debug_hook) relay_debug_hook(__VA_ARGS__); } while (0)

static void set_state(relay_session *s, uint8_t st) { s->state = st; if (s->io.event) s->io.event(s->io.u, 0, st); }

/* Build, sign and emit one session-control object. payload must be in s->sa[0..pn). */
static int send_ctl(relay_session *s, uint16_t type, const uint8_t ws[32], size_t pn, uint8_t oid_out[32], uint8_t *keep, size_t *keep_n) {
  size_t on, cn, rn; uint8_t oid[32]; int rc;
  relay_envspec es = { type, ws, s->node->id.id, s->tx_seq, NULL, 0, NULL, NULL, s->sa, pn };
  if ((rc = relay_env_build(&es, s->sb, sizeof s->sb, &on)) != 0) return rc;
  relay_sha256(s->sb, on, oid);
  if (keep) { memcpy(keep, s->sb, on); *keep_n = on; }
  if ((rc = relay_cose_sign(s->node->id.priv, s->node->id.id, s->sb, on, s->sa, sizeof s->sa, &cn)) != 0) return rc;
  if ((rc = relay_record_encode(oid, s->sa, cn, s->sb, sizeof s->sb, &rn)) != 0) return rc;
  if (rn > RELAY_MAX_CONTROL_RECORD) return RELAY_E_LIMIT_EXCEEDED;
  s->tx_seq++;
  if (oid_out) memcpy(oid_out, oid, 32);
  return s->io.control ? s->io.control(s->io.u, s->sb, rn) : 0;
}

static int fail(relay_session *s, int code, const uint8_t *offending) {
  if (s->state >= RELAY_SS_HELLO_EXCHANGED && s->state < RELAY_SS_CLOSING) {      /* signed ERROR after HELLO */
    relay_w w; relay_w_init(&w, s->sa, sizeof s->sa);
    relay_w_map(&w, 4); relay_w_uint(&w, 0); relay_w_uint(&w, (uint64_t)code); relay_w_uint(&w, 1);
    if (offending) relay_w_bstr(&w, offending, 32); else relay_w_null(&w);
    relay_w_uint(&w, 2); relay_w_bool(&w, code >= 1301 && code <= 1304); relay_w_uint(&w, 3); relay_w_uint(&w, 0);
    send_ctl(s, RELAY_MT_ERROR, memcmp(s->ws, ZERO32, 32) ? s->ws : ZERO32, w.len, NULL, NULL, NULL);
    if (s->io.event) s->io.event(s->io.u, 2, code);
  }
  set_state(s, RELAY_SS_CLOSED);
  return code;
}

/* ------------------------------ HELLO ------------------------------ */
static int send_hello(relay_session *s) {
  relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); uint8_t tid[16], key[80]; size_t kn = relay_cose_key_encode(s->node->id.x, s->node->id.y, key, sizeof key);
  relay_discovery_temp_id(&s->node->id, s->now_s, tid);
  if (relay_random(s->my_nonce, 32) != 0) return RELAY_L_CRYPTO;
  relay_w_map(&w, 7);
  relay_w_uint(&w, 0); relay_w_arr(&w, 1); relay_w_arr(&w, 3); relay_w_uint(&w, 1); relay_w_uint(&w, 0); relay_w_uint(&w, 0);
  relay_w_uint(&w, 1); relay_w_bstr(&w, s->my_nonce, 32); relay_w_uint(&w, 2); relay_w_bstr(&w, tid, 16);
  relay_w_uint(&w, 3); relay_w_uint(&w, relay_caps_hello_bits(&s->node->caps)); relay_w_uint(&w, 4); relay_w_uint(&w, RELAY_OUR_FRAG_PAYLOAD);
  relay_w_uint(&w, 5); relay_w_raw(&w, key, kn); relay_w_uint(&w, 6); relay_w_uint(&w, s->initiator ? 0 : 1);
  uint8_t *keep = s->initiator ? s->hello_i : s->hello_r; size_t *kp = s->initiator ? &s->hello_i_n : &s->hello_r_n;
  return send_ctl(s, RELAY_MT_HELLO, ZERO32, w.len, NULL, keep, kp);
}
static void derive_session(relay_session *s) {
  relay_sha256_ctx c; relay_sha256_init(&c);
  relay_sha256_update(&c, s->hello_i, s->hello_i_n); relay_sha256_update(&c, s->hello_r, s->hello_r_n); relay_sha256_update(&c, "\x01\x00", 2);
  relay_sha256_final(&c, s->transcript);
  const uint8_t *ni = s->initiator ? s->my_nonce : s->peer_nonce, *nr = s->initiator ? s->peer_nonce : s->my_nonce;
  s->session_id = relay_session_id(ni, nr);
}
static int on_hello(relay_session *s, const relay_signed *g) {
  if (s->state != RELAY_SS_CONNECTED) return RELAY_E_INVALID_OBJECT;
  if (memcmp(g->env.ws, ZERO32, 32)) return RELAY_E_INVALID_OBJECT;                     /* HELLO uses the zero workspace */
  relay_cur f; uint64_t role = 9, caps = 0, frag = 0; size_t n; const uint8_t *p; size_t pn;
  rc_map_find(&g->env.payload, 6, &f); rc_uint(&f, &role);
  if (role != (s->initiator ? 1u : 0u)) return RELAY_E_INVALID_OBJECT;
  /* version selection: major 1, common minor 0 */
  bool ok = false; rc_map_find(&g->env.payload, 0, &f); rc_arr(&f, &n);
  for (size_t i = 0; i < n; i++) { size_t m; uint64_t a, b, c; rc_arr(&f, &m); rc_uint(&f, &a); rc_uint(&f, &b); rc_uint(&f, &c); if (a == 1 && b == 0) ok = true; }
  if (!ok) return RELAY_E_UNSUPPORTED_PROTOCOL;
  rc_map_find(&g->env.payload, 3, &f); rc_uint(&f, &caps); rc_map_find(&g->env.payload, 4, &f); rc_uint(&f, &frag);
  if ((caps & 7u) != 7u) return RELAY_E_INVALID_OBJECT;                              /* s14.5: registry bits 0,1,2 are mandatory */
  rc_map_find(&g->env.payload, 1, &f); rc_bstr(&f, &p, &pn); memcpy(s->peer_nonce, p, 32);
  if (g->obj_n > RELAY_HELLO_MAX) return RELAY_E_LIMIT_EXCEEDED;
  memcpy(s->peer_id, g->env.origin, 32); memcpy(s->px, g->x, 32); memcpy(s->py, g->y, 32);
  s->peer_caps.optional_capabilities = (uint32_t)caps; s->peer_caps.max_frag = (uint16_t)frag;
  if (s->initiator) { memcpy(s->hello_r, g->obj, g->obj_n); s->hello_r_n = g->obj_n; }
  else { memcpy(s->hello_i, g->obj, g->obj_n); s->hello_i_n = g->obj_n; int rc = send_hello(s); if (rc) return rc; }
  set_state(s, RELAY_SS_HELLO_EXCHANGED); derive_session(s); set_state(s, RELAY_SS_VERSION_SELECTED);
  relay_xfer_rx_init(&s->rx, RELAY_MAX_OBJECT_RECORD, NULL, NULL);
  if (s->initiator) {                                                                  /* initiator challenges first */
    memcpy(s->ws, s->node->trust.ws, 32);
    if (relay_random(s->my_chal, 32) != 0) return RELAY_L_CRYPTO;
    relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); relay_w_map(&w, 4);
    relay_w_uint(&w, 0); relay_w_bstr(&w, s->my_chal, 32); relay_w_uint(&w, 1); relay_w_bstr(&w, s->transcript, 32);
    relay_w_uint(&w, 2); relay_w_bstr(&w, s->ws, 32); relay_w_uint(&w, 3); relay_w_bstr(&w, s->node->trust.cred_oid, 32);
    int rc = send_ctl(s, RELAY_MT_AUTH_CHALLENGE, s->ws, w.len, s->my_chal_oid, NULL, NULL); if (rc) return rc;
    s->sent_chal = true;
  }
  set_state(s, RELAY_SS_AUTHENTICATING);
  return 0;
}

/* ------------------------------ AUTH ------------------------------ */
static void auth_digest(const relay_session *s, const uint8_t chal[32], const uint8_t coid[32], uint8_t d[32]) {
  relay_sha256_ctx c; relay_sha256_init(&c);
  relay_sha256_update(&c, "RELAY-AUTH-1", 12);
  relay_sha256_update(&c, s->initiator ? s->my_nonce : s->peer_nonce, 32); relay_sha256_update(&c, s->initiator ? s->peer_nonce : s->my_nonce, 32);
  relay_sha256_update(&c, chal, 32); relay_sha256_update(&c, s->transcript, 32); relay_sha256_update(&c, s->ws, 32); relay_sha256_update(&c, coid, 32);
  relay_sha256_final(&c, d);                     /* hashed exactly once; signed with the prehashed API */
}
static uint64_t own_credential_policy_epoch(const relay_session *s) {
  relay_cose c; relay_env e; relay_cur f; uint64_t pe = 0;
  if (relay_cose_parse(s->node->trust.cred, s->node->trust.cred_n, &c) == 0 &&
      relay_env_parse(c.payload, c.payload_n, &e) == 0 && rc_map_find(&e.payload, 1, &f)) rc_uint(&f, &pe);
  return pe;
}
static int answer_challenge(relay_session *s, const relay_signed *g) {
  relay_cur f; const uint8_t *p; size_t pn; uint8_t chal[32], th[32], pws[32];
  rc_map_find(&g->env.payload, 0, &f); rc_bstr(&f, &p, &pn); memcpy(chal, p, 32);
  rc_map_find(&g->env.payload, 1, &f); rc_bstr(&f, &p, &pn); memcpy(th, p, 32);
  rc_map_find(&g->env.payload, 2, &f); rc_bstr(&f, &p, &pn); memcpy(pws, p, 32);
  if (!memcmp(pws, ZERO32, 32) || memcmp(pws, g->env.ws, 32)) return RELAY_E_AUTHENTICATION_FAILED;
  if (!s->node->trust.provisioned || memcmp(pws, s->node->trust.ws, 32)) return RELAY_E_UNTRUSTED_WORKSPACE;
  if (memcmp(th, s->transcript, 32)) return RELAY_E_AUTHENTICATION_FAILED;
  memcpy(s->ws, pws, 32);
  uint8_t d[32], sig[64]; auth_digest(s, chal, g->oid, d);
  if (relay_ecdsa_sign_digest(s->node->id.priv, d, sig) != 0) return RELAY_L_CRYPTO;
  relay_sig_normalize_low_s(sig);
  relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); relay_w_map(&w, 4);
  relay_w_uint(&w, 0); relay_w_bstr(&w, g->oid, 32); relay_w_uint(&w, 1); relay_w_bstr(&w, sig, 64);
  relay_w_uint(&w, 2); relay_w_bstr(&w, s->node->trust.cred, s->node->trust.cred_n); relay_w_uint(&w, 3); relay_w_uint(&w, own_credential_policy_epoch(s));
  if (w.ovf) return RELAY_E_LIMIT_EXCEEDED;
  int rc = send_ctl(s, RELAY_MT_AUTH_RESPONSE, s->ws, w.len, NULL, NULL, NULL); if (rc) return rc;
  s->answered = true; return 0;
}
static int send_caps(relay_session *s);
static void authorized(relay_session *s) {
  set_state(s, RELAY_SS_AUTHENTICATED); set_state(s, RELAY_SS_AUTHORIZED);       /* policy is the pinned MIP-1 trust policy */
}
static int on_challenge(relay_session *s, const relay_signed *g) {
  if (s->state != RELAY_SS_AUTHENTICATING) return RELAY_E_AUTHENTICATION_FAILED;
  if (s->initiator && !s->peer_proven) return RELAY_E_AUTHENTICATION_FAILED;     /* responder challenges only after answering ours */
  if (!s->initiator && s->answered) return RELAY_E_AUTHENTICATION_FAILED;
  int rc = answer_challenge(s, g); if (rc) return rc;
  if (s->initiator) { authorized(s); return send_caps(s); }
  /* responder: now challenge the initiator */
  if (relay_random(s->my_chal, 32) != 0) return RELAY_L_CRYPTO;
  relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); relay_w_map(&w, 4);
  relay_w_uint(&w, 0); relay_w_bstr(&w, s->my_chal, 32); relay_w_uint(&w, 1); relay_w_bstr(&w, s->transcript, 32);
  relay_w_uint(&w, 2); relay_w_bstr(&w, s->ws, 32); relay_w_uint(&w, 3); relay_w_bstr(&w, s->node->trust.cred_oid, 32);
  rc = send_ctl(s, RELAY_MT_AUTH_CHALLENGE, s->ws, w.len, s->my_chal_oid, NULL, NULL); if (rc) return rc;
  s->sent_chal = true; return 0;
}
static int on_auth_response(relay_session *s, const relay_signed *g) {
  if (s->state != RELAY_SS_AUTHENTICATING || !s->sent_chal || s->peer_proven) return RELAY_E_AUTHENTICATION_FAILED;
  if (memcmp(g->env.ws, s->ws, 32)) return RELAY_E_UNTRUSTED_WORKSPACE;
  relay_cur f; const uint8_t *p; size_t pn; uint8_t coid_ref[32], sig[64]; uint64_t pe = 0;
  rc_map_find(&g->env.payload, 0, &f); rc_bstr(&f, &p, &pn); memcpy(coid_ref, p, 32);
  if (memcmp(coid_ref, s->my_chal_oid, 32)) return RELAY_E_AUTHENTICATION_FAILED;
  rc_map_find(&g->env.payload, 1, &f); rc_bstr(&f, &p, &pn); memcpy(sig, p, 64);
  rc_map_find(&g->env.payload, 3, &f); rc_uint(&f, &pe);
  uint8_t d[32]; auth_digest(s, s->my_chal, s->my_chal_oid, d);
  if (!relay_sig_scalars_ok(sig) || !relay_ecdsa_verify_digest(s->px, s->py, d, sig)) return RELAY_E_AUTHENTICATION_FAILED;
  rc_map_find(&g->env.payload, 2, &f); rc_bstr(&f, &p, &pn);
  uint32_t roles = 0; uint8_t coid[32];
  int rc = relay_node_check_credential(s->node, p, pn, s->peer_id, s->ws, pe, &roles, coid); if (rc) return rc == RELAY_E_UNTRUSTED_WORKSPACE ? rc : RELAY_E_AUTHENTICATION_FAILED;
  if ((rc = relay_node_store_cose(s->node, p, pn)) != 0) return rc;       /* hold the peer's ENROLL; learns key/roles/epoch (s14.4) */
  if (relay_node_roles(s->node, s->peer_id) == 0) return RELAY_E_AUTHENTICATION_FAILED;
  s->peer_roles = roles; s->peer_policy_epoch = pe; s->peer_proven = true;
  if (!s->initiator) { authorized(s); return send_caps(s); }
  return 0;
}

/* ------------------------------ CAPABILITIES / INVENTORY ------------------------------ */
static int send_caps(relay_session *s) {
  size_t n; int rc = relay_caps_encode(&s->node->caps, s->sa, sizeof s->sa, &n); if (rc) return rc;
  if ((rc = send_ctl(s, RELAY_MT_CAPABILITIES, s->ws, n, NULL, NULL, NULL)) != 0) return rc;
  s->sent_caps = true; return 0;
}
static int send_inventory(relay_session *s);
static void maybe_limits(relay_session *s) {
  if (s->sent_caps && s->got_caps && s->state == RELAY_SS_AUTHORIZED) {
    set_state(s, RELAY_SS_CAPABILITIES_EXCHANGED); set_state(s, RELAY_SS_LIMITS_SELECTED);
  }
}
static int on_caps(relay_session *s, const relay_signed *g) {
  if (s->state < RELAY_SS_AUTHORIZED) return RELAY_E_AUTHENTICATION_FAILED;
  if (memcmp(g->env.ws, s->ws, 32)) return RELAY_E_UNTRUSTED_WORKSPACE;
  int rc = relay_caps_decode(g->env.payload, &s->peer_caps); if (rc) return rc;
  if (memcmp(s->peer_caps.device_id, s->peer_id, 32)) return RELAY_E_INVALID_OBJECT;
  if ((rc = relay_caps_negotiate(&s->node->caps, &s->peer_caps, &s->eff)) != 0) return rc;
  relay_xfer_rx_init(&s->rx, s->eff.max_object_record, NULL, NULL);
  s->got_caps = true; maybe_limits(s);
  if (s->state == RELAY_SS_LIMITS_SELECTED && !s->inv_started) { s->inv_started = true; return send_inventory(s); }
  return 0;
}
static int send_inventory(relay_session *s) {
  const relay_obj_info *all[RELAY_STORE_MAX_OBJECTS], *list[RELAY_STORE_MAX_OBJECTS]; size_t na = relay_store_list(&s->node->store, all, RELAY_STORE_MAX_OBJECTS), n = 0;
  for (size_t i = 0; i < na; i++) if (all[i]->state != RELAY_OS_INCOMPLETE && all[i]->state != RELAY_OS_QUARANTINED && all[i]->state != RELAY_OS_EXPIRED) list[n++] = all[i];   /* never offer unverified/rejected objects */
  size_t pos = 0; uint32_t page = 0;
  do {
    size_t cnt = n - pos < RELAY_INVENTORY_PAGE ? n - pos : RELAY_INVENTORY_PAGE; relay_w w; relay_w_init(&w, s->sa, sizeof s->sa);
    relay_w_map(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, page); relay_w_uint(&w, 1); relay_w_bool(&w, pos + cnt >= n);
    relay_w_uint(&w, 2); relay_w_arr(&w, cnt);
    for (size_t i = 0; i < cnt; i++) { const relay_obj_info *e = list[pos + i]; relay_w_arr(&w, 5); relay_w_bstr(&w, e->oid, 32); relay_w_uint(&w, e->type);
      relay_w_uint(&w, e->size); relay_w_uint(&w, e->priority); relay_w_null(&w); }
    int rc = send_ctl(s, RELAY_MT_INVENTORY, s->ws, w.len, NULL, NULL, NULL); if (rc) return rc;
    pos += cnt; page++;
  } while (pos < n);
  s->inv_tx_done = true; return 0;
}
static int next_request(relay_session *s);
static int on_inventory(relay_session *s, const relay_signed *g) {
  if (s->state < RELAY_SS_LIMITS_SELECTED) return RELAY_E_AUTHENTICATION_FAILED;   /* no private inventory before authorization+limits */
  relay_cur f; uint64_t page = 0; bool fin = false; size_t cnt;
  rc_map_find(&g->env.payload, 0, &f); rc_uint(&f, &page); rc_map_find(&g->env.payload, 1, &f); rc_bool(&f, &fin);
  rc_map_find(&g->env.payload, 2, &f); rc_arr(&f, &cnt);
  if (cnt > RELAY_INVENTORY_PAGE) return RELAY_E_LIMIT_EXCEEDED;                    /* over-limit page rejected without buffering */
  if (page == 0) { s->n_peer_inv = 0; s->inv_rx_page = 0; s->inv_rx_done = false; }
  else if (page != s->inv_rx_page + 1u) return RELAY_E_INVALID_OBJECT;               /* consecutive page numbers */
  else s->inv_rx_page = (uint32_t)page;
  for (size_t i = 0; i < cnt; i++) {
    size_t m; const uint8_t *p; size_t pn; uint64_t ty, sz; rc_arr(&f, &m); rc_bstr(&f, &p, &pn); rc_uint(&f, &ty); rc_uint(&f, &sz); rc_skip(&f); rc_skip(&f);
    if (s->n_peer_inv < RELAY_PEER_INV_MAX) { memcpy(s->peer_inv[s->n_peer_inv].id, p, 32); s->peer_inv[s->n_peer_inv].type = (uint16_t)ty; s->peer_inv[s->n_peer_inv].size = (uint32_t)sz; s->n_peer_inv++; }
  }
  if (fin) s->inv_rx_done = true;
  if (s->inv_rx_done && s->inv_tx_done && s->state == RELAY_SS_LIMITS_SELECTED) { set_state(s, RELAY_SS_INVENTORY_EXCHANGED); return next_request(s); }
  return 0;
}

/* ------------------------------ requests / transfer ------------------------------ */
static const relay_peer_entry *peer_entry(const relay_session *s, const uint8_t id[32]) { for (int i = 0; i < s->n_peer_inv; i++) if (!memcmp(s->peer_inv[i].id, id, 32)) return &s->peer_inv[i]; return NULL; }
static int send_status(relay_session *s, bool with_ack) {
  relay_status st; memset(&st, 0, sizeof st); st.session_id = s->session_id; st.credit = s->rx_granted; st.max_concurrent = 1;   /* cumulative */
  if (with_ack && s->rx.active) { st.nacks = 1; relay_xfer_rx_sack(&s->rx, &st.acks[0]); }
  size_t n; int rc = relay_status_encode(&st, s->sa, sizeof s->sa, &n); if (rc) return rc;
  return s->io.status ? s->io.status(s->io.u, s->sa, n) : 0;
}
/* prepare to receive request[req_pos]: resume from durable partial bytes, grant credit */
static void settle_rx(relay_session *s) { if (s->rx_mark_valid) { s->rx_acc += s->rx_mark - s->rx.credit; s->rx_mark = s->rx.credit; } }
static int begin_receive(relay_session *s) {
  const uint8_t *oid = s->req[s->req_pos]; const relay_peer_entry *pe = peer_entry(s, oid); if (!pe) return RELAY_E_INVALID_OBJECT;
  uint8_t tid[16]; relay_transfer_id(oid, s->peer_id, s->session_id, tid);
  uint32_t have = relay_store_partial_offset(&s->node->store, oid), tot = 0; uint8_t t2[16]; uint32_t n = 0;
  settle_rx(s);                                       /* distinct payload bytes accepted so far this session */
  relay_xfer_rx_init(&s->rx, s->eff.max_object_record, NULL, NULL);
  extern int relay_session_persist_cb(void *u, const uint8_t tid[16], const uint8_t oid[32], uint32_t total, uint32_t off, const uint8_t *d, size_t n);
  s->rx.persist = relay_session_persist_cb; s->rx.pu = s;
  if (have && relay_store_partial_load(&s->node->store, oid, s->rx.buf, sizeof s->rx.buf, &n, &tot, t2) == 0 && tot == pe->size) {
    relay_xfer_rx_resume(&s->rx, s->session_id, tid, oid, pe->size, s->rx.buf, n); have = n;
  } else { have = 0; relay_xfer_rx_resume(&s->rx, s->session_id, tid, oid, pe->size, s->rx.buf, 0); }
  s->rx.active = true;
  uint64_t want = s->rx_acc + (pe->size - have);        /* credit_bytes = accepted + window, nondecreasing */
  if (want > s->rx_granted) s->rx_granted = want;
  relay_xfer_rx_grant(&s->rx, (uint32_t)(s->rx_granted - s->rx_acc)); s->rx_mark = s->rx.credit; s->rx_mark_valid = true;
  return send_status(s, have > 0);
}
int relay_session_persist_cb(void *u, const uint8_t tid[16], const uint8_t oid[32], uint32_t total, uint32_t off, const uint8_t *d, size_t n) {
  relay_session *s = u; int rc = relay_store_partial_put(&s->node->store, tid, oid, total, off, d, n); return rc == RELAY_L_DUPLICATE ? 0 : rc;
}
static int send_request(relay_session *s) {
  relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); size_t i;
  s->nreq = 0; s->req_pos = 0;
  for (i = 0; i < s->nwant && s->nreq < RELAY_REQUEST_IDS; i++) { memcpy(s->req[s->nreq++], s->peer_inv[s->want[i]].id, 32); }
  /* ids sorted ascending: inventory is id-sorted and want[] preserves order */
  relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_arr(&w, s->nreq); for (i = 0; i < s->nreq; i++) relay_w_bstr(&w, s->req[i], 32);
  uint8_t cnt = 0; uint32_t offs[RELAY_REQUEST_IDS];
  for (i = 0; i < s->nreq; i++) { offs[i] = relay_store_partial_offset(&s->node->store, s->req[i]); if (offs[i]) cnt++; }
  relay_w_uint(&w, 1); relay_w_arr(&w, cnt);
  for (i = 0; i < s->nreq; i++) if (offs[i]) { relay_w_arr(&w, 2); relay_w_bstr(&w, s->req[i], 32); relay_w_uint(&w, offs[i]); }
  int rc = send_ctl(s, RELAY_MT_OBJECT_REQUEST, s->ws, w.len, NULL, NULL, NULL); if (rc) return rc;
  set_state(s, RELAY_SS_TRANSFERRING);
  /* the sender serves in request order; shift want[] past this batch */
  memmove(s->want, s->want + s->nreq, s->nwant - s->nreq); s->nwant -= s->nreq;
  return begin_receive(s);
}
static int next_request(relay_session *s) {
  if (!s->want_built) {
    s->want_built = true; s->nwant = 0;
    for (int i = 0; i < s->n_peer_inv; i++) {
      const relay_peer_entry *e = &s->peer_inv[i];
      if (!relay_type_is_mip1(e->type) || e->type < 256) continue;                 /* control types are never durable */
      if (e->size > s->eff.max_object_record || e->size == 0) continue;
      if (relay_store_find(&s->node->store, e->id)) continue;                      /* exact inventories: only missing ids */
      s->want[s->nwant++] = (uint8_t)i;
    }
  }
  if (s->nwant == 0) return 0;
  return send_request(s);
}
static int serve_next(relay_session *s) {
  while (s->serve_pos < s->nserve) {
    const uint8_t *oid = s->serve[s->serve_pos]; size_t n;
    if (relay_store_read(&s->node->store, oid, s->txbuf, sizeof s->txbuf, &n) != 0) { s->serve_pos++; continue; }
    s->txbuf_n = n; memcpy(s->sent_oid, oid, 32);
    relay_xfer_tx_begin(&s->tx, s->session_id, s->node->id.id, oid, s->txbuf, (uint32_t)n, s->eff.max_frag, s->serve_resume[s->serve_pos]);
    s->tx.first_sent = s->tx_first_sent; s->tx.credit_limit = s->tx_limit; s->awaiting_ack = true; s->serving = true; return 0;
  }
  s->serving = false; return 0;
}
static int on_request(relay_session *s, const relay_signed *g) {
  if (s->state < RELAY_SS_INVENTORY_EXCHANGED) return RELAY_E_AUTHENTICATION_FAILED;
  relay_cur f; size_t cnt, rc_; const uint8_t *p; size_t pn;
  rc_map_find(&g->env.payload, 0, &f); rc_arr(&f, &cnt); if (cnt > RELAY_REQUEST_IDS) return RELAY_E_LIMIT_EXCEEDED;
  s->nserve = 0; s->serve_pos = 0;
  for (size_t i = 0; i < cnt; i++) { rc_bstr(&f, &p, &pn); memcpy(s->serve[s->nserve], p, 32); s->serve_resume[s->nserve] = 0; s->nserve++; }
  rc_map_find(&g->env.payload, 1, &f); rc_arr(&f, &rc_);
  if (rc_ > cnt) return RELAY_E_LIMIT_EXCEEDED;                                       /* resume entries only for requested ids */
  for (size_t i = 0; i < rc_; i++) { size_t m; uint64_t off; rc_arr(&f, &m); rc_bstr(&f, &p, &pn); rc_uint(&f, &off);
    bool found = false; for (int j = 0; j < s->nserve; j++) if (!memcmp(s->serve[j], p, 32)) { s->serve_resume[j] = (uint32_t)off; found = true; }
    if (!found) return RELAY_E_INVALID_OBJECT; }
  if (s->state == RELAY_SS_INVENTORY_EXCHANGED) set_state(s, RELAY_SS_TRANSFERRING);
  return serve_next(s);
}
int relay_session_poll(relay_session *s) {
  int sent = 0;
  while (s->serving && s->tx.active) { size_t n = relay_xfer_tx_next(&s->tx, s->frame, sizeof s->frame); if (!n) break; if (s->io.data) s->io.data(s->io.u, s->frame, n); sent++; }
  return sent;
}
int relay_session_tick(relay_session *s) { if (s->state == RELAY_SS_TRANSFERRING && s->rx.active) return send_status(s, true); return 0; }
int relay_session_on_status(relay_session *s, const uint8_t *v, size_t n) {
  relay_status st; int rc = relay_status_decode(v, n, &st); if (rc) return fail(s, rc, NULL);
  if (st.session_id != s->session_id) return fail(s, RELAY_E_FLOW_CONTROL_VIOLATION, NULL);
  if (!s->serving) return 0;
  if (st.credit > s->tx_limit) s->tx_limit = st.credit;     /* cumulative: lower/duplicate values are ignored */
  s->tx.credit_limit = s->tx_limit;
  if (st.nacks && !memcmp(st.acks[0].tid, s->tx.tid, 16) && st.acks[0].nmissing) {   /* selective repeat: rewind to first missing range */
    s->tx.next = st.acks[0].miss[0][0]; s->tx.retransmit = true; s->tx.active = true; }
  relay_session_poll(s); return 0;
}

/* ------------------------------ transfer completion ------------------------------ */
static int send_ack(relay_session *s, const uint8_t oid[32], uint8_t status) {
  relay_epoch e = { RELAY_EPOCH_WORKSPACE, s->node->trust.workspace_epoch, 0 };
  relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); relay_w_map(&w, 5);
  relay_w_uint(&w, 0); relay_w_bstr(&w, oid, 32); relay_w_uint(&w, 1); relay_w_uint(&w, status); relay_w_uint(&w, 2); relay_w_bool(&w, true); /* relay ACK, never destination */
  relay_w_uint(&w, 3); relay_w_epoch(&w, &e); relay_w_uint(&w, 4); relay_w_null(&w);
  return send_ctl(s, RELAY_MT_ACK, s->ws, w.len, NULL, NULL, NULL);
}
static int finish_receive(relay_session *s) {
  uint8_t oid[32]; bool dup; memcpy(oid, s->rx.oid, 32);
  settle_rx(s);
  int rc = relay_node_accept(s->node, s->rx.buf, s->rx.total, oid, NULL, &dup);
  relay_xfer_rx_abort(&s->rx);
  if (rc == 0) {                                        /* committed (or idempotent duplicate): only now ACK */
    DBG("object stored oid=%02x%02x%02x%02x dup=%d", oid[0], oid[1], oid[2], oid[3], (int)dup);
    relay_store_partial_clear(&s->node->store, oid);
    s->stored_count++; if (s->io.event) s->io.event(s->io.u, 1, 0);
    rc = send_ack(s, oid, RELAY_ACK_DURABLY_STORED);
  } else if (rc == RELAY_L_FAULT) { return rc; }       /* storage fault: no ACK */
  else if (rc == RELAY_E_MISSING_DEPENDENCY) {          /* retained incomplete (origin key/update unknown): not a durable-valid ACK */
    relay_store_partial_clear(&s->node->store, oid); send_ack(s, oid, RELAY_ACK_RECEIVED); rc = 0;
  }
  else {
    DBG("object rejected rc=%d oid=%02x%02x%02x%02x", rc, oid[0], oid[1], oid[2], oid[3]);
    relay_store_partial_clear(&s->node->store, oid); s->rejected_count++;
    send_ack(s, oid, RELAY_ACK_REJECTED);
    relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); relay_w_map(&w, 4); relay_w_uint(&w, 0); relay_w_uint(&w, (uint64_t)(rc > 0 ? rc : RELAY_E_INSUFFICIENT_STORAGE));
    relay_w_uint(&w, 1); relay_w_bstr(&w, oid, 32); relay_w_uint(&w, 2); relay_w_bool(&w, false); relay_w_uint(&w, 3); relay_w_uint(&w, 0);
    send_ctl(s, RELAY_MT_ERROR, s->ws, w.len, NULL, NULL, NULL);
  }
  if (rc != 0 && rc != RELAY_E_INSUFFICIENT_STORAGE && rc < 0) return rc;
  s->req_pos++;
  if (s->req_pos < s->nreq) return begin_receive(s);
  return next_request(s);                                /* next batch, if any */
}
int relay_session_on_data(relay_session *s, const uint8_t *b, size_t n) {
  DBG("on_data n=%u state=%d req_pos=%u nreq=%u rx_active=%d", (unsigned)n, s->state, (unsigned)s->req_pos, (unsigned)s->nreq, (int)s->rx.active);
  if (s->state != RELAY_SS_TRANSFERRING) { DBG("on_data: wrong state"); return fail(s, RELAY_E_FLOW_CONTROL_VIOLATION, NULL); }
  relay_frame f; int rc = relay_frame_decode(b, n, s->eff.max_object_record, &f);
  if (rc == RELAY_E_OBJECT_TOO_LARGE) { return fail(s, rc, NULL); }
  if (rc) { DBG("on_data: frame decode rc=%d", rc); send_status(s, true); return rc; }               /* corrupt frame: discard, ask again via selective ACK */
  uint8_t tid[16]; relay_transfer_id(f.oid, s->peer_id, s->session_id, tid);
  if (f.session_id != s->session_id || memcmp(tid, f.tid, 16)) { send_status(s, true); return RELAY_E_FRAGMENT_INTEGRITY_FAILED; }
  if (relay_store_find(&s->node->store, f.oid)) return 0;        /* stale/duplicate frame of an object already durable: idempotent */
  if (s->req_pos < s->nreq && memcmp(f.oid, s->req[s->req_pos], 32) && (!s->rx_mark_valid || s->rx_mark == s->rx.credit)) {
    /* The sender may serve requested objects in its own priority order (spec/02 priority classes; the request is only sorted by id).
       Accept any still-requested object as the next transfer while no bytes of the current one have arrived. */
    size_t j; for (j = s->req_pos + 1; j < s->nreq; j++) if (!memcmp(f.oid, s->req[j], 32)) break;
    if (j < s->nreq) {
      uint8_t tmp[32]; memcpy(tmp, s->req[s->req_pos], 32); memcpy(s->req[s->req_pos], s->req[j], 32); memcpy(s->req[j], tmp, 32);
      DBG("on_data: sender served request #%u first; switching", (unsigned)j);
      int br = begin_receive(s); if (br) return fail(s, br, f.oid);
    }
  }
  if (s->req_pos >= s->nreq || memcmp(f.oid, s->req[s->req_pos], 32)) {
    DBG("on_data: UNREQUESTED frame oid=%02x%02x%02x%02x req_pos=%u nreq=%u wanted=%02x%02x%02x%02x", f.oid[0], f.oid[1], f.oid[2], f.oid[3], (unsigned)s->req_pos, (unsigned)s->nreq,
        s->nreq ? s->req[s->req_pos < s->nreq ? s->req_pos : 0][0] : 0, s->nreq ? s->req[s->req_pos < s->nreq ? s->req_pos : 0][1] : 0, s->nreq ? s->req[s->req_pos < s->nreq ? s->req_pos : 0][2] : 0, s->nreq ? s->req[s->req_pos < s->nreq ? s->req_pos : 0][3] : 0);
    return fail(s, RELAY_E_FLOW_CONTROL_VIOLATION, f.oid);  /* unrequested */
  }
  rc = relay_xfer_rx_frame(&s->rx, &f);
  if (rc == 1) return finish_receive(s);
  if (rc == 0) { relay_sack sk; relay_xfer_rx_sack(&s->rx, &sk); if (sk.nmissing) send_status(s, true); return 0; }   /* gap: advertise selective ACK */
  if (rc == RELAY_E_FLOW_CONTROL_VIOLATION) { DBG("on_data: rx_frame credit/identity violation off=%u len=%u credit=%u", (unsigned)f.offset, (unsigned)f.length, (unsigned)s->rx.credit); if (++s->violations >= 3) return fail(s, rc, f.oid); return rc; }  /* stop transfer; repeated closes */
  if (rc == RELAY_E_FRAGMENT_INTEGRITY_FAILED) { settle_rx(s); relay_store_partial_clear(&s->node->store, f.oid); begin_receive(s); return rc; }
  if (rc == RELAY_L_FAULT) return rc;
  return fail(s, rc, f.oid);
}
static int on_ack(relay_session *s, const relay_signed *g) {
  if (s->state < RELAY_SS_TRANSFERRING) return RELAY_E_INVALID_OBJECT;
  relay_cur f; const uint8_t *p; size_t pn; uint64_t st = 0;
  rc_map_find(&g->env.payload, 0, &f); rc_bstr(&f, &p, &pn); rc_map_find(&g->env.payload, 1, &f); rc_uint(&f, &st);
  if (!s->awaiting_ack || memcmp(p, s->sent_oid, 32)) return 0;       /* ACKs are not themselves acknowledged; ignore unknown */
  if (st == RELAY_ACK_DURABLY_STORED) relay_store_set_state(&s->node->store, p, RELAY_OS_RELAY_ACKED);   /* DURABLY_ACKED_RELAY, not delivery */
  else if (st == RELAY_ACK_DESTINATION_APPLIED) relay_store_set_state(&s->node->store, p, RELAY_OS_DEST_ACKED);
  s->awaiting_ack = false; s->tx_first_sent = s->tx.first_sent; s->serve_pos++; return serve_next(s);
}

/* ------------------------------ dispatch ------------------------------ */
static bool seen_dup(relay_session *s, const uint8_t oid[32]) { for (int i = 0; i < s->nlast; i++) if (!memcmp(s->last_oids[i], oid, 32)) return true; return false; }
static void note_oid(relay_session *s, const uint8_t oid[32]) { memcpy(s->last_oids[s->lastpos], oid, 32); s->lastpos = (uint8_t)((s->lastpos + 1) & 3); if (s->nlast < 4) s->nlast++; }

static bool session_key(void *u, const uint8_t id[32], uint8_t x[32], uint8_t y[32]) {
  relay_session *s = u;
  if (s->have_hello_rx && !memcmp(id, s->peer_id, 32)) { memcpy(x, s->px, 32); memcpy(y, s->py, 32); return true; }
  return relay_node_keylookup(s->node, id, x, y);
}
void relay_session_init(relay_session *s, relay_node *n, const relay_io *io, bool initiator, uint64_t now_s) {
  memset(s, 0, sizeof *s); s->node = n; s->io = *io; s->initiator = initiator; s->now_s = now_s; s->state = RELAY_SS_DISCONNECTED;
}
int relay_session_start(relay_session *s) {
  set_state(s, RELAY_SS_CONNECTED);
  return s->initiator ? send_hello(s) : 0;
}
int relay_session_on_control(relay_session *s, const uint8_t *rec, size_t n) {
  if (s->state == RELAY_SS_CLOSED || s->state == RELAY_SS_DISCONNECTED) return RELAY_L_STATE;
  relay_signed g; int rc = relay_signed_ingest(rec, n, RELAY_MAX_CONTROL_RECORD, session_key, s, &g);
  if (rc) return fail(s, rc, NULL);
  uint16_t t = g.env.type;
  if (!relay_type_is_control(t) || t == RELAY_MT_OBJECT_TRANSFER) return fail(s, RELAY_E_INVALID_OBJECT, g.oid);   /* durable types travel by Fabric */
  if (t != RELAY_MT_HELLO && memcmp(g.env.origin, s->peer_id, 32)) return fail(s, RELAY_E_UNAUTHORIZED_SOURCE, g.oid);
  /* session-control sequence: exact next, or a byte-identical duplicate */
  if (g.env.seq != s->rx_seq) { if (seen_dup(s, g.oid)) return 0; return fail(s, RELAY_E_REPLAY_OR_SEQUENCE_ROLLBACK, g.oid); }
  note_oid(s, g.oid); s->rx_seq++;
  if (t >= RELAY_MT_CAPABILITIES && t != RELAY_MT_ERROR && t != RELAY_MT_SESSION_CLOSE && t != RELAY_MT_AUTH_CHALLENGE && t != RELAY_MT_AUTH_RESPONSE &&
      memcmp(g.env.ws, s->ws, 32)) return fail(s, RELAY_E_UNTRUSTED_WORKSPACE, g.oid);
  switch (t) {
    case RELAY_MT_HELLO: if (s->have_hello_rx) rc = RELAY_E_INVALID_OBJECT; else { s->have_hello_rx = true; memcpy(s->peer_id, g.env.origin, 32); memcpy(s->px, g.x, 32); memcpy(s->py, g.y, 32); rc = on_hello(s, &g); } break;
    case RELAY_MT_AUTH_CHALLENGE: rc = on_challenge(s, &g); break;
    case RELAY_MT_AUTH_RESPONSE: rc = on_auth_response(s, &g); break;
    case RELAY_MT_CAPABILITIES: rc = on_caps(s, &g); break;
    case RELAY_MT_INVENTORY: rc = on_inventory(s, &g); break;
    case RELAY_MT_OBJECT_REQUEST: rc = on_request(s, &g); break;
    case RELAY_MT_ACK: rc = on_ack(s, &g); break;
    case RELAY_MT_ERROR: set_state(s, RELAY_SS_CLOSED); return 0;
    case RELAY_MT_SESSION_CLOSE: set_state(s, RELAY_SS_CLOSED); return 0;
    default: rc = RELAY_E_INVALID_OBJECT;
  }
  if (rc == RELAY_L_FAULT) return rc;
  return rc ? fail(s, rc, g.oid) : 0;
}
int relay_session_close(relay_session *s, uint16_t reason) {
  if (s->state >= RELAY_SS_CLOSING) return 0;
  relay_w w; relay_w_init(&w, s->sa, sizeof s->sa); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_uint(&w, reason); relay_w_uint(&w, 1); relay_w_uint(&w, s->rx_seq ? s->rx_seq - 1 : 0);
  set_state(s, RELAY_SS_CLOSING);
  int rc = send_ctl(s, RELAY_MT_SESSION_CLOSE, memcmp(s->ws, ZERO32, 32) ? s->ws : ZERO32, w.len, NULL, NULL, NULL);
  set_state(s, RELAY_SS_CLOSED); return rc;
}
void relay_session_disconnect(relay_session *s) { relay_xfer_rx_abort(&s->rx); set_state(s, RELAY_SS_DISCONNECTED); }
bool relay_session_idle(const relay_session *s) {
  return s->state >= RELAY_SS_INVENTORY_EXCHANGED && s->state < RELAY_SS_CLOSING && !s->serving && !s->rx.active && s->nwant == 0 && s->req_pos >= s->nreq;
}

/* ------------------------------ BLE link ------------------------------ */
static int emit_value(relay_link *l, relay_seg_tx *tx, int ch, const uint8_t *v, size_t n) {
  int rc = relay_seg_tx_begin(tx, v, n, l->att); if (rc) return rc;
  uint8_t seg[256]; size_t k;
  while ((k = relay_seg_tx_next(tx, seg)) != 0) { int e = l->lio.emit(l->lio.u, ch, seg, k); if (e) return e; }
  return 0;
}
static int lk_control(void *u, const uint8_t *r, size_t n) { relay_link *l = u; return emit_value(l, &l->tx_ctl, RELAY_CH_CONTROL, r, n); }
static int lk_data(void *u, const uint8_t *r, size_t n) { relay_link *l = u; return emit_value(l, &l->tx_data, l->peripheral ? RELAY_CH_TX : RELAY_CH_RX, r, n); }
static int lk_status(void *u, const uint8_t *r, size_t n) { relay_link *l = u; return emit_value(l, &l->tx_status, RELAY_CH_STATUS, r, n); }
void relay_link_init(relay_link *l, relay_node *n, bool peripheral, bool initiator, size_t att, const relay_link_io *io, uint64_t now_s) {
  memset(l, 0, sizeof *l); l->lio = *io; l->peripheral = peripheral; l->att = att < RELAY_MIN_ATT_VALUE ? RELAY_MIN_ATT_VALUE : (att > 252 ? 252 : att);
  relay_seg_tx_init(&l->tx_ctl); relay_seg_tx_init(&l->tx_data); relay_seg_tx_init(&l->tx_status);
  relay_seg_rx_init(&l->rx_ctl, l->b_ctl, sizeof l->b_ctl); relay_seg_rx_init(&l->rx_data, l->b_data, sizeof l->b_data); relay_seg_rx_init(&l->rx_status, l->b_status, sizeof l->b_status);
  relay_io sio = { lk_control, lk_data, lk_status, NULL, l };
  relay_session_init(&l->sess, n, &sio, initiator, now_s);
}
void relay_link_set_att(relay_link *l, size_t att) { l->att = att < RELAY_MIN_ATT_VALUE ? RELAY_MIN_ATT_VALUE : (att > 252 ? 252 : att); }
int relay_link_start(relay_link *l) { return relay_session_start(&l->sess); }
int relay_link_on_value(relay_link *l, int ch, const uint8_t *v, size_t n) {
  relay_seg_rx *rx; const uint8_t *val; size_t vn;
  if (ch == RELAY_CH_CONTROL) rx = &l->rx_ctl;
  else if (ch == (l->peripheral ? RELAY_CH_RX : RELAY_CH_TX)) rx = &l->rx_data;
  else if (ch == RELAY_CH_STATUS) rx = &l->rx_status;
  else return RELAY_E_INVALID_OBJECT;
  int r = relay_seg_rx_push(rx, v, n, &val, &vn);
  if (r < 0) return -r;                       /* only the in-assembly value is discarded; session continues */
  if (r == 0) return 0;
  if (ch == RELAY_CH_CONTROL) return relay_session_on_control(&l->sess, val, vn);
  if (ch == RELAY_CH_STATUS) return relay_session_on_status(&l->sess, val, vn);
  return relay_session_on_data(&l->sess, val, vn);
}
