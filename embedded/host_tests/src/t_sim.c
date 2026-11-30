/* In-memory loopback sessions. LABEL: SIMULATED TRANSPORT -- two relay_link instances joined by a FIFO that carries
 * 5-byte-segmented ATT values exactly as BLE would; no radio, no NimBLE, no timing. (category: simulated-transport) */
#include "th.h"
#include "t_fixtures.h"
#define C CAT_SIM

#define QN 16384
typedef struct { int to, ch; size_t n; uint8_t d[260]; } pkt;
typedef struct net {
  pkt *q; int head, tail; relay_link *l[2]; int last_err[2];
  int data_delivered, cut_after_data;         /* drop everything after N delivered data packets (disconnect) */
  int corrupt_frame, frames_seen;            /* corrupt the Nth data-frame (0-based) in its middle segment */
  int drop_ctl_value, ctl_values_a;          /* drop A's Nth control value */
  int data_frames[2];                         /* FIRST segments seen on data characteristics per sender */
  int cap_n; uint8_t cap[40][3400]; size_t cap_len[40]; size_t cap_acc; int cap_open; /* captured control values from A */
  int errs[2][8]; int nerr[2];
} net;
typedef struct { net *n; int from; } ep;
static net g_net; static pkt g_q[QN]; static ep g_ep[2];
static int emit(void *u, int ch, const uint8_t *v, size_t n) {
  ep *e = u; net *x = e->n; pkt *p = &x->q[x->tail % QN]; p->to = 1 - e->from; p->ch = ch; p->n = n; memcpy(p->d, v, n);
  bool is_data = (ch == RELAY_CH_RX || ch == RELAY_CH_TX);
  if (ch == RELAY_CH_CONTROL && e->from == 0) {                         /* capture A's control values for replay tests */
    if (v[0] & 1) { x->cap_len[x->cap_n] = 0; }
    memcpy(x->cap[x->cap_n] + x->cap_len[x->cap_n], v + 5, n - 5); x->cap_len[x->cap_n] += n - 5;
    if (v[0] & 2) { x->cap_n++; x->ctl_values_a++; if (x->drop_ctl_value && x->ctl_values_a == x->drop_ctl_value) { x->tail -= 0; /* drop below */ p->n = 0; } }
    if (v[0] & 2 && x->drop_ctl_value && x->ctl_values_a == x->drop_ctl_value) { /* remove whole value: mark all its segments dropped */
      for (int i = x->tail - 1; i >= x->head && x->q[i % QN].ch == RELAY_CH_CONTROL && x->q[i % QN].to == 1; i--) { x->q[i % QN].n = 0; if (x->q[i % QN].d[0] & 1) break; } }
  }
  if (is_data && (v[0] & 1)) { x->data_frames[e->from]++; if (x->corrupt_frame >= 0 && x->frames_seen++ == x->corrupt_frame) x->corrupt_frame = -2 - 0; }
  if (is_data && x->corrupt_frame == -2) { if (n > 12) p->d[n - 1] ^= 0xFF; if (v[0] & 2) x->corrupt_frame = -1; }   /* corrupt every segment tail of that frame until its last segment */
  x->tail++; return 0;
}
static void pump(net *x) {
  int guard = 0;
  while (x->head < x->tail && guard++ < 2000000) {
    pkt *p = &x->q[x->head % QN]; x->head++; if (p->n == 0) continue;
    bool is_data = (p->ch == RELAY_CH_RX || p->ch == RELAY_CH_TX);
    if (x->cut_after_data > 0 && x->data_delivered >= x->cut_after_data) continue;
    if (is_data && (p->d[0] & 2)) x->data_delivered++;
    int rc = relay_link_on_value(x->l[p->to], p->ch, p->d, p->n); if (rc && x->nerr[p->to] < 8) x->errs[p->to][x->nerr[p->to]++] = rc;
    if (rc) x->last_err[p->to] = rc;
  }
}
typedef struct { tworld w; tnode a, b; relay_link *la, *lb; int states[2][16]; int nst[2]; int emitted_err[2]; } sim_t;
static relay_link g_la, g_lb; static sim_t g_s;
static void on_ev_a(void *u, int what, int arg) { (void)u; if (what == 0 && g_s.nst[0] < 16) g_s.states[0][g_s.nst[0]++] = arg; else if (what == 2) g_s.emitted_err[0] = arg; }
static void on_ev_b(void *u, int what, int arg) { (void)u; if (what == 0 && g_s.nst[1] < 16) g_s.states[1][g_s.nst[1]++] = arg; else if (what == 2) g_s.emitted_err[1] = arg; }
static void net_reset(void) { memset(&g_net, 0, sizeof g_net); g_net.q = g_q; g_net.corrupt_frame = -1; }
static void links_up(relay_node *a, relay_node *b, size_t att) {
  net_reset(); g_ep[0] = (ep){ &g_net, 0 }; g_ep[1] = (ep){ &g_net, 1 };
  relay_link_io ia = { emit, &g_ep[0] }, ib = { emit, &g_ep[1] };
  relay_link_init(&g_la, a, false, true, att, &ia, 100); relay_link_init(&g_lb, b, true, false, att, &ib, 100);
  g_net.l[0] = &g_la; g_net.l[1] = &g_lb; memset(g_s.nst, 0, sizeof g_s.nst); memset(g_s.emitted_err, 0, sizeof g_s.emitted_err);
  g_la.sess.io.event = on_ev_a; g_lb.sess.io.event = on_ev_b;
  relay_link_start(&g_lb);                      /* peripheral: central connected -> CONNECTED, waits for HELLO */
}
static void sim_nodes(uint32_t ra, uint32_t rb) { tworld_init(&g_s.w); tnode_open(&g_s.a, &g_s.w, "sa", true, ra, 1 << 20); tnode_open(&g_s.b, &g_s.w, "sb", true, rb, 1 << 20); }
static void sim_free(void) { tnode_close(&g_s.a); tnode_close(&g_s.b); }
static size_t count_objs(relay_node *n) { return n->store.nidx; }
static bool has_all(relay_node *dst, relay_node *src) { const relay_obj_info *l[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&src->store, l, RELAY_STORE_MAX_OBJECTS); for (size_t i = 0; i < k; i++) if (!relay_store_find(&dst->store, l[i]->oid)) return false; return true; }
static bool same_bytes(relay_node *a, relay_node *b) {
  const relay_obj_info *l[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&a->store, l, RELAY_STORE_MAX_OBJECTS); static uint8_t x[4096], y[4096];
  for (size_t i = 0; i < k; i++) { size_t n1, n2; if (relay_store_read(&a->store, l[i]->oid, x, sizeof x, &n1) || relay_store_read(&b->store, l[i]->oid, y, sizeof y, &n2) || n1 != n2 || memcmp(x, y, n1)) return false; }
  return true;
}
static void long_msg(tnode *t, size_t n, char c, uint8_t oid[32]) { static char body[1100]; if (n > 1024) n = 1024; memset(body, c, n); body[n] = 0; tnode_message(t, body, oid); }

static void t_full_session(size_t att) {
  sim_nodes(3, 3); uint8_t o[8][32]; tnode_message(&g_s.a, "from phone 1", o[0]); tnode_message(&g_s.a, "from phone 2", o[1]); long_msg(&g_s.a, 1000, 'k', o[2]); tnode_message(&g_s.b, "from esp32 1", o[3]); tnode_message(&g_s.b, "from esp32 2", o[4]);
  links_up(&g_s.a.node, &g_s.b.node, att); relay_link_start(&g_la); pump(&g_net);
  CHECK(C, g_net.nerr[0] == 0 && g_net.nerr[1] == 0, "ATT=%zu: no protocol errors on either side (A:%d B:%d)", att, g_net.last_err[0], g_net.last_err[1]);
  CHECK(C, g_la.sess.state == RELAY_SS_TRANSFERRING && g_lb.sess.state == RELAY_SS_TRANSFERRING, "ATT=%zu: both sessions reach TRANSFERRING (A=%d B=%d)", att, g_la.sess.state, g_lb.sess.state);
  CHECK(C, count_objs(&g_s.a.node) == 7 && count_objs(&g_s.b.node) == 7 && has_all(&g_s.a.node, &g_s.b.node) && has_all(&g_s.b.node, &g_s.a.node) && same_bytes(&g_s.a.node, &g_s.b.node), "ATT=%zu: stores converge to the union (5 messages + 2 ENROLL credentials held by both), bytes identical", att);
  CHECK(C, g_la.sess.stored_count == 2 && g_lb.sess.stored_count == 3 && g_la.sess.rejected_count == 0, "ATT=%zu: A stored 2 / B stored 3 inbound objects, none rejected", att);
  const relay_obj_info *e = relay_store_find(&g_s.a.node.store, o[0]); const relay_obj_info *e2 = relay_store_find(&g_s.b.node.store, o[3]);
  CHECK(C, e && e->state == RELAY_OS_RELAY_ACKED && e2 && e2->state == RELAY_OS_RELAY_ACKED, "ATT=%zu: sender state DURABLY_ACKED_RELAY after signed DURABLY_STORED ACK (relay, not destination)", att);
  CHECK(C, relay_session_idle(&g_la.sess) && relay_session_idle(&g_lb.sess), "ATT=%zu: sessions idle after exchange", att);
  static const int want[] = { RELAY_SS_CONNECTED, RELAY_SS_HELLO_EXCHANGED, RELAY_SS_VERSION_SELECTED, RELAY_SS_AUTHENTICATING, RELAY_SS_AUTHENTICATED, RELAY_SS_AUTHORIZED, RELAY_SS_CAPABILITIES_EXCHANGED, RELAY_SS_LIMITS_SELECTED, RELAY_SS_INVENTORY_EXCHANGED, RELAY_SS_TRANSFERRING };
  bool ok = true; for (int s = 0; s < 2; s++) { if (g_s.nst[s] < 10) { ok = false; continue; } for (int i = 0; i < 10; i++) if (g_s.states[s][i] != want[i]) ok = false; }
  CHECK(C, ok, "ATT=%zu: legal forward state path only, no skipped states (initiator and responder)", att);
  CHECK(C, relay_node_roles(&g_s.b.node, g_s.a.node.id.id) == 3 && relay_node_roles(&g_s.a.node, g_s.b.node.id.id) == 3, "ATT=%zu: peer credential roles recorded after mutual authentication", att);
  relay_session_close(&g_la.sess, 0); pump(&g_net); CHECK(C, g_la.sess.state == RELAY_SS_CLOSED && g_lb.sess.state == RELAY_SS_CLOSED, "ATT=%zu: signed SESSION_CLOSE closes both sides", att);
  /* reconnect later: nothing more to transfer (exact inventories) */
  links_up(&g_s.a.node, &g_s.b.node, att); relay_link_start(&g_la); pump(&g_net);
  CHECK(C, g_net.nerr[0] == 0 && g_la.sess.stored_count == 0 && g_lb.sess.stored_count == 0 && g_la.sess.state == RELAY_SS_INVENTORY_EXCHANGED, "ATT=%zu: second connection exchanges exact inventories and requests nothing (no duplicates)", att);
  sim_free();
}
static void t_resume(void) {
  sim_nodes(3, 3); uint8_t big[32]; long_msg(&g_s.a, 1024, 'r', big); links_up(&g_s.a.node, &g_s.b.node, 185);
  g_net.cut_after_data = 4; relay_link_start(&g_la); pump(&g_net);                           /* link drops after 4 delivered frames */
  uint32_t durable = relay_store_partial_offset(&g_s.b.node.store, big); const relay_obj_info *e = relay_store_find(&g_s.a.node.store, big);
  CHECK(C, !relay_store_find(&g_s.b.node.store, big) && durable == 4 * 128, "link cut mid-transfer: receiver holds durable partial offset %u (4 frames), no object committed", durable);
  tnode_reopen(&g_s.b, &g_s.w); relay_trust_add_member(&g_s.b.node, g_s.a.node.id.id, g_s.a.node.id.x, g_s.a.node.id.y, 3);
  CHECK(C, relay_store_partial_offset(&g_s.b.node.store, big) == durable, "receiver power-cycled: partial progress recovered from log (offset %u)", durable);
  links_up(&g_s.a.node, &g_s.b.node, 185); relay_link_start(&g_la); pump(&g_net);
  int frames_needed = (int)((e->size - durable + 127) / 128);
  CHECK(C, relay_store_find(&g_s.b.node.store, big) && g_net.nerr[1] == 0 && same_bytes(&g_s.a.node, &g_s.b.node), "reconnect: transfer completes and object bytes verify (record %u B) [A.state=%d B.state=%d errA=%d errB=%d nreq=%d nwant=%d npeer=%d]", e->size, g_la.sess.state, g_lb.sess.state, g_net.last_err[0], g_net.last_err[1], g_lb.sess.nreq, g_lb.sess.nwant, g_lb.sess.n_peer_inv);
  CHECK(C, g_net.data_frames[0] == frames_needed && frames_needed < (int)((e->size + 127) / 128), "resume offset honoured: sender transmitted %d frames (not %d from zero)", g_net.data_frames[0], (int)((e->size + 127) / 128));
  CHECK(C, relay_store_partial_offset(&g_s.b.node.store, big) == 0, "partial state cleared after commit");
  sim_free();
}
static void t_corrupt(void) {
  for (int which = 0; which < 2; which++) {
    sim_nodes(3, 3); uint8_t big[32]; long_msg(&g_s.a, 1024, 'c', big); links_up(&g_s.a.node, &g_s.b.node, 185); g_net.corrupt_frame = which == 0 ? 2 : 9;   /* middle frame / last frame (record 1.2 KB = 10 frames) */
    relay_link_start(&g_la); pump(&g_net);
    if (!relay_store_find(&g_s.b.node.store, big)) { relay_session_tick(&g_lb.sess); pump(&g_net); }                                   /* timer-driven selective ACK for a lost tail */
    bool bad_seen = false; for (int i = 0; i < g_net.nerr[1]; i++) if (g_net.errs[1][i] == 1303) bad_seen = true;
    CHECK(C, bad_seen, "corrupt %s frame: receiver detected CRC/SHA failure (1303) and discarded it", which == 0 ? "middle" : "last");
    CHECK(C, relay_store_find(&g_s.b.node.store, big) && same_bytes(&g_s.a.node, &g_s.b.node) && g_lb.sess.state == RELAY_SS_TRANSFERRING, "corrupt %s frame: recovered by selective ACK/retransmit; committed bytes identical; session alive [B.state=%d err=%d/%d nerr=%d stored=%d]", which == 0 ? "middle" : "last", g_lb.sess.state, g_net.errs[1][0], g_net.errs[1][1], g_net.nerr[1], relay_store_find(&g_s.b.node.store, big) != NULL);
    sim_free();
  }
}
static void t_negative_sessions(void) {
  /* (a) different workspace */
  { tworld w2; tworld_init(&w2); tworld_init(&g_s.w); tnode_open(&g_s.a, &g_s.w, "na", true, 3, 1 << 20); tnode_open(&g_s.b, &w2, "nb", true, 3, 1 << 20); uint8_t o[32]; tnode_message(&g_s.a, "secret", o); tnode_message(&g_s.b, "other", o);
    links_up(&g_s.a.node, &g_s.b.node, 100); relay_link_start(&g_la); pump(&g_net);
    CHECK(C, g_lb.sess.state == RELAY_SS_CLOSED && (g_net.last_err[1] == 1103 || g_net.last_err[1] == 1104), "different workspace: responder refuses (err %d) and closes", g_net.last_err[1]);
    CHECK(C, count_objs(&g_s.a.node) == 2 && count_objs(&g_s.b.node) == 2 && g_la.sess.state == RELAY_SS_CLOSED, "different workspace: no inventory or object exchanged; initiator closed by peer ERROR");
    tnode_close(&g_s.a); tnode_close(&g_s.b); }
  /* (b) forged signature on HELLO */
  { sim_nodes(3, 3); links_up(&g_s.a.node, &g_s.b.node, 100); relay_link_start(&g_la); /* flip a byte in the last segment of A's HELLO before delivery */
    pkt *last = &g_net.q[(g_net.tail - 1) % QN]; last->d[last->n - 3] ^= 0x01; pump(&g_net);
    CHECK(C, g_lb.sess.state == RELAY_SS_CLOSED && g_net.last_err[1] == 1101, "tampered HELLO signature rejected (1101), session closed (got %d)", g_net.last_err[1]); sim_free(); }
  /* (c) replayed old handshake records into a fresh session */
  { sim_nodes(3, 3); links_up(&g_s.a.node, &g_s.b.node, 100); relay_link_start(&g_la); pump(&g_net); int ncap = g_net.cap_n; static uint8_t hello[3400], chal[3400]; size_t hl = g_net.cap_len[0], cl = g_net.cap_len[1]; memcpy(hello, g_net.cap[0], hl); memcpy(chal, g_net.cap[1], cl);
    CHECK(C, ncap >= 3, "captured %d control records of a legitimate session for replay", ncap);
    links_up(&g_s.a.node, &g_s.b.node, 100); relay_session_start(&g_lb.sess);                                   /* new session; attacker plays A */
    int r1 = relay_session_on_control(&g_lb.sess, hello, hl); int r2 = relay_session_on_control(&g_lb.sess, chal, cl);
    pump(&g_net);
    CHECK(C, r1 == 0 && r2 == 1104 && g_lb.sess.state == RELAY_SS_CLOSED, "replayed HELLO+AUTH_CHALLENGE from an old session: transcript mismatch -> 1104 (got %d,%d)", r1, r2);
    links_up(&g_s.a.node, &g_s.b.node, 100); relay_session_start(&g_lb.sess); r1 = relay_session_on_control(&g_lb.sess, hello, hl); int rdup = relay_session_on_control(&g_lb.sess, hello, hl);
    CHECK(C, r1 == 0 && rdup == 0 && g_lb.sess.state != RELAY_SS_CLOSED, "byte-identical duplicate control record is ignored idempotently"); sim_free(); }
  /* (d) sequence gap */
  { sim_nodes(3, 3); links_up(&g_s.a.node, &g_s.b.node, 100); g_net.drop_ctl_value = 2; relay_link_start(&g_la); pump(&g_net); relay_session_close(&g_la.sess, 0); pump(&g_net);
    CHECK(C, g_lb.sess.state == RELAY_SS_CLOSED && g_net.last_err[1] == 1105, "control sequence gap (dropped AUTH_CHALLENGE then SESSION_CLOSE seq 2) -> 1105 (got %d)", g_net.last_err[1]); sim_free(); }
  /* (e) expired credential at the verifier's workspace epoch */
  { tworld_init(&g_s.w); tnode_open(&g_s.a, &g_s.w, "ea", false, 3, 1 << 20); tnode_open(&g_s.b, &g_s.w, "eb", true, 3, 1 << 20); uint8_t cred[600]; size_t cn;
    tcred(&g_s.w, g_s.a.node.id.x, g_s.a.node.id.y, 3, 1, 0, 1, 3, cred, sizeof cred, &cn);   /* valid through workspace epoch 3 */
    int rc = relay_node_provision(&g_s.a.node, g_s.w.ws, g_s.w.auth_cose, g_s.w.auth_cose_n, cred, cn, 1, 0); CHECK(C, rc == 0, "credential valid at provisioner's WORKSPACE_EPOCH 1 (rc=%d)", rc);
    { uint8_t up[600]; size_t un; tupd(&g_s.w, 4, g_s.w.auth.id, NULL, NULL, 0, 5, up, sizeof up, &un); CHECK(C, relay_node_store_cose(&g_s.b.node, up, un) == 0 && g_s.b.node.trust.workspace_epoch == 5, "verifier holds a POLICY_EPOCH update: current WORKSPACE_EPOCH = highest held policy_epoch = 5"); }
    links_up(&g_s.a.node, &g_s.b.node, 100); relay_link_start(&g_la); pump(&g_net);
    CHECK(C, g_lb.sess.state == RELAY_SS_CLOSED && g_s.emitted_err[1] == 1104, "credential expired at verifier's workspace epoch -> 1104, closed (got %d)", g_s.emitted_err[1]);
    CHECK(C, relay_node_roles(&g_s.b.node, g_s.a.node.id.id) == 0, "expired-credential peer is not added to the keyring"); tnode_close(&g_s.a); tnode_close(&g_s.b);
    /* credential lacking VERIFY role cannot even be provisioned */
    tworld_init(&g_s.w); tnode_open(&g_s.a, &g_s.w, "ra", false, 3, 1 << 20); tcred(&g_s.w, g_s.a.node.id.x, g_s.a.node.id.y, RELAY_ROLE_TRANSPORT, 1, 0, 0, 0, cred, sizeof cred, &cn);
    CHECK(C, relay_node_provision(&g_s.a.node, g_s.w.ws, g_s.w.auth_cose, g_s.w.auth_cose_n, cred, cn, 1, 5) == 1104, "credential without required MIP-1 roles rejected (1104)");
    tcred(&g_s.w, g_s.b.node.id.x, g_s.b.node.id.y, 3, 1, 0, 0, 0, cred, sizeof cred, &cn); CHECK(C, relay_node_provision(&g_s.a.node, g_s.w.ws, g_s.w.auth_cose, g_s.w.auth_cose_n, cred, cn, 1, 5) == 1104, "credential bound to another device id rejected (1104)");
    tcred(&g_s.w, g_s.a.node.id.x, g_s.a.node.id.y, 3, 1, 0, 0, 0, cred, sizeof cred, &cn); cred[cn - 5] ^= 1; CHECK(C, relay_node_provision(&g_s.a.node, g_s.w.ws, g_s.w.auth_cose, g_s.w.auth_cose_n, cred, cn, 1, 5) == 1104, "credential with bad authority signature rejected (1104)");
    tnode_close(&g_s.a); }
  /* (f) unrequested transfer */
  { sim_nodes(3, 3); links_up(&g_s.a.node, &g_s.b.node, 100); relay_link_start(&g_la); pump(&g_net);
    uint8_t oid[32] = {0x42}, tid[16], rec[200] = {0}, fr[RELAY_FRAME_MAX]; relay_transfer_id(oid, g_s.a.node.id.id, g_lb.sess.session_id, tid); relay_frame f = { 3, g_lb.sess.session_id, {0}, {0}, 200, 0, 128, rec }; memcpy(f.tid, tid, 16); memcpy(f.oid, oid, 32);
    size_t n = relay_frame_encode(&f, fr, sizeof fr); int rc = relay_session_on_data(&g_lb.sess, fr, n); CHECK(C, rc == 1304 && g_lb.sess.state == RELAY_SS_CLOSED, "data frame for an object nobody requested -> 1304 flow-control violation, closed (got %d)", rc); sim_free(); }
  /* (g) object with a bad signature delivered through Fabric is rejected, never committed, never ACKed DURABLY_STORED */
  { sim_nodes(3, 3); uint8_t o[32]; tnode_message(&g_s.a, "tamper me", o); links_up(&g_s.a.node, &g_s.b.node, 100);
    /* flip a byte inside the stored record of A (simulates a compromised relay): rebuild store record with corruption */
    static uint8_t rec[4096]; size_t rn; relay_store_read(&g_s.a.node.store, o, rec, sizeof rec, &rn); rec[rn - 5] ^= 1; relay_obj_meta m; memset(&m, 0, sizeof m); uint8_t o2[32]; relay_sha256(rec, rn, o2);
    relay_trust_add_member(&g_s.b.node, g_s.a.node.id.id, g_s.a.node.id.x, g_s.a.node.id.y, 3);
    int rc = relay_node_accept(&g_s.b.node, rec, rn, o, NULL, NULL); CHECK(C, rc == 1101 && !relay_store_find(&g_s.b.node.store, o), "forged object: rejected 1101 and not committed (got %d)", rc);
    rc = relay_node_accept(&g_s.b.node, rec, rn, o2, NULL, NULL); CHECK(C, rc != 0 && !relay_store_find(&g_s.b.node.store, o2), "forged object with recomputed outer id still rejected and not stored (got %d)", rc); sim_free(); }
}
static void t_evaluation(void) {
  sim_nodes(0x1B, 3); relay_node *A = &g_s.a.node, *B = &g_s.b.node; static pwld w; pw_init(&w, 0x1B); memcpy(w.ws, g_s.w.ws, 32); memcpy(w.srcA, A->id.id, 32); memcpy(w.approver, A->id.id, 32);
  memcpy(g_authctx, A->trust.cred_oid, 32);
  static tobj ct, at0, at1, iv; tsr sr[1] = { { 1, RELAY_ROLE_EVIDENCE_AUTHORITY } };
  uint8_t a0[80], a1[80], c0[200], c1[200], kids[500], ex[800]; size_t n0 = a_sel(a0, w.ent[0], 1), n1 = a_sel(a1, w.ent[1], 1), l0 = xn(c0, RELAY_OP_PRESENT, a0, n0, 1), l1 = xn(c1, RELAY_OP_PRESENT, a1, n1, 1);
  memcpy(kids, c0, l0); memcpy(kids + l0, c1, l1); size_t en = xn(ex, RELAY_OP_AND, kids, l0 + l1, 2);
  tb_contract(&ct, w.ws, A->id.id, w.scope, (const uint8_t (*)[32])w.ent, 2, ex, en, sr, 1, NULL, 0, NULL, 0, 128);
  tb_atom(&at0, w.ws, w.ent[0], 1, 1, 1, 0, 0, A->id.id, 1, 1, 10, 0, 1, NULL, 0, A->id.id); tb_atom(&at1, w.ws, w.ent[1], 1, 1, 1, 0, 0, A->id.id, 1, 1, 10, 0, 1, NULL, 0, A->id.id);
  static uint8_t rec[RELAY_MAX_OBJECT_RECORD]; size_t rn; uint8_t coid[32], a0id[32], a1id[32]; const uint8_t *sp; size_t sn; relay_cur c;
  c = ct.env.payload; rc_span(&c, &sp, &sn); int rc = relay_node_make_object(A, RELAY_MT_MISSION_CONTRACT, sp, sn, NULL, coid, rec, sizeof rec, &rn); CHECK(C, rc == 0, "device A creates+signs MISSION_CONTRACT (rc=%d)", rc);
  c = at0.env.payload; rc_span(&c, &sp, &sn); relay_node_make_object(A, RELAY_MT_EVIDENCE_ATOM, sp, sn, NULL, a0id, rec, sizeof rec, &rn);
  c = at1.env.payload; rc_span(&c, &sp, &sn); relay_node_make_object(A, RELAY_MT_EVIDENCE_ATOM, sp, sn, NULL, a1id, rec, sizeof rec, &rn);
  links_up(A, B, 20); relay_link_start(&g_la); pump(&g_net);
  CHECK(C, g_net.nerr[0] == 0 && g_net.nerr[1] == 0 && relay_store_find(&B->store, coid) && relay_store_find(&B->store, a0id) && relay_store_find(&B->store, a1id), "contract + 2 evidence atoms delivered to ESP32 B over 20-byte ATT (role CONTRACT_APPROVER/EVIDENCE accepted)");
  relay_epoch ee = { 1, 20, 0 }; relay_eval_out out; rc = relay_node_evaluate_contract(B, coid, &ee, 0, &out);
  CHECK(C, rc == 0 && out.state == RELAY_S_SUPPORTED, "demo-contract hook: B evaluates independently -> SUPPORTED, persists VERIFICATION_RESULT (rc=%d state=%d)", rc, out.state);
  CHECK(C, relay_store_find(&B->store, out.result_oid) && relay_store_find(&B->store, out.result_oid)->type == RELAY_MT_VERIFICATION_RESULT, "VERIFICATION_RESULT stored on B");
  /* A later invalidates atom 0; both reconnect; B reevaluates */
  uint8_t tg[1][32]; memcpy(tg[0], a0id, 32); tb_inval(&iv, w.ws, A->id.id, w.scope, (const uint8_t (*)[32])tg, 1, 1, 15); c = iv.env.payload; rc_span(&c, &sp, &sn); uint8_t ivid[32];
  relay_node_make_object(A, RELAY_MT_INVALIDATION, sp, sn, NULL, ivid, rec, sizeof rec, &rn);
  links_up(A, B, 185); relay_link_start(&g_la); pump(&g_net);
  CHECK(C, relay_store_find(&B->store, ivid) && relay_store_find(&A->store, out.result_oid), "invalidation reaches B; B's result reaches A on the later connection (either chronological order)");
  rc = relay_node_evaluate_contract(B, coid, &ee, 0, &out); CHECK(C, rc == 0 && out.state == RELAY_S_INCOMPLETE, "after invalidation B reopens the dependent conclusion: INCOMPLETE (rc=%d state=%d)", rc, out.state);
  relay_epoch late = { 1, 20, 0 }; relay_eval_out o2; relay_node_evaluate_contract(A, coid, &late, 0, &o2); CHECK(C, o2.state == out.state, "A (phone-side library) and B reach the same verdict from the same object set");
  sim_free();
}
int run_sim(void) {
  static const size_t atts[] = { 20, 23, 100, 185, 247 }; for (size_t i = 0; i < sizeof atts / sizeof atts[0]; i++) t_full_session(atts[i]);
  t_resume(); t_corrupt(); t_negative_sessions(); t_evaluation(); return g_fail[C];
}
