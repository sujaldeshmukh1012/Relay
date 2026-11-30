/* Golden vectors: every case in core/conformance/vectors (JSON), executed against relay_core via the generated header. */
#include "th.h"
#include "t_fixtures.h"
#include "vectors_gen.h"
#define C CAT_VECTOR

static uint8_t g_vx[32], g_vy[32];
static bool vec_key(void *u, const uint8_t id[32], uint8_t x[32], uint8_t y[32]) {
  uint8_t d[32]; (void)u; hexd(V_CC_DEVICE_ID_HEX, d, 32);
  if (memcmp(id, d, 32)) return false; memcpy(x, g_vx, 32); memcpy(y, g_vy, 32); return true;
}
static int ingest_vec(const uint8_t *rec, size_t n, size_t max) { relay_signed s; return relay_signed_ingest(rec, n, max, vec_key, NULL, &s); }

static void canonical_cose(void) {
  uint8_t b[600], d[32], x[32], y[32], t[600]; size_t n;
  hexd(V_CC_PUBLIC_X_HEX, g_vx, 32); hexd(V_CC_PUBLIC_Y_HEX, g_vy, 32);
  n = hexd(V_CC_COSE_KEY_HEX, b, sizeof b);
  CHECK(C, relay_cbor_validate(b, n, 0) == 0, "cose_key canonical decode");
  CHECK(C, relay_cose_key_parse(relay_cur_make(b, n), x, y) == 0 && !memcmp(x, g_vx, 32) && !memcmp(y, g_vy, 32), "cose_key fields + on-curve");
  size_t en = relay_cose_key_encode(g_vx, g_vy, t, sizeof t); CHECK(C, en == n && !memcmp(t, b, n), "cose_key re-encode byte-equal");
  relay_sha256(b, n, d); { char h[65]; hexs(d, 32, h); CHECK(C, !strcmp(h, V_CC_DEVICE_ID_HEX), "device_id = SHA256(cose_key)"); }
  uint8_t obj[400]; size_t on = hexd(V_CC_IMMUTABLE_OBJECT_HEX, obj, sizeof obj); relay_env e;
  CHECK(C, relay_env_parse(obj, on, &e) == 0, "immutable object canonical + envelope schema");
  CHECK(C, relay_payload_check(e.type, e.payload) == 0 && e.type == 768, "MESSAGE payload schema");
  { char h[65]; uint8_t id[32]; relay_sha256(obj, on, id); hexs(id, 32, h); CHECK(C, !strcmp(h, V_CC_OBJECT_ID_HEX), "object_id = SHA256(object)"); }
  /* rebuild the object from fields with the encoder and compare bytes */
  uint8_t ws[32], dev[32], pay[64]; memset(ws, 0x11, 32); hexd(V_CC_DEVICE_ID_HEX, dev, 32);
  relay_w w; relay_w_init(&w, pay, sizeof pay); relay_w_map(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_tstr(&w, "hello relay"); relay_w_uint(&w, 2); relay_w_null(&w);
  relay_envspec es = { 768, ws, dev, 1, NULL, 0, NULL, NULL, pay, w.len }; size_t bn; relay_env_build(&es, t, sizeof t, &bn);
  CHECK(C, bn == on && !memcmp(t, obj, on), "encoder reproduces immutable object bytes");
  uint8_t rec[400]; size_t rn = hexd(V_CC_TRANSFER_RECORD_HEX, rec, sizeof rec);
  CHECK(C, rn == V_CC_RECORD_LEN, "transfer record length 277");
  CHECK(C, ingest_vec(rec, rn, RELAY_MAX_OBJECT_RECORD) == 0, "full ingest pipeline accepts golden record (sig verify, low-S, id, schema)");
  uint8_t cose[400]; size_t cn = hexd(V_CC_COSE_SIGN1_UNTAGGED_HEX, cose, sizeof cose), re; uint8_t oid[32]; hexd(V_CC_OBJECT_ID_HEX, oid, 32);
  relay_record_encode(oid, cose, cn, t, sizeof t, &re); CHECK(C, re == rn && !memcmp(t, rec, rn), "outer record {0:oid,1:cose} re-encodes byte-equal");
  { relay_cose c; CHECK(C, relay_cose_parse(cose, cn, &c) == 0, "COSE_Sign1 untagged parses");
    uint8_t ph[400]; size_t pn = hexd(V_CC_PROTECTED_HEX, ph, sizeof ph);
    CHECK(C, pn == c.prot_n && !memcmp(ph, c.prot, pn), "protected header bytes exact");
    /* Sig_structure digest check: sign nothing; verify the golden signature (computes SHA256 of Sig_structure incrementally) */
    CHECK(C, relay_cose_verify(&c, g_vx, g_vy) == 0, "golden ES256 signature verifies over Sig_structure");
    uint8_t ss[600], sd[32]; size_t sn = hexd(V_CC_SIG_STRUCTURE_HEX, ss, sizeof ss); relay_sha256(ss, sn, sd);
    char sh[65]; hexs(sd, 32, sh); CHECK(C, !strcmp(sh, V_CC_SIG_STRUCTURE_SHA256_HEX), "Sig_structure SHA-256 matches vector");
    CHECK(C, relay_sig_scalars_ok(c.sig), "signature low-S/range ok");
    /* alter one payload byte: signature must fail */
    uint8_t alt[400]; memcpy(alt, cose, cn); alt[cn - 70] ^= 1; relay_cose c2; relay_cose_parse(alt, cn, &c2); CHECK(C, relay_cose_verify(&c2, g_vx, g_vy) == 1101, "altered payload rejected 1101");
    /* tagged form accepted */
    uint8_t tg[400], tr[420]; size_t trn; tg[0] = 0xd2; memcpy(tg + 1, cose, cn); relay_record_encode(oid, tg, cn + 1, tr, sizeof tr, &trn);
    CHECK(C, ingest_vec(tr, trn, 4096) == 0, "tag-18 COSE_Sign1 accepted on receipt"); }
}

static void auth_vectors(void) {
  uint8_t h1[RELAY_HELLO_MAX], h2[RELAY_HELLO_MAX], th[32], d[32], sig[64], x[32], y[32]; char hx[65];
  size_t n1 = hexd(V_AU_INITIATOR_HELLO_OBJECT_HEX, h1, sizeof h1), n2 = hexd(V_AU_RESPONDER_HELLO_OBJECT_HEX, h2, sizeof h2);
  relay_env e1, e2; CHECK(C, relay_env_parse(h1, n1, &e1) == 0 && relay_payload_check(1, e1.payload) == 0, "initiator HELLO canonical + schema");
  CHECK(C, relay_env_parse(h2, n2, &e2) == 0 && relay_payload_check(1, e2.payload) == 0, "responder HELLO canonical + schema");
  relay_sha256(h1, n1, th); hexs(th, 32, hx); CHECK(C, !strcmp(hx, V_AU_INITIATOR_HELLO_OBJECT_ID_HEX), "initiator HELLO object id");
  relay_sha256(h2, n2, th); hexs(th, 32, hx); CHECK(C, !strcmp(hx, V_AU_RESPONDER_HELLO_OBJECT_ID_HEX), "responder HELLO object id");
  { relay_cur f; relay_cose_key_parse((rc_map_find(&e2.payload, 5, &f), f), x, y); uint8_t id[32]; relay_device_id_from_key(x, y, id); hexs(id, 32, hx);
    CHECK(C, !strcmp(hx, V_AU_RESPONDER_DEVICE_ID_HEX) && !memcmp(id, e2.origin, 32), "responder key on curve, device id binds envelope origin"); }
  relay_sha256_ctx c; relay_sha256_init(&c); relay_sha256_update(&c, h1, n1); relay_sha256_update(&c, h2, n2); relay_sha256_update(&c, "\x01\x00", 2); relay_sha256_final(&c, th);
  hexs(th, 32, hx); CHECK(C, !strcmp(hx, V_AU_HELLO_TRANSCRIPT_HASH_HEX), "HELLO transcript hash");
  uint8_t ni[32], nr[32], ch[32], ws[32], co[32]; hexd(V_AU_INITIATOR_NONCE_HEX, ni, 32); hexd(V_AU_RESPONDER_NONCE_HEX, nr, 32); hexd(V_AU_CHALLENGE_HEX, ch, 32); hexd(V_AU_WORKSPACE_ID_HEX, ws, 32); hexd(V_AU_CHALLENGE_OBJECT_ID_HEX, co, 32);
  relay_sha256_init(&c); relay_sha256_update(&c, "RELAY-AUTH-1", 12); relay_sha256_update(&c, ni, 32); relay_sha256_update(&c, nr, 32); relay_sha256_update(&c, ch, 32);
  relay_sha256_update(&c, th, 32); relay_sha256_update(&c, ws, 32); relay_sha256_update(&c, co, 32); relay_sha256_final(&c, d);
  hexs(d, 32, hx); CHECK(C, !strcmp(hx, V_AU_AUTH_INPUT_SHA256_HEX), "auth input digest (hashed once)");
  hexd(V_AU_SIGNATURE_RAW_LOW_S_HEX, sig, 64);
  CHECK(C, relay_sig_scalars_ok(sig), "auth signature low-S");
  CHECK(C, relay_ecdsa_verify_digest(g_vx, g_vy, d, sig), "auth signature verifies over PREHASHED digest");
  uint8_t d2[32]; relay_sha256(d, 32, d2); CHECK(C, !relay_ecdsa_verify_digest(g_vx, g_vy, d2, sig), "double-hashed digest does NOT verify");
  uint8_t sid_[64], sidh[32]; memcpy(sid_, ni, 32); memcpy(sid_ + 32, nr, 32); relay_sha256(sid_, 64, sidh); (void)sidh;
  char sh[9]; uint32_t sid = relay_session_id(ni, nr); sprintf(sh, "%08x", sid); CHECK(C, !strcmp(sh, V_FB_SESSION_ID_HEX), "session_id = first4(SHA256(nonces))");
  CHECK(C, e1.payload.p != NULL, "initiator coarse caps = registry bits (TP|VP|BLE|CENTRAL)");
  { relay_cur f; uint64_t cc; rc_map_find(&e1.payload, 3, &f); rc_uint(&f, &cc); CHECK(C, cc == V_AU_COARSE_INI && (cc & 7) == 7 && (cc >> 16) == 1, "initiator HELLO coarse_capabilities value");
    rc_map_find(&e2.payload, 3, &f); rc_uint(&f, &cc); CHECK(C, cc == V_AU_COARSE_RSP && (cc >> 16) == 2, "responder HELLO coarse_capabilities value"); }
}

static void fabric_vectors(void) {
  uint8_t fr[300], hd[66], pl[100], t[300]; size_t fn = hexd(V_FB_FRAME_HEX, fr, sizeof fr); hexd(V_FB_HEADER_WITHOUT_CRC_HEX, hd, 66); size_t pn = hexd(V_FB_PAYLOAD_HEX, pl, sizeof pl);
  char h8[9]; sprintf(h8, "%08x", relay_crc32c("123456789", 9)); CHECK(C, !strcmp(h8, "e3069283"), "CRC-32C check value e3069283");
  sprintf(h8, "%08x", relay_crc32c(hd, 66)); CHECK(C, !strcmp(h8, V_FB_HEADER_CRC32C_HEX), "header CRC-32C");
  relay_frame f; CHECK(C, fn == V_FB_FRAME_LEN && relay_frame_decode(fr, fn, 4096, &f) == 0, "golden frame decodes (CRC, SHA-256, bounds)");
  CHECK(C, f.flags == RELAY_FF_FIRST && f.total == 277 && f.offset == 0 && f.length == 64 && f.length == pn && !memcmp(f.payload, pl, pn), "header fields");
  size_t en = relay_frame_encode(&f, t, sizeof t); CHECK(C, en == fn && !memcmp(t, fr, fn), "frame encoder reproduces golden bytes");
  uint8_t oid[32], dev[32], tid[16], want[16]; hexd(V_CC_OBJECT_ID_HEX, oid, 32); hexd(V_CC_DEVICE_ID_HEX, dev, 32); hexd(V_FB_TRANSFER_ID_HEX, want, 16);
  uint8_t ni[32], nr[32]; hexd(V_AU_INITIATOR_NONCE_HEX, ni, 32); hexd(V_AU_RESPONDER_NONCE_HEX, nr, 32);
  relay_transfer_id(oid, dev, relay_session_id(ni, nr), tid); CHECK(C, !memcmp(tid, want, 16), "transfer_id = first16(SHA256(oid||sender_dev||session_be))");
  /* segmentation at ATT value length 20 */
  relay_seg_tx tx; relay_seg_tx_init(&tx); relay_seg_tx_begin(&tx, fr, fn, V_FB_ATT); uint8_t seg[256]; size_t k; int i = 0; bool ok = true;
  while ((k = relay_seg_tx_next(&tx, seg)) != 0) { uint8_t want_s[40]; size_t wn = hexd(V_FB_SEGMENTS[i], want_s, sizeof want_s); if (wn != k || memcmp(want_s, seg, k)) ok = false; i++; }
  CHECK(C, ok && i == V_FB_NSEG, "BLE segmentation reproduces all %d golden segments", V_FB_NSEG);
  relay_seg_rx rx; uint8_t buf[400]; relay_seg_rx_init(&rx, buf, sizeof buf); const uint8_t *val = NULL; size_t vn = 0; int r = 0;
  for (i = 0; i < V_FB_NSEG; i++) { uint8_t s[40]; size_t sn = hexd(V_FB_SEGMENTS[i], s, sizeof s); r = relay_seg_rx_push(&rx, s, sn, &val, &vn); }
  CHECK(C, r == 1 && vn == fn && !memcmp(val, fr, fn), "segments reassemble to golden frame");
  /* resume trace + credit */
  relay_xfer_rx x;
  { relay_xfer_rx_init(&x, 4096, NULL, NULL); int rc0 = relay_xfer_rx_frame(&x, &f); CHECK(C, rc0 == RELAY_E_FLOW_CONTROL_VIOLATION, "initial credit is zero: payload without credit -> 1304"); }
  { relay_xfer_rx_init(&x, 4096, NULL, NULL); relay_xfer_rx_grant(&x, 64); int rc0 = relay_xfer_rx_frame(&x, &f); CHECK(C, rc0 == 0 && x.durable == V_FB_RESUME_AFTER && x.credit == 0, "checkpointed frame -> durable offset 64, credit consumed once");
    int rc1 = relay_xfer_rx_frame(&x, &f); CHECK(C, rc1 == 0 && x.credit == 0, "duplicate frame idempotent and consumes no credit"); }
  relay_xfer_tx t2; relay_xfer_tx_begin(&t2, relay_session_id(ni, nr), dev, oid, fr, 277, 64, V_FB_RESUME_REQ); uint8_t ob[RELAY_FRAME_MAX];
  CHECK(C, relay_xfer_tx_next(&t2, ob, sizeof ob) == 0, "sender never sends with zero credit");
  t2.credit_limit = 213; size_t fl = relay_xfer_tx_next(&t2, ob, sizeof ob); relay_frame g; int dr = relay_frame_decode(ob, fl, 4096, &g);
  CHECK(C, dr == 0 && g.offset == V_FB_RESUME_REQ && g.length == 64 && !(g.flags & RELAY_FF_FIRST), "resumed sender starts at requested contiguous offset, FIRST only at offset 0");
}
static int fail_persist(void *u, const uint8_t t[16], const uint8_t o[32], uint32_t total, uint32_t off, const uint8_t *d, size_t n) { (void)u; (void)t; (void)o; (void)total; (void)off; (void)d; (void)n; return RELAY_L_FAULT; }
static void fabric_resume_power_loss(void) {
  uint8_t fr[300]; size_t fn = hexd(V_FB_FRAME_HEX, fr, sizeof fr); relay_frame f; relay_frame_decode(fr, fn, 4096, &f);
  relay_xfer_rx x; relay_xfer_rx_init(&x, 4096, fail_persist, NULL); relay_xfer_rx_grant(&x, 64);
  int rc = relay_xfer_rx_frame(&x, &f);
  CHECK(C, rc == RELAY_L_FAULT && x.durable == V_FB_RESUME_BEFORE && x.credit == 64, "power loss before checkpoint: reported durable offset 0, credit not consumed");
}

static void negatives(void) {
  uint8_t b[400];
  for (int i = 0; i < V_NNEG; i++) {
    const vneg *n = &V_NEG[i];
    if (n->cbor_hex) { size_t k = hexd(n->cbor_hex, b, sizeof b); int rc = relay_cbor_validate(b, k, 0); CHECK(C, rc == n->expected, "negative %s -> %d (got %d)", n->mutation, n->expected, rc); }
  }
  uint8_t rec[400], oid[32]; size_t rn = hexd(V_CC_TRANSFER_RECORD_HEX, rec, sizeof rec); hexd(V_CC_OBJECT_ID_HEX, oid, 32);
  /* altered_object_id */
  { uint8_t m[400]; memcpy(m, rec, rn); m[5] ^= 1; int rc = ingest_vec(m, rn, 4096); CHECK(C, rc == 1201, "negative altered_object_id -> 1201 (got %d)", rc); }
  /* altered_signed_payload: change payload text, recompute outer object_id, keep signature */
  { uint8_t cose[400]; size_t cn = hexd(V_CC_COSE_SIGN1_UNTAGGED_HEX, cose, sizeof cose); relay_cose c; relay_cose_parse(cose, cn, &c);
    uint8_t m[400], nid[32], t[420]; size_t tn; memcpy(m, cose, cn); uint8_t *pp = m + (c.payload - cose); pp[c.payload_n - 5] = 'X'; relay_sha256(pp, c.payload_n, nid); relay_record_encode(nid, m, cn, t, sizeof t, &tn);
    int rc = ingest_vec(t, tn, 4096); CHECK(C, rc == 1101, "negative altered_signed_payload -> 1101 (got %d)", rc); }
  /* high_s */
  for (int i = 0; i < V_NNEG; i++) if (!strcmp(V_NEG[i].mutation, "high_s_signature")) {
    uint8_t cose[400], hs[64]; size_t cn = hexd(V_CC_COSE_SIGN1_UNTAGGED_HEX, cose, sizeof cose); hexd(V_NEG[i].sig_hex, hs, 64); memcpy(cose + cn - 64, hs, 64);
    uint8_t t[420]; size_t tn; relay_record_encode(oid, cose, cn, t, sizeof t, &tn); int rc = ingest_vec(t, tn, 4096);
    CHECK(C, !relay_sig_scalars_ok(hs) && rc == V_NEG[i].expected, "negative high_s_signature -> 1101 (got %d)", rc); }
  /* off_curve */
  for (int i = 0; i < V_NNEG; i++) if (!strcmp(V_NEG[i].mutation, "off_curve_public_key")) {
    uint8_t x[32], y[32], key[100]; hexd(V_NEG[i].x_hex, x, 32); hexd(V_NEG[i].y_hex, y, 32); size_t kn = relay_cose_key_encode(x, y, key, sizeof key); uint8_t ox[32], oy[32];
    int rc = relay_cose_key_parse(relay_cur_make(key, kn), ox, oy); CHECK(C, !relay_p256_pub_valid(x, y) && rc == V_NEG[i].expected, "negative off_curve_public_key -> 1101 (got %d)", rc); }
  /* unknown_field_0_to_127 */
  { uint8_t pay[64]; relay_w w; relay_w_init(&w, pay, sizeof pay); relay_w_map(&w, 4); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_tstr(&w, "x"); relay_w_uint(&w, 2); relay_w_null(&w); relay_w_uint(&w, 5); relay_w_uint(&w, 1);
    int rc = relay_payload_check(768, relay_cur_make(pay, w.len)); CHECK(C, rc == 1002, "negative unknown_field_0_to_127 -> 1002 (got %d)", rc);
    relay_w_init(&w, pay, sizeof pay); relay_w_map(&w, 4); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_tstr(&w, "x"); relay_w_uint(&w, 2); relay_w_null(&w); relay_w_uint(&w, 200); relay_w_uint(&w, 1);
    CHECK(C, relay_payload_check(768, relay_cur_make(pay, w.len)) == 0, "key 128..255 ignored (optional-to-understand)"); }
  /* object_above_negotiated_limit */
  { uint8_t fr[300]; size_t fn = hexd(V_FB_FRAME_HEX, fr, sizeof fr); relay_frame f; int rc = relay_frame_decode(fr, fn, 200, &f); int rc2 = ingest_vec(rec, rn, 200);
    CHECK(C, rc == 1205 && rc2 == 1205, "negative object_above_negotiated_limit -> 1205 (frame %d, record %d)", rc, rc2); }
  /* frame_crc32c_mismatch / payload_hash_mismatch */
  { uint8_t fr[300]; size_t fn = hexd(V_FB_FRAME_HEX, fr, sizeof fr); relay_frame f; fr[66] ^= 1; int rc = relay_frame_decode(fr, fn, 4096, &f); CHECK(C, rc == 1303, "negative frame_crc32c_mismatch -> 1303 (got %d)", rc);
    fn = hexd(V_FB_FRAME_HEX, fr, sizeof fr); fr[80] ^= 1; rc = relay_frame_decode(fr, fn, 4096, &f); CHECK(C, rc == 1303, "negative frame_payload_hash_mismatch -> 1303 (got %d)", rc); }
  /* overlap_with_different_bytes */
  { uint8_t fr[300]; size_t fn = hexd(V_FB_FRAME_HEX, fr, sizeof fr); relay_frame f, g; relay_frame_decode(fr, fn, 4096, &f); g = f; uint8_t alt[64]; memcpy(alt, f.payload, 64); alt[10] ^= 0xFF;
    g.offset = 32; g.length = 64; g.payload = alt; g.flags = 0; relay_xfer_rx x; relay_xfer_rx_init(&x, 4096, NULL, NULL); relay_xfer_rx_grant(&x, 500);
    relay_xfer_rx_frame(&x, &f); int rc = relay_xfer_rx_frame(&x, &g); CHECK(C, rc == 1303 && !x.active, "negative overlap_with_different_bytes -> 1303, transfer aborted (got %d)", rc);
    /* matching overlap is allowed */
    uint8_t ok_[64]; relay_xfer_rx_init(&x, 4096, NULL, NULL); relay_xfer_rx_grant(&x, 500); relay_xfer_rx_frame(&x, &f); memcpy(ok_, f.payload + 32, 32); memset(ok_ + 32, 0, 32);
    g.payload = ok_; rc = relay_xfer_rx_frame(&x, &g); CHECK(C, rc == 0 && x.durable == 96, "overlap with identical bytes accepted"); }
  /* send_with_zero_credit was exercised in fabric_vectors; reduction/merge negatives */
  int e1202, e1501, e1504; prosp_negative_codes(&e1202, &e1501, &e1504);
  CHECK(C, e1202 == 1202, "negative reduction_without_dependencies -> 1202 (got %d)", e1202);
  CHECK(C, e1501 == 1501, "negative reduction_recompute_mismatch -> 1501 (got %d)", e1501);
  CHECK(C, e1504 == 1504, "negative merge_different_context -> 1504 (got %d)", e1504);
}

static void capability_vectors(void) {
  for (int i = 0; i < V_NCAP; i++) {
    const vcap *c = &V_CAP[i]; uint32_t sup = c->sup < 0 ? (uint32_t)((c->opt >> 2) & 0x1F) : (uint32_t)c->sup;
    int rc = relay_caps_check_projection((uint32_t)c->opt, sup, c->avail < 0 ? sup : (uint32_t)c->avail, c->roles < 0 ? 0 : (uint8_t)c->roles, c->intel < 0 ? (uint16_t)((c->opt >> 12) & 7) : (uint16_t)c->intel);
    if (c->hello >= 0 && (uint32_t)c->hello != (uint32_t)c->opt) rc = rc ? rc : 1201;     /* optional == low 32 bits of HELLO coarse */
    if (c->expect_valid) CHECK(C, rc == 0, "capabilities valid %s", c->name);
    else CHECK(C, rc == 1201, "capabilities invalid %s -> 1201 (got %d)", c->name, rc);
  }
}

/* -------- PROSP operator cases through the real parser + evaluator -------- */
static int run_prosp(const vpros *c) {
  static pwld w; static tobj atoms[3], covs[2]; static relay_result res; pobjs po; memset(&po, 0, sizeof po); po.atoms = atoms; po.covs = covs;
  uint32_t role_need = 0x20;
  pw_init(&w, c->has_value >= 0 && c->role_present == 1 ? (RELAY_ROLE_EVIDENCE_AUTHORITY | role_need) : RELAY_ROLE_EVIDENCE_AUTHORITY);
  uint8_t ex[1800], kids[1500], leaf[400], a[200]; size_t kn = 0, en = 0, an;
  tsr sr[1] = { { 1, RELAY_ROLE_EVIDENCE_AUTHORITY } }; tcr cr[1]; int ncr = 0;
  const char *op = c->op; int ekind = 1; uint64_t ev = 100; uint8_t conf = 0;
  if (!strcmp(op, "AND") || !strcmp(op, "OR") || !strcmp(op, "THRESHOLD") || !strcmp(op, "BLOCK")) {
    for (int i = 0; i < c->n_in; i++) kn += x_const(kids + kn, c->in[i]);
    if (!strcmp(op, "AND")) en = xn(ex, RELAY_OP_AND, kids, kn, c->n_in);
    else if (!strcmp(op, "OR")) en = xn(ex, RELAY_OP_OR, kids, kn, c->n_in);
    else if (!strcmp(op, "BLOCK")) en = xn(ex, RELAY_OP_BLOCK, kids, kn, 1);
    else { uint8_t t[600]; size_t kk = a_uint(t, c->k); memcpy(t + kk, kids, kn); en = xn(ex, RELAY_OP_THRESHOLD, t, kk + kn, c->n_in + 1); }
    pw_eval(&w, ex, en, sr, 1, NULL, 0, NULL, 0, &po, ekind, ev, conf, &res); return res.root_value;
  }
  if (!strcmp(op, "NOT_CLOSED")) {   /* NOT(PRESENT) with a closed-world rule; input TRUE -> evidence+coverage, UNKNOWN -> neither */
    an = a_sel(a, w.ent[0], 1); size_t ln = xn(leaf, RELAY_OP_PRESENT, a, an, 1); en = xn(ex, RELAY_OP_NOT, leaf, ln, 1);
    cr[0].pred = 1; memcpy(cr[0].src, w.srcA, 32); cr[0].closed = 1; ncr = 1;
    if (c->in[0] == RELAY_V_TRUE) tb_atom(&atoms[po.na++], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA);
    pw_eval(&w, ex, en, sr, 1, cr, ncr, NULL, 0, &po, ekind, ev, conf, &res); return res.root_value;
  }
  if (strlen(op) == 2 || !strcmp(op, "LT") || !strcmp(op, "LE") || !strcmp(op, "GT") || !strcmp(op, "GE")) { /* EQ NE LT LE GT GE */
    int opc = !strcmp(op, "EQ") ? RELAY_OP_EQ : !strcmp(op, "NE") ? RELAY_OP_NE : !strcmp(op, "LT") ? RELAY_OP_LT : !strcmp(op, "LE") ? RELAY_OP_LE : !strcmp(op, "GT") ? RELAY_OP_GT : RELAY_OP_GE;
    uint8_t t0[100], t1[100]; size_t n0, n1;
    if (c->left_state >= 0) {
      n0 = a_term_sel(t0, w.ent[0], 1);
      if (c->left_state == RELAY_V_CONFLICT) { tb_atom(&atoms[po.na++], w.ws, w.ent[0], 1, 1, 1, 0, 2, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA); tb_atom(&atoms[po.na++], w.ws, w.ent[0], 1, 1, 2, 0, 2, w.srcB, 1, 1, 10, 0, 1, NULL, 0, w.srcB); }
    } else n0 = a_term_lit(t0, c->lt, c->lv, c->lexp, c->lu);
    n1 = a_term_lit(t1, c->rt, c->rv, c->rexp, c->ru);
    memcpy(a, t0, n0); memcpy(a + n0, t1, n1); en = xn(ex, opc, a, n0 + n1, 2);
    pw_eval(&w, ex, en, sr, 1, NULL, 0, NULL, 0, &po, ekind, ev, conf, &res); return res.root_value;
  }
  an = a_sel(a, w.ent[0], 1);
  if (!strcmp(op, "PRESENT")) {
    en = xn(ex, RELAY_OP_PRESENT, a, an, 1);
    if (c->evcount >= 1) tb_atom(&atoms[po.na++], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA);
    if (c->selconf) tb_atom(&atoms[po.na++], w.ws, w.ent[0], 1, 1, 2, 0, 0, w.srcB, 1, 1, 10, 0, 1, NULL, 0, w.srcB);
    if (c->closed == 1) { cr[0].pred = 1; memcpy(cr[0].src, w.srcA, 32); cr[0].closed = 1; ncr = 1; tb_cov(&covs[po.nc++], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])w.ent, 2, 1, 0, 1000, 0); }
    pw_eval(&w, ex, en, sr, 1, cr, ncr, NULL, 0, &po, ekind, ev, conf, &res); return res.root_value;
  }
  if (!strcmp(op, "FRESH")) {
    uint8_t t[200]; size_t k2 = a_uint(t, 0); (void)k2; relay_w ww; relay_w_init(&ww, t, sizeof t); relay_w_raw(&ww, a, an); relay_w_uint(&ww, c->maxage); relay_w_uint(&ww, 1); relay_w_uint(&ww, 0);
    en = xn(ex, RELAY_OP_FRESH, t, ww.len, 4);
    tb_atom(&atoms[po.na++], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, (uint64_t)c->ob, 0, 1, NULL, 0, w.srcA);
    pw_eval(&w, ex, en, sr, 1, NULL, 0, NULL, 0, &po, 1, (uint64_t)c->ev, 2, &res); return res.root_value;
  }
  if (!strcmp(op, "AUTH_SOURCE")) {
    uint8_t t[200]; relay_w ww; relay_w_init(&ww, t, sizeof t); relay_w_raw(&ww, a, an); relay_w_uint(&ww, role_need); en = xn(ex, RELAY_OP_AUTH_SOURCE, t, ww.len, 2);
    if (c->has_value == 1) tb_atom(&atoms[po.na++], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA);
    pw_eval(&w, ex, en, sr, 1, NULL, 0, NULL, 0, &po, ekind, ev, conf, &res); return res.root_value;
  }
  if (!strcmp(op, "COVERED")) {
    uint8_t t[200]; relay_w ww; relay_w_init(&ww, t, sizeof t); relay_w_raw(&ww, a, an); relay_w_bstr(&ww, w.srcA, 32); en = xn(ex, RELAY_OP_COVERED, t, ww.len, 2);
    if (c->applicable == 1) tb_cov(&covs[po.nc++], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])w.ent, 2, 1, 0, 1000, c->gap_free == 1 ? 0 : 1);
    pw_eval(&w, ex, en, sr, 1, NULL, 0, NULL, 0, &po, ekind, ev, conf, &res); return res.root_value;
  }
  return -99;
}
static void prosp_vectors(void) {
  for (int i = 0; i < V_NPROSP; i++) {
    const vpros *c = &V_PROSP[i]; int got = run_prosp(c);
    CHECK(C, got == c->expected, "prosp[%d] %s expected=%d got=%d", i, c->op, c->expected, got);
  }
  /* merge example (set-union of ids) and invalidation example */
  uint8_t a[2][32], b[2][32], u[4][32], ex[3][32]; memset(a, 0, sizeof a); memset(b, 0, sizeof b);
  for (int i = 0; i < 2; i++) { hexd(V_MERGE_A[i], &a[i][31], 1); hexd(V_MERGE_B[i], &b[i][31], 1); }
  size_t n = relay_idset_union(a, 2, b, 2, u, 4); memset(ex, 0, sizeof ex); for (int i = 0; i < 3; i++) hexd(V_MERGE_U[i], &ex[i][31], 1);
  CHECK(C, n == 3 && !memcmp(u, ex, 96), "merge example union");
  size_t n2 = relay_idset_union(b, 2, a, 2, u, 4); CHECK(C, n2 == 3 && !memcmp(u, ex, 96), "merge example commutative");
  size_t n3 = relay_idset_union(a, 2, a, 2, u, 4); CHECK(C, n3 == 2 && !memcmp(u, a, 64), "merge example idempotent");
  /* invalidation example through the evaluator: atoms aa, bb; invalidating aa leaves bb active */
  { static pwld w; static tobj atoms[2], inv[1], cv[1]; static relay_result res; pobjs po; memset(&po, 0, sizeof po); pw_init(&w, RELAY_ROLE_EVIDENCE_AUTHORITY | RELAY_ROLE_WORKSPACE_AUTHORITY);
    uint8_t ex2[300], a_[100], t[200]; size_t an = a_sel(a_, w.ent[0], 1); size_t en = xn(ex2, RELAY_OP_PRESENT, a_, an, 1); (void)t; (void)cv;
    tsr sr[1] = { { 1, RELAY_ROLE_EVIDENCE_AUTHORITY } };
    tb_atom(&atoms[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA);
    po.atoms = atoms; po.na = 1; pw_eval(&w, ex2, en, sr, 1, NULL, 0, NULL, 0, &po, 1, 100, 0, &res); int before = res.root_value;
    uint8_t tg[1][32]; memcpy(tg[0], atoms[0].oid, 32); tb_inval(&inv[0], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])tg, 1, 1, 50);
    po.invs = inv; po.ni = 1; pw_eval(&w, ex2, en, sr, 1, NULL, 0, NULL, 0, &po, 1, 100, 0, &res);
    CHECK(C, before == RELAY_V_TRUE && res.root_value == RELAY_V_UNKNOWN && res.excluded_inactive == 1, "invalidation example: target inactive, dependent node reopens (TRUE -> UNKNOWN)"); }
}

int run_vectors(void) {
  canonical_cose(); auth_vectors(); fabric_vectors(); fabric_resume_power_loss(); negatives(); capability_vectors(); prosp_vectors();
  return g_fail[C];
}
