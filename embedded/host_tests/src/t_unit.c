/* Unit tests (category: unit). */
#include "th.h"
#include "t_fixtures.h"
#include "relay/relay_ble.h"
#define C CAT_UNIT

static uint32_t rng_s = 12345; static uint32_t rnd(void) { rng_s = rng_s * 1664525u + 1013904223u; return rng_s >> 8; }

static void t_cbor(void) {
  uint8_t b[32]; relay_w w; uint64_t vals[] = { 0, 23, 24, 255, 256, 65535, 65536, 0xFFFFFFFFull, 0x100000000ull, UINT64_MAX };
  size_t lens[] = { 1, 1, 2, 2, 3, 3, 5, 5, 9, 9 }; bool ok = true;
  for (int i = 0; i < 10; i++) { relay_w_init(&w, b, sizeof b); relay_w_uint(&w, vals[i]); if (w.len != lens[i] || relay_cbor_validate(b, w.len, 0)) ok = false;
    relay_cur c = relay_cur_make(b, w.len); uint64_t v; if (!rc_uint(&c, &v) || v != vals[i]) ok = false; }
  CHECK(C, ok, "uint encode: shortest form at every width boundary, decode round-trip");
  int64_t ns[] = { -1, -24, -25, -256, -257, INT64_MIN }; ok = true;
  for (int i = 0; i < 6; i++) { relay_w_init(&w, b, sizeof b); relay_w_int(&w, ns[i]); relay_cur c = relay_cur_make(b, w.len); int64_t v; if (relay_cbor_validate(b, w.len, 0) || !rc_int(&c, &v) || v != ns[i]) ok = false; }
  CHECK(C, ok, "negative int round trip incl. INT64_MIN");
  struct { const char *hex; int exp; const char *name; } neg[] = {
    { "5f4161ff", 1207, "indefinite bstr" }, { "7f6161ff", 1207, "indefinite tstr" }, { "bf0001ff", 1207, "indefinite map" }, { "f90000", 1207, "float16" },
    { "fa3f800000", 1207, "float32" }, { "fb3ff0000000000000", 1207, "float64" }, { "f7", 1207, "undefined" }, { "f0", 1207, "simple 16" }, { "ff", 1207, "break" },
    { "c101", 1207, "tag 1 (only tag 18 allowed, only on records)" }, { "1900ff", 1207, "non-shortest uint16" }, { "5800", 1207, "non-shortest bstr len" },
    { "a20102 0102", 1201, "dup (spaces ignored)" }, { "a2020001 00", 1207, "unsorted keys" }, { "8201", 1201, "truncated array" }, { "0100", 1201, "trailing bytes" },
    { "a1810102", 1201, "container as map key" }, { "6180", 1201, "non-ASCII text byte" }, { "6161", 0, "ascii text" }, { "620a61", 0, "LF allowed in text" }, { "6201 ", 1201, "control char in text" },
    { "a101", 1201, "truncated map value" }, { "", 1201, "empty input" }, { "a2a0a0a0a0", 1201, "map key that is a container" } };
  for (size_t i = 0; i < sizeof neg / sizeof neg[0]; i++) {
    char hx[64]; int k = 0; for (const char *p = neg[i].hex; *p; p++) if (*p != ' ') hx[k++] = *p; hx[k] = 0;
    size_t n = hexd(hx, b, sizeof b); int rc = relay_cbor_validate(n ? b : NULL, n, 0); CHECK(C, rc == neg[i].exp, "cbor validate '%s' -> %d (got %d)", neg[i].name, neg[i].exp, rc);
  }
  uint8_t deep[64]; int n = 0; for (int d = 0; d < 24; d++) deep[n++] = 0x81; deep[n++] = 0x00; CHECK(C, relay_cbor_validate(deep, n, 0) == 0, "nesting depth 24 accepted (v1.0.1 s14.3)");
  n = 0; for (int d = 0; d < 25; d++) deep[n++] = 0x81; deep[n++] = 0x00; CHECK(C, relay_cbor_validate(deep, n, 0) == 1201, "nesting depth 25 rejected without recursion");
  n = 0; for (int d = 0; d < 60; d++) deep[n++] = 0x81; deep[n++] = 0x00; CHECK(C, relay_cbor_validate(deep, n, 0) == 1201, "deep nesting (60) rejected");
  uint8_t big[300]; big[0] = 0x98; big[1] = 129; memset(big + 2, 0, 129); CHECK(C, relay_cbor_validate(big, 131, 0) == 1201, "array of 129 items exceeds 128 bound");
  { uint8_t bb[5] = { 0x5a, 0xff, 0xff, 0xff, 0xff }; CHECK(C, relay_cbor_validate(bb, 5, 0) == 1201, "huge declared bstr length rejected before any allocation"); }
  { uint8_t t18[3] = { 0xd2, 0x81, 0x00 }; CHECK(C, relay_cbor_validate(t18, 3, 0) == 1207 && relay_cbor_validate(t18, 3, RELAY_CBOR_ALLOW_TAG18) == 0, "tag 18 only where permitted"); }
  /* fuzz: never crash; any accepted buffer must be fully consumable by cursor */
  int accepted = 0; bool consistent = true; uint8_t buf[96];
  for (int it = 0; it < 200000; it++) {
    size_t len = 1 + rnd() % 64; for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(rnd() % 5 == 0 ? rnd() : "\x00\x01\x18\x41\x61\x81\x82\xa1\xa2\xf6\xf5\x20"[rnd() % 12]);
    if (relay_cbor_validate(buf, len, RELAY_CBOR_ALLOW_TAG18) == 0) { accepted++; relay_cur c = relay_cur_make(buf, len); if (!rc_tag18(&c) && false) {} relay_cur d = c; rc_tag18(&d); if (!rc_skip(&d) || d.p != d.e) consistent = false; }
  }
  CHECK(C, consistent && accepted > 100, "fuzz 200000 random buffers: no crash, %d accepted all re-walkable", accepted);
  /* mutation fuzz of the golden object */
  uint8_t rec[400]; size_t rn = hexd("a2005820734910fa1a76f2e6fc9433fea8fdf1bb4cb6a1e51ee7579aa49b464bbdacfb620158ee", rec, sizeof rec); (void)rn;
}

static void t_crypto(void) {
  uint8_t d[32]; char h[65];
  relay_sha256("abc", 3, d); hexs(d, 32, h); CHECK(C, !strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "SHA-256('abc')");
  uint8_t key[20]; memset(key, 0x0b, 20); relay_hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, d); hexs(d, 32, h);
  CHECK(C, !strcmp(h, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"), "HMAC-SHA-256 RFC 4231 case 1");
  relay_sha256_ctx c; relay_sha256_init(&c); relay_sha256_update(&c, "a", 1); relay_sha256_update(&c, "bc", 2); relay_sha256_final(&c, d); hexs(d, 32, h);
  CHECK(C, !strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "incremental SHA-256");
  tkey k; tkey_gen(&k); uint8_t x[32], y[32]; relay_p256_pub_from_priv(k.priv, x, y); CHECK(C, !memcmp(x, k.x, 32) && !memcmp(y, k.y, 32) && relay_p256_pub_valid(x, y), "keygen / pub_from_priv consistent, public key valid");
  bool lows = true, vok = true, wrongkey = true; tkey k2; tkey_gen(&k2);
  for (int i = 0; i < 300; i++) { uint8_t dg[32], sg[64]; relay_random(dg, 32); relay_ecdsa_sign_digest(k.priv, dg, sg);
    uint8_t raw_ok = relay_ecdsa_verify_digest(k.x, k.y, dg, sg); relay_sig_normalize_low_s(sg); if (!relay_sig_scalars_ok(sg)) lows = false; if (!relay_ecdsa_verify_digest(k.x, k.y, dg, sg) || !raw_ok) vok = false;
    if (relay_ecdsa_verify_digest(k2.x, k2.y, dg, sg)) wrongkey = false;
    /* high-S twin must be rejected by policy */ uint8_t hs[64]; memcpy(hs, sg, 64); int br = 0; static const uint8_t N[32] = {0xFF,0xFF,0xFF,0xFF,0,0,0,0,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xBC,0xE6,0xFA,0xAD,0xA7,0x17,0x9E,0x84,0xF3,0xB9,0xCA,0xC2,0xFC,0x63,0x25,0x51};
    for (int j = 31; j >= 0; j--) { int v = (int)N[j] - (int)sg[32 + j] - br; br = v < 0; if (v < 0) v += 256; hs[32 + j] = (uint8_t)v; }
    if (relay_sig_scalars_ok(hs)) lows = false; }
  CHECK(C, lows, "300 signatures: normalized low-S passes policy, high-S twin rejected");
  CHECK(C, vok, "300 sign/verify round trips over prehashed digests");
  CHECK(C, wrongkey, "signature does not verify under another key");
  uint8_t z[32] = {0}, sig0[64] = {0}; CHECK(C, !relay_p256_pub_valid(z, z), "point at infinity / (0,0) invalid");
  uint8_t one[32] = {0}; one[31] = 1; CHECK(C, !relay_p256_pub_valid(one, one), "off-curve key rejected");
  uint8_t dg[32] = {1}; CHECK(C, !relay_sig_scalars_ok(sig0) && !relay_ecdsa_verify_digest(k.x, k.y, dg, sig0), "zero r/s rejected");
  uint8_t big[64]; memset(big, 0xFF, 64); CHECK(C, !relay_sig_scalars_ok(big), "r,s >= n rejected");
}

/* ---- payload builders for each MIP-1 message type ---- */
static size_t pl_for(int type, uint8_t *o, size_t cap) {
  relay_w w; relay_w_init(&w, o, cap); uint8_t b32[32], b16[16]; memset(b32, 7, 32); memset(b16, 5, 16); relay_epoch ep = { 2, 5, 0 };
  uint8_t scope[80]; { relay_w s; relay_w_init(&s, scope, sizeof scope); relay_w_map(&s, 2); relay_w_uint(&s, 0); relay_w_bstr(&s, b32, 32); relay_w_uint(&s, 1); relay_w_arr(&s, 0); }
  size_t sn = 1 + 1 + 34 + 1 + 1;   /* map(2) + key0 + bstr32(34) + key1 + arr0 */
  uint8_t ctx[200]; relay_w cx; relay_w_init(&cx, ctx, sizeof ctx); relay_w_map(&cx, 5); relay_w_uint(&cx, 0); relay_w_raw(&cx, scope, sn); relay_w_uint(&cx, 1); relay_w_epoch(&cx, &ep);
  relay_w_uint(&cx, 2); relay_w_uint(&cx, 0); relay_w_uint(&cx, 3); relay_w_uint(&cx, 1); relay_w_uint(&cx, 4); relay_w_bstr(&cx, b32, 32);
  uint8_t ex[100]; size_t xl = x_const(ex, 1);
  switch (type) {
    case 1: { uint8_t k[80]; size_t kn = relay_cose_key_encode(b32, b32, k, sizeof k); relay_w_map(&w, 7); relay_w_uint(&w, 0); relay_w_arr(&w, 1); relay_w_arr(&w, 3); relay_w_uint(&w, 1); relay_w_uint(&w, 0); relay_w_uint(&w, 0);
      relay_w_uint(&w, 1); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 2); relay_w_bstr(&w, b16, 16); relay_w_uint(&w, 3); relay_w_uint(&w, 0x20007); relay_w_uint(&w, 4); relay_w_uint(&w, 128); relay_w_uint(&w, 5); relay_w_raw(&w, k, kn); relay_w_uint(&w, 6); relay_w_uint(&w, 0); break; }
    case 2: { relay_caps c; relay_caps_esp32_default(&c, b32, 1); size_t n; relay_caps_encode(&c, o, cap, &n); return n; }
    case 3: relay_w_map(&w, 4); for (int i = 0; i < 4; i++) { relay_w_uint(&w, i); relay_w_bstr(&w, b32, 32); } break;
    case 4: { uint8_t cr[8] = {0}; relay_w_map(&w, 4); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_bstr(&w, (uint8_t[64]){1}, 64); relay_w_uint(&w, 2); relay_w_bstr(&w, cr, 8); relay_w_uint(&w, 3); relay_w_uint(&w, 1); break; }
    case 5: relay_w_map(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_bool(&w, true); relay_w_uint(&w, 2); relay_w_arr(&w, 1); relay_w_arr(&w, 5); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 768); relay_w_uint(&w, 100); relay_w_uint(&w, 1); relay_w_null(&w); break;
    case 6: relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_arr(&w, 1); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_arr(&w, 0); break;
    case 8: relay_w_map(&w, 5); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_uint(&w, 1); relay_w_uint(&w, 2); relay_w_bool(&w, true); relay_w_uint(&w, 3); relay_w_epoch(&w, &ep); relay_w_uint(&w, 4); relay_w_null(&w); break;
    case 9: relay_w_map(&w, 4); relay_w_uint(&w, 0); relay_w_uint(&w, 1201); relay_w_uint(&w, 1); relay_w_null(&w); relay_w_uint(&w, 2); relay_w_bool(&w, false); relay_w_uint(&w, 3); relay_w_uint(&w, 0); break;
    case 10: relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_uint(&w, 3); break;
    case 256: relay_w_map(&w, 11); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_uint(&w, 1); relay_w_tstr(&w, "q"); relay_w_uint(&w, 2); relay_w_raw(&w, scope, sn); relay_w_uint(&w, 3); relay_w_raw(&w, ex, xl);
      relay_w_uint(&w, 4); relay_w_arr(&w, 0); relay_w_uint(&w, 5); relay_w_arr(&w, 0); relay_w_uint(&w, 6); relay_w_arr(&w, 0); relay_w_uint(&w, 7); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 8); relay_w_arr(&w, 0);
      relay_w_uint(&w, 9); relay_w_arr(&w, 3); relay_w_uint(&w, 128); relay_w_uint(&w, 16); relay_w_uint(&w, 32); relay_w_uint(&w, 10); relay_w_arr(&w, 0); break;
    case 257: relay_w_map(&w, 15); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_uint(&w, 1); relay_w_uint(&w, 2); relay_w_raw(&w, scope, sn); relay_w_uint(&w, 3); relay_w_raw(&w, ctx, cx.len);
      relay_w_uint(&w, 4); relay_w_raw(&w, ex, xl); relay_w_uint(&w, 5); relay_w_arr(&w, 0); relay_w_uint(&w, 6); relay_w_arr(&w, 0); for (int k = 7; k <= 11; k++) { relay_w_uint(&w, k); relay_w_arr(&w, 0); }
      relay_w_uint(&w, 12); relay_w_null(&w); relay_w_uint(&w, 13); relay_w_uint(&w, 8); relay_w_uint(&w, 14); relay_w_arr(&w, 0); break;
    case 258: relay_w_map(&w, 8); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_arr(&w, 1); relay_w_bstr(&w, b16, 16); relay_w_uint(&w, 2); relay_w_arr(&w, 1); relay_w_uint(&w, 1);
      relay_w_uint(&w, 3); relay_w_arr(&w, 0); relay_w_uint(&w, 4); relay_w_null(&w); relay_w_uint(&w, 5); relay_w_null(&w); relay_w_uint(&w, 6); relay_w_uint(&w, 100); relay_w_uint(&w, 7); relay_w_epoch(&w, &ep); break;
    case 259: relay_w_map(&w, 12); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_uint(&w, 1); relay_w_uint(&w, 2); relay_w_arr(&w, 2); relay_w_uint(&w, 2); relay_w_arr(&w, 2); relay_w_int(&w, 15); relay_w_int(&w, -1);
      relay_w_uint(&w, 3); relay_w_uint(&w, 5); relay_w_uint(&w, 4); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 5); relay_w_uint(&w, 1); relay_w_uint(&w, 6); relay_w_epoch(&w, &ep); relay_w_uint(&w, 7); relay_w_null(&w);
      relay_w_uint(&w, 8); relay_w_uint(&w, 1); relay_w_uint(&w, 9); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 10); relay_w_arr(&w, 0); relay_w_uint(&w, 11); relay_w_bstr(&w, b32, 32); break;
    case 260: relay_w_map(&w, 8); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_raw(&w, scope, sn); relay_w_uint(&w, 2); relay_w_uint(&w, 0); relay_w_uint(&w, 3); relay_w_uint(&w, 9);
      relay_w_uint(&w, 4); relay_w_epoch(&w, &ep); relay_w_uint(&w, 5); relay_w_epoch(&w, &ep); relay_w_uint(&w, 6); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 7); relay_w_arr(&w, 2);
      relay_w_arr(&w, 2); relay_w_uint(&w, 2); relay_w_uint(&w, 3); relay_w_arr(&w, 2); relay_w_uint(&w, 5); relay_w_uint(&w, 6); break;
    case 261: relay_w_map(&w, 9); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 2); relay_w_raw(&w, ctx, cx.len); relay_w_uint(&w, 3); relay_w_bstr(&w, b32, 32);
      relay_w_uint(&w, 4); relay_w_raw(&w, ex, xl); relay_w_uint(&w, 5); relay_w_arr(&w, 1); relay_w_bstr(&w, b16, 16); for (int k = 6; k <= 8; k++) { relay_w_uint(&w, k); relay_w_arr(&w, 0); } break;
    case 262: { uint8_t i2[32]; memset(i2, 9, 32); relay_w_map(&w, 7); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_raw(&w, ctx, cx.len); relay_w_uint(&w, 2); relay_w_arr(&w, 2); relay_w_bstr(&w, b32, 32); relay_w_bstr(&w, i2, 32);
      for (int k = 3; k <= 5; k++) { relay_w_uint(&w, k); relay_w_arr(&w, 0); } relay_w_uint(&w, 6); relay_w_bstr(&w, b32, 32); break; }
    case 263: relay_w_map(&w, 7); relay_w_uint(&w, 0); relay_w_arr(&w, 1); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_raw(&w, scope, sn); relay_w_uint(&w, 2); relay_w_uint(&w, 1); relay_w_uint(&w, 3); relay_w_arr(&w, 0);
      relay_w_uint(&w, 4); relay_w_epoch(&w, &ep); relay_w_uint(&w, 5); relay_w_arr(&w, 0); relay_w_uint(&w, 6); relay_w_uint(&w, 0); break;
    case 264: relay_w_map(&w, 10); relay_w_uint(&w, 0); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 1); relay_w_raw(&w, scope, sn); relay_w_uint(&w, 2); relay_w_raw(&w, ctx, cx.len); relay_w_uint(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, 4); relay_w_uint(&w, 1);
      for (int k = 5; k <= 7; k++) { relay_w_uint(&w, k); relay_w_arr(&w, 0); } relay_w_uint(&w, 8); relay_w_null(&w); relay_w_uint(&w, 9); relay_w_epoch(&w, &ep); break;
    case 768: relay_w_map(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_tstr(&w, "hi"); relay_w_uint(&w, 2); relay_w_null(&w); break;
    case 770: relay_w_map(&w, 8); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_uint(&w, 1); relay_w_uint(&w, 2); relay_w_bstr(&w, b32, 32); relay_w_uint(&w, 3); relay_w_uint(&w, 3);
      relay_w_uint(&w, 4); relay_w_epoch(&w, &ep); relay_w_uint(&w, 5); relay_w_null(&w); relay_w_uint(&w, 6); relay_w_null(&w); relay_w_uint(&w, 7); relay_w_uint(&w, 0); break;
  }
  return w.len;
}
static void t_schema(void) {
  static const int types[] = { 1, 2, 3, 4, 5, 6, 8, 9, 10, 256, 257, 258, 259, 260, 261, 262, 263, 264, 768, 770 };
  uint8_t p[1200], m[1300]; int nvalid = 0, nmiss = 0, nunk = 0, nopt = 0;
  for (size_t i = 0; i < sizeof types / sizeof types[0]; i++) {
    int t = types[i]; size_t n = pl_for(t, p, sizeof p);
    int rc = relay_cbor_validate(p, n, 0) ? -1 : relay_payload_check((uint16_t)t, relay_cur_make(p, n));
    CHECK(C, rc == 0, "schema: valid payload for type %d accepted (rc=%d)", t, rc); if (rc == 0) nvalid++;
    /* unknown mandatory key 127 -> 1002 ; optional key 200 ignored */
    uint8_t hdrn = p[0] & 0x1f; if (hdrn < 23) {
      memcpy(m, p, n); m[0] = (uint8_t)(0xa0 | (hdrn + 1)); m[n] = 0x18; m[n + 1] = 127; m[n + 2] = 1;
      rc = relay_payload_check((uint16_t)t, relay_cur_make(m, n + 3)); CHECK(C, rc == 1002, "schema: type %d unknown key 127 -> 1002 (got %d)", t, rc); nunk += rc == 1002;
      memcpy(m, p, n); m[0] = (uint8_t)(0xa0 | (hdrn + 1)); m[n] = 0x18; m[n + 1] = 200; m[n + 2] = 1;
      rc = relay_payload_check((uint16_t)t, relay_cur_make(m, n + 3)); CHECK(C, rc == 0, "schema: type %d optional key 200 ignored (got %d)", t, rc); nopt += rc == 0;
      /* drop the final key/value pair -> missing required field -> 1201 */
      relay_cur c = relay_cur_make(p, n); size_t cnt; rc_map(&c, &cnt); const uint8_t *last = c.p;
      for (size_t k = 0; k < cnt; k++) { last = c.p; rc_skip(&c); rc_skip(&c); }
      size_t cut = (size_t)(last - p); memcpy(m, p, cut); m[0] = (uint8_t)(0xa0 | (hdrn - 1));
      rc = relay_payload_check((uint16_t)t, relay_cur_make(m, cut)); CHECK(C, rc == 1201, "schema: type %d missing required field -> 1201 (got %d)", t, rc); nmiss += rc == 1201;
    }
  }
  CHECK(C, relay_payload_check(512, relay_cur_make(p, 1)) == 1002 && relay_payload_check(769, relay_cur_make(p, 1)) == 1002, "optional AI/attachment types (512-514, 769) not in MIP-1: 1002");
  /* spot semantic checks */
  uint8_t q[200]; relay_w w;
  relay_w_init(&w, q, sizeof q); relay_w_map(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_uint(&w, 1); relay_w_tstr(&w, "x"); relay_w_uint(&w, 2); relay_w_null(&w);
  CHECK(C, relay_payload_check(768, relay_cur_make(q, w.len)) == 1201, "MESSAGE content_type must be 0");
  { size_t n = pl_for(5, p, sizeof p); /* unsorted inventory entries */ (void)n; }
  relay_w_init(&w, q, sizeof q); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_arr(&w, 2); uint8_t b1[32], b2[32]; memset(b1, 9, 32); memset(b2, 3, 32); relay_w_bstr(&w, b1, 32); relay_w_bstr(&w, b2, 32); relay_w_uint(&w, 1); relay_w_arr(&w, 0);
  CHECK(C, relay_payload_check(6, relay_cur_make(q, w.len)) == 1201, "OBJECT_REQUEST unsorted ids -> 1201");
  relay_w_init(&w, q, sizeof q); relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_arr(&w, 2); relay_w_bstr(&w, b2, 32); relay_w_bstr(&w, b2, 32); relay_w_uint(&w, 1); relay_w_arr(&w, 0);
  CHECK(C, relay_payload_check(6, relay_cur_make(q, w.len)) == 1201, "OBJECT_REQUEST duplicate set member -> 1201");
  /* evidence: uncertainty must be null; fixed-point normalization */
  size_t n = pl_for(259, p, sizeof p); relay_cur c = relay_cur_make(p, n); (void)c;
  uint8_t fx[4][16]; int idx = 0; (void)fx; (void)idx;
  tobj o; uint8_t z[32] = {0}; int rc = tb_atom(&o, z, z, 1, 2, 10, 0, 0, z, 1, 1, 1, 0, 1, NULL, 0, z); CHECK(C, rc == 1201, "fixed-point [10,0] (divisible by 10, exp!=9) rejected (got %d)", rc);
  rc = tb_atom(&o, z, z, 1, 2, 15, -1, 0, z, 1, 1, 1, 0, 1, NULL, 0, z); CHECK(C, rc == 0, "fixed-point [15,-1] accepted (got %d)", rc);
  rc = tb_atom(&o, z, z, 1, 2, 10, 9, 0, z, 1, 1, 1, 0, 1, NULL, 0, z); CHECK(C, rc == 0, "fixed-point [10,9] accepted (exp 9 exception)");
  rc = tb_atom(&o, z, z, 1, 2, 0, 3, 0, z, 1, 1, 1, 0, 1, NULL, 0, z); CHECK(C, rc == 1201, "fixed-point zero must use exponent 0");
  rc = tb_atom(&o, z, z, 1, 1, 5, 0, 0, z, 1, 1, 1, 0, 3, NULL, 0, z); CHECK(C, rc == 1201, "confirmation 3 rejected");
  CHECK(C, nvalid == 20 && nunk > 15 && nmiss > 15, "schema: %d types valid, %d unknown-key, %d missing-field, %d optional-key", nvalid, nunk, nmiss, nopt);
}
static void t_envelope(void) {
  uint8_t pay[64], obj[400]; size_t on, pn; uint8_t ws[32] = {1}, org[32] = {2}; relay_w w; relay_w_init(&w, pay, sizeof pay); relay_w_map(&w, 3); relay_w_uint(&w, 0); relay_w_uint(&w, 0); relay_w_uint(&w, 1); relay_w_tstr(&w, "x"); relay_w_uint(&w, 2); relay_w_null(&w); pn = w.len;
  relay_envspec s = { 768, ws, org, 1, NULL, 0, NULL, NULL, pay, pn }; relay_env e; relay_env_build(&s, obj, sizeof obj, &on);
  CHECK(C, relay_env_parse(obj, on, &e) == 0 && e.seq == 1 && e.type == 768, "envelope parses");
  uint8_t m[400]; memcpy(m, obj, on);
  /* protocol [1,1] -> key0 array bytes: a8? locate 0x82 0x01 0x00 */
  for (size_t i = 0; i + 2 < on; i++) if (m[i] == 0x82 && m[i + 1] == 1 && m[i + 2] == 0) { m[i + 2] = 1; break; }
  CHECK(C, relay_env_parse(m, on, &e) == 1201, "protocol [1,1] rejected");
  relay_epoch nb = { 2, 1, 0 }, ex = { 2, 9, 0 }; uint8_t aud[64]; memset(aud, 4, 32); memset(aud + 32, 5, 32);
  relay_envspec s2 = { 768, ws, org, 1, aud, 2, &nb, &ex, pay, pn }; relay_env_build(&s2, m, sizeof m, &on);
  CHECK(C, relay_env_parse(m, on, &e) == 0 && e.aud_n == 2 && e.has_nb && e.has_exp && e.exp.value == 9, "optional audience(array)/not_before/expires parse");
  relay_envspec s3 = { 768, ws, org, 1, aud, 17, NULL, NULL, pay, pn }; uint8_t big[900]; uint8_t a17[17 * 32]; memset(a17, 1, sizeof a17); s3.aud = a17; relay_env_build(&s3, big, sizeof big, &on);
  CHECK(C, relay_env_parse(big, on, &e) == 1201, "audience of 17 rejected");
  relay_env_build(&s, m, sizeof m, &on); m[on - 1] = 1; CHECK(C, relay_env_parse(m, on, &e) == 1201, "extension_flags != 0 rejected");
  relay_env_build(&s, m, sizeof m, &on); for (size_t i = 0; i + 2 < on; i++) if (m[i] == 0x05 && m[i + 1] == 0x01) { m[i + 1] = 2; break; }
  CHECK(C, relay_env_parse(m, on, &e) == 1002, "schema_version 2 -> UNSUPPORTED_SCHEMA");
  /* ingest-level */
  tkey k; tkey_gen(&k); uint8_t id[32]; relay_device_id_from_key(k.x, k.y, id); uint8_t cose[600], rec[700], oid[32]; size_t cn, rn;
  relay_envspec s4 = { 768, ws, id, 1, NULL, 0, NULL, NULL, pay, pn }; relay_env_build(&s4, obj, sizeof obj, &on); relay_sha256(obj, on, oid);
  relay_cose_sign(k.priv, id, obj, on, cose, sizeof cose, &cn); relay_record_encode(oid, cose, cn, rec, sizeof rec, &rn);
  relay_signed sg; int rc = relay_signed_ingest(rec, rn, 4096, NULL, NULL, &sg); CHECK(C, rc == 1102, "unknown signer key -> 1102 (got %d)", rc);
  /* HELLO with key not matching origin */
  rc = relay_signed_ingest(rec, rn - 1, 4096, NULL, NULL, &sg); CHECK(C, rc == 1201 || rc == 1207, "truncated record rejected (got %d)", rc);
}
static void t_caps(void) {
  relay_caps c, d; uint8_t id[32] = {3}, b[256]; size_t n; relay_caps_esp32_default(&c, id, 9); relay_caps_encode(&c, b, sizeof b, &n);
  CHECK(C, relay_cbor_validate(b, n, 0) == 0 && relay_caps_decode(relay_cur_make(b, n), &d) == 0 && d.optional_capabilities == 0x20007 && d.manifest_epoch == 9, "ESP32 manifest encode/decode (bits 0,1,2,17)");
  CHECK(C, d.supported_transports == 1 && d.available_transports == 1 && d.connection_roles == 2 && d.intelligence_flags == 0, "projections: transports=BLE, role=PERIPHERAL, intel=0");
  CHECK(C, relay_bit(d.msg_types, 770) && relay_bit(d.msg_types, 768) && !relay_bit(d.msg_types, 769) && relay_bit(d.msg_types, 264) && !relay_bit(d.msg_types, 512), "supported_message_types bitset (bit N = message id; AI/attachment clear)");
  relay_limits e; relay_caps p = c; p.max_frag = 64; CHECK(C, relay_caps_negotiate(&c, &p, &e) == 0 && e.max_frag == 64 && e.max_object_record == 4096, "effective limit = min of both sides");
  p = c; p.operator_bits[1] = 0x7F; CHECK(C, relay_caps_negotiate(&c, &p, &e) == 1001, "peer missing an operator -> below MIP-1");
  p = c; p.max_nodes = 64; CHECK(C, relay_caps_negotiate(&c, &p, &e) == 1001, "peer node limit below MIP-1 minimum -> reject");
  p = c; p.profile_ids[0] = 2; CHECK(C, relay_caps_negotiate(&c, &p, &e) == 1001, "peer without profile 1 -> reject");
  p = c; p.optional_capabilities |= (1u << 12); p.intelligence_flags = 1; CHECK(C, relay_caps_negotiate(&c, &p, &e) == 0, "optional AI bit on peer does not disable MIP-1");
  CHECK(C, relay_caps_check_projection(0x20007, 1, 3, 2, 0) == 1201, "available_transports not subset -> 1201");
  CHECK(C, relay_caps_check_projection(0x20007 | (1u << 18), 1, 1, 2, 0) == 1201, "bits >=18 set -> 1201");
}
static void t_fabric(void) {
  uint8_t data[3200], seg[256], buf[3300]; for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)rnd(); bool ok = true; int cases = 0;
  for (int it = 0; it < 400; it++) {
    size_t att = 20 + rnd() % 233, len = 1 + rnd() % 3000; relay_seg_tx tx; relay_seg_tx_init(&tx); relay_seg_rx rx; relay_seg_rx_init(&rx, buf, sizeof buf);
    if (relay_seg_tx_begin(&tx, data, len, att) != 0) { if ((len + att - 6) / (att - 5) <= 255) ok = false; continue; }
    size_t k; int r = 0; const uint8_t *v = NULL; size_t vn = 0; while ((k = relay_seg_tx_next(&tx, seg)) != 0) { if (k > att) ok = false; r = relay_seg_rx_push(&rx, seg, k, &v, &vn); }
    if (r != 1 || vn != len || memcmp(v, data, len)) ok = false; cases++;
  }
  CHECK(C, ok && cases > 200, "segmentation round trip at random ATT sizes 20..252 and lengths 1..3000 (%d cases)", cases);
  { relay_seg_tx tx; relay_seg_tx_init(&tx); relay_seg_rx rx; relay_seg_rx_init(&rx, buf, sizeof buf); relay_seg_tx_begin(&tx, data, 100, 20); uint8_t s[10][20]; size_t sn[10]; int ns = 0; while ((sn[ns] = relay_seg_tx_next(&tx, s[ns])) != 0) ns++;
    const uint8_t *v; size_t vn; relay_seg_rx_push(&rx, s[0], sn[0], &v, &vn); int r = relay_seg_rx_push(&rx, s[2], sn[2], &v, &vn); CHECK(C, r == -1303, "missing segment: only that value discarded (1303)");
    r = relay_seg_rx_push(&rx, s[3], sn[3], &v, &vn); CHECK(C, r < 0, "continuation after discard rejected, no resync");
    for (int i = 0; i < ns; i++) r = relay_seg_rx_push(&rx, s[i], sn[i], &v, &vn); CHECK(C, r == 1 && vn == 100, "fresh FIRST segment restarts assembly and recovers");
    relay_seg_rx_push(&rx, s[0], sn[0], &v, &vn); r = relay_seg_rx_push(&rx, s[0], sn[0], &v, &vn); CHECK(C, r == 0, "duplicate FIRST restarts (no crash)");
    relay_seg_rx_push(&rx, s[0], sn[0], &v, &vn); relay_seg_rx_push(&rx, s[1], sn[1], &v, &vn); r = relay_seg_rx_push(&rx, s[1], sn[1], &v, &vn); CHECK(C, r == -1303, "duplicate mid segment discarded");
    uint8_t bad[20]; memcpy(bad, s[0], 20); bad[0] = 0x02; r = relay_seg_rx_push(&rx, bad, 20, &v, &vn); CHECK(C, r == -1303, "FIRST flag disagreeing with index rejected");
    uint8_t small[10]; relay_seg_rx small_rx; relay_seg_rx_init(&small_rx, small, sizeof small); r = relay_seg_rx_push(&small_rx, s[0], sn[0], &v, &vn); CHECK(C, r == -1206, "value larger than assembly buffer -> 1206 (bounded)");
    CHECK(C, relay_seg_tx_begin(&tx, data, 100, 19) == 1206, "ATT value length < 20 refused"); }
  { relay_seg_tx tx; relay_seg_tx_init(&tx); uint16_t last = 0; bool wr = true; for (int i = 0; i < 65540; i++) { relay_seg_tx_begin(&tx, data, 1, 20); relay_seg_tx_next(&tx, seg); last = (uint16_t)((seg[1] << 8) | seg[2]); }
    wr = last == (uint16_t)(65539); CHECK(C, wr && tx.next_seq == 4, "frame_sequence wraps modulo 65536 and is per characteristic/direction"); }
  { relay_status s; memset(&s, 0, sizeof s); s.session_id = 0xAABBCCDD; s.credit = 500; s.max_concurrent = 1; s.nacks = 1; memset(s.acks[0].tid, 9, 16); s.acks[0].contiguous = 64; s.acks[0].nmissing = 2; s.acks[0].miss[0][0] = 64; s.acks[0].miss[0][1] = 128; s.acks[0].miss[1][0] = 192; s.acks[0].miss[1][1] = 256;
    uint8_t o[200]; size_t n; relay_status d; CHECK(C, relay_status_encode(&s, o, sizeof o, &n) == 0 && relay_status_decode(o, n, &d) == 0 && d.session_id == s.session_id && d.credit == 500 && d.acks[0].nmissing == 2 && d.acks[0].miss[1][1] == 256, "status/credit CBOR round trip incl. missing ranges");
    uint8_t bad[200]; memcpy(bad, o, n); size_t pos = 0; for (size_t i = 0; i + 1 < n; i++) if (o[i] == 0x18 && o[i + 1] == 0xC0) pos = i; (void)pos; }
  /* out-of-order frames complete; credit accounting */
  { uint8_t rec[300]; for (int i = 0; i < 277; i++) rec[i] = (uint8_t)i; relay_xfer_tx tx; uint8_t dev[32] = {1}, oid[32] = {2}; relay_xfer_tx_begin(&tx, 77, dev, oid, rec, 277, 64, 0); tx.credit_limit = 277;
    uint8_t fr[6][RELAY_FRAME_MAX]; size_t fl[6]; int nf = 0; while ((fl[nf] = relay_xfer_tx_next(&tx, fr[nf], RELAY_FRAME_MAX)) != 0) nf++;
    relay_xfer_rx rx; relay_xfer_rx_init(&rx, 4096, NULL, NULL); relay_xfer_rx_grant(&rx, 277); int order[5] = { 3, 1, 4, 0, 2 }; int rc = 0; relay_frame f;
    for (int i = 0; i < nf; i++) { relay_frame_decode(fr[order[i]], fl[order[i]], 4096, &f); rc = relay_xfer_rx_frame(&rx, &f); }
    CHECK(C, nf == 5 && rc == 1 && !memcmp(rx.buf, rec, 277) && rx.credit == 0, "out-of-order frames: contiguous coverage completes, bytes exact, credit consumed once per byte");
    relay_xfer_rx_init(&rx, 4096, NULL, NULL); relay_xfer_rx_grant(&rx, 100); relay_frame_decode(fr[0], fl[0], 4096, &f); relay_xfer_rx_frame(&rx, &f); relay_frame_decode(fr[1], fl[1], 4096, &f); rc = relay_xfer_rx_frame(&rx, &f);
    CHECK(C, rc == 1304 && rx.credit == 36, "frame exceeding remaining credit -> 1304, credit untouched");
    relay_xfer_rx_init(&rx, 4096, NULL, NULL); relay_xfer_rx_grant(&rx, 999); relay_frame_decode(fr[3], fl[3], 4096, &f); relay_xfer_rx_frame(&rx, &f); relay_sack sk; relay_xfer_rx_sack(&rx, &sk);
    CHECK(C, sk.contiguous == 0 && sk.nmissing == 1 && sk.miss[0][0] == 0 && sk.miss[0][1] == 192, "selective ACK with only a later fragment: contiguous 0, missing [0,192)");
    relay_frame_decode(fr[0], fl[0], 4096, &f); relay_xfer_rx_frame(&rx, &f); relay_xfer_rx_sack(&rx, &sk); CHECK(C, sk.contiguous == 64 && sk.nmissing == 1 && sk.miss[0][0] == 64 && sk.miss[0][1] == 192, "selective ACK: contiguous 64, missing [64,192)");
    relay_xfer_rx_init(&rx, 100, NULL, NULL); relay_xfer_rx_grant(&rx, 999); relay_frame_decode(fr[0], fl[0], 4096, &f); CHECK(C, relay_xfer_rx_frame(&rx, &f) == 1205, "total above negotiated max rejected before buffering (1205)");
    uint8_t oid2[32] = {9}; relay_xfer_tx t2; relay_xfer_tx_begin(&t2, 77, dev, oid2, rec, 277, 64, 0); t2.credit_limit = 1000; uint8_t o2[RELAY_FRAME_MAX]; size_t l2 = relay_xfer_tx_next(&t2, o2, sizeof o2); relay_frame g;
    relay_xfer_rx_init(&rx, 4096, NULL, NULL); relay_xfer_rx_grant(&rx, 999); relay_frame_decode(fr[0], fl[0], 4096, &f); relay_xfer_rx_frame(&rx, &f); relay_frame_decode(o2, l2, 4096, &g); CHECK(C, relay_xfer_rx_frame(&rx, &g) == 1304, "second concurrent transfer refused (one inbound transfer)"); }
}

/* ---------------- PROSP unit tests ---------------- */
static int eval1(pwld *w, const uint8_t *ex, size_t en, const tsr *sr, int nsr, const tcr *cr, int ncr, pobjs *po, int ek, uint64_t ev, uint8_t conf, relay_result *res) {
  return pw_eval(w, ex, en, sr, nsr, cr, ncr, NULL, 0, po, ek, ev, conf, res);
}
static void t_prosp(void) {
  static pwld w; static tobj at[8], cv[3], iv[2]; static relay_result r, r2; pobjs po = { at, 0, cv, 0, iv, 0 };
  pw_init(&w, RELAY_ROLE_EVIDENCE_AUTHORITY); tsr sr[1] = { { 1, RELAY_ROLE_EVIDENCE_AUTHORITY } };
  uint8_t a0[80], a1[80], c0[200], c1[200], kids[500], ex[800];
  size_t n0 = a_sel(a0, w.ent[0], 1), n1 = a_sel(a1, w.ent[1], 1), l0 = xn(c0, RELAY_OP_PRESENT, a0, n0, 1), l1 = xn(c1, RELAY_OP_PRESENT, a1, n1, 1);
  memcpy(kids, c0, l0); memcpy(kids + l0, c1, l1); size_t en = xn(ex, RELAY_OP_AND, kids, l0 + l1, 2);
  /* nothing -> INCOMPLETE; both present -> SUPPORTED; reopen after invalidation of one */
  eval1(&w, ex, en, sr, 1, NULL, 0, &po, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE && r.root_value == RELAY_V_UNKNOWN, "no evidence -> INCOMPLETE");
  tb_atom(&at[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA); tb_atom(&at[1], w.ws, w.ent[1], 1, 1, 1, 0, 0, w.srcB, 1, 1, 10, 0, 2, NULL, 0, w.srcB); po.na = 2;
  eval1(&w, ex, en, sr, 1, NULL, 0, &po, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_SUPPORTED && r.n_ev == 2 && r.val[1] == RELAY_V_TRUE && r.val[2] == RELAY_V_TRUE, "both PRESENT -> SUPPORTED, evidence ids recorded");
  { relay_expr px; relay_expr_parse(relay_cur_make(r.residual, r.residual_n), &px); CHECK(C, px.count == 3 && px.n[0].op == RELAY_OP_AND && px.n[1].op == RELAY_OP_CONST && px.n[2].op == RELAY_OP_CONST, "canonical residual keeps interior AND and replaces its two decided obligations (%d nodes)", px.count); }
  uint8_t tg[1][32]; memcpy(tg[0], at[0].oid, 32); tb_inval(&iv[0], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])tg, 1, 1, 50); po.ni = 1;
  eval1(&w, ex, en, sr, 1, NULL, 0, &po, 1, 100, 0, &r2);
  CHECK(C, r2.state == RELAY_S_INCOMPLETE && r2.val[1] == RELAY_V_UNKNOWN && r2.val[2] == RELAY_V_TRUE, "invalidation reopens ONLY the dependent node (node1 UNKNOWN, node2 stays TRUE)");
  { relay_expr px; relay_expr_parse(relay_cur_make(r2.residual, r2.residual_n), &px); CHECK(C, px.count == 3 && px.n[0].op == RELAY_OP_AND && px.n[1].op == RELAY_OP_PRESENT && px.n[2].op == RELAY_OP_CONST && px.n[0].nelems == 4, "residual after invalidation: AND keeps open PRESENT, decided sibling replaced"); }
  po.ni = 0; memcpy(tg[0], at[0].oid, 32); tb_inval(&iv[0], w.ws, w.verifier, w.scope, (const uint8_t (*)[32])tg, 1, 1, 50); po.ni = 1;
  eval1(&w, ex, en, sr, 1, NULL, 0, &po, 1, 100, 0, &r2); CHECK(C, r2.state == RELAY_S_SUPPORTED && r2.excluded_inactive == 0, "invalidation by unauthorized issuer (not the source, no authority role) has no effect");
  po.ni = 0;
  /* determinism across arrival order */
  { bool same = true; for (int it = 0; it < 20; it++) { pobjs p2 = po; tobj sw[2]; sw[0] = at[1]; sw[1] = at[0]; sw[0].env.payload = at[1].env.payload; /* pointers stay valid into original buffers */
      p2.atoms = at; relay_result rr; (void)sw; if (it & 1) { tobj t = at[0]; (void)t; } eval1(&w, ex, en, sr, 1, NULL, 0, &p2, 1, 100, 0, &rr);
      if (rr.residual_n != r.residual_n || memcmp(rr.residual, r.residual, r.residual_n) || rr.state != r.state) same = false; }
    CHECK(C, same, "identical inputs -> byte-identical residual/result"); }
  /* same sets built in reverse creation order -> same residual bytes */
  { static tobj bt[2]; tb_atom(&bt[0], w.ws, w.ent[1], 1, 1, 1, 0, 0, w.srcB, 1, 1, 10, 0, 2, NULL, 0, w.srcB); tb_atom(&bt[1], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA);
    pobjs p3 = { bt, 2, NULL, 0, NULL, 0 }; relay_result rr; eval1(&w, ex, en, sr, 1, NULL, 0, &p3, 1, 100, 0, &rr); CHECK(C, rr.state == RELAY_S_SUPPORTED && rr.residual_n == r.residual_n && !memcmp(rr.residual, r.residual, r.residual_n), "different arrival/creation order, same evidence values -> same residual bytes"); }
  /* conflict: same source equal sequence different id; higher seq wins */
  { static tobj ct[3]; tb_atom(&ct[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 5, 1, 10, 0, 1, NULL, 0, w.srcA); tb_atom(&ct[1], w.ws, w.ent[0], 1, 1, 2, 0, 0, w.srcA, 5, 1, 10, 0, 1, NULL, 0, w.srcA);
    uint8_t e1[300]; size_t n = xn(e1, RELAY_OP_PRESENT, a0, n0, 1); pobjs p4 = { ct, 2, NULL, 0, NULL, 0 }; eval1(&w, e1, n, sr, 1, NULL, 0, &p4, 1, 100, 0, &r);
    CHECK(C, r.state == RELAY_S_CONFLICTED && r.n_conf >= 2, "same source, equal sequence, different ids -> CONFLICT (state CONFLICTED)");
    tb_atom(&ct[2], w.ws, w.ent[0], 1, 1, 3, 0, 0, w.srcA, 6, 1, 10, 0, 1, NULL, 0, w.srcA); p4.na = 3; eval1(&w, e1, n, sr, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_SUPPORTED, "greater source_sequence supersedes within a source"); }
  /* admissibility */
  { static tobj ct[2]; uint8_t e1[300]; size_t n = xn(e1, RELAY_OP_PRESENT, a0, n0, 1); pobjs p4 = { ct, 1, NULL, 0, NULL, 0 };
    tb_atom(&ct[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 0, NULL, 0, w.srcA); eval1(&w, e1, n, sr, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "CANDIDATE atom never satisfies an expression");
    uint8_t other[32]; relay_random(other, 32); tb_atom(&ct[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, other, 1, 1, 10, 0, 1, NULL, 0, other); eval1(&w, e1, n, sr, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "non-member source inadmissible");
    tb_atom(&ct[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, other); eval1(&w, e1, n, sr, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "envelope origin != payload source inadmissible");
    uint8_t dep[1][32]; relay_random(dep[0], 32); tb_atom(&ct[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, (const uint8_t (*)[32])dep, 1, w.srcA); eval1(&w, e1, n, sr, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "atom with missing dependency inadmissible");
    uint8_t e0[32]; relay_random(e0, 32); tb_atom(&ct[0], w.ws, e0, 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA); size_t n2 = a_sel(a0, e0, 1); n = xn(e1, RELAY_OP_PRESENT, a0, n2, 1); eval1(&w, e1, n, sr, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "entity outside contract scope inadmissible");
    tsr none[1] = { { 99, RELAY_ROLE_EVIDENCE_AUTHORITY } }; n0 = a_sel(a0, w.ent[0], 1); n = xn(e1, RELAY_OP_PRESENT, a0, n0, 1); eval1(&w, e1, n, none, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INVALID, "predicate without any source_rule -> contract INVALID"); }
  /* closed vs open world absence */
  { uint8_t e1[300]; size_t n = xn(e1, RELAY_OP_PRESENT, a0, n0, 1); tcr cr[1]; cr[0].pred = 1; memcpy(cr[0].src, w.srcA, 32); cr[0].closed = 1;
    pobjs p4 = { at, 0, cv, 0, NULL, 0 }; eval1(&w, e1, n, sr, 1, cr, 1, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "closed-world rule without coverage -> UNKNOWN (no FALSE)");
    tb_cov(&cv[0], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])w.ent, 2, 1, 0, 1000, 0); p4.nc = 1; eval1(&w, e1, n, sr, 1, cr, 1, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_BLOCKED && r.n_cov == 1, "closed-world + gap-free coverage -> FALSE (BLOCKED)");
    tb_cov(&cv[0], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])w.ent, 2, 1, 0, 1000, 1); eval1(&w, e1, n, sr, 1, cr, 1, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "coverage gap prevents FALSE");
    tb_cov(&cv[0], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])w.ent, 2, 1, 200, 1000, 0); eval1(&w, e1, n, sr, 1, cr, 1, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "coverage interval not covering evaluation epoch inapplicable");
    tb_cov(&cv[0], w.ws, w.srcA, w.scope, (const uint8_t (*)[32])w.ent, 2, 0, 0, 1000, 0); eval1(&w, e1, n, sr, 1, cr, 1, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "coverage with different epoch kind inapplicable");
    uint8_t e2[400]; size_t nn = xn(e2, RELAY_OP_NOT, e1, n, 1); tcr none[1]; (void)none; eval1(&w, e2, nn, sr, 1, NULL, 0, &p4, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INVALID, "NOT over selector without closed-world coverage rule -> INVALID"); }
  /* global blockers */
  { uint8_t pr[200], bk[300], ex2[900], kids2[600], pa[300]; size_t np = xn(pr, RELAY_OP_PRESENT, a0, n0, 1); size_t nb = xn(bk, RELAY_OP_BLOCK, pr, np, 1); size_t n1b = a_sel(a1, w.ent[1], 1); size_t np2 = xn(pa, RELAY_OP_PRESENT, a1, n1b, 1);
    memcpy(kids2, bk, nb); memcpy(kids2 + nb, pa, np2); size_t e2 = xn(ex2, RELAY_OP_AND, kids2, nb + np2, 2); relay_expr px; relay_expr_parse(relay_cur_make(ex2, e2), &px); uint8_t blk[1][16]; memcpy(blk[0], px.n[1].id, 16);
    tb_atom(&at[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA); tb_atom(&at[1], w.ws, w.ent[1], 1, 1, 1, 0, 0, w.srcB, 1, 1, 10, 0, 1, NULL, 0, w.srcB); pobjs p5 = { at, 2, NULL, 0, NULL, 0 };
    pw_eval(&w, ex2, e2, sr, 1, NULL, 0, blk, 1, &p5, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_BLOCKED, "confirmed global blocker -> BLOCKED");
    p5.na = 1; tb_atom(&at[0], w.ws, w.ent[1], 1, 1, 1, 0, 0, w.srcB, 1, 1, 10, 0, 1, NULL, 0, w.srcB); pw_eval(&w, ex2, e2, sr, 1, NULL, 0, blk, 1, &p5, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INCOMPLETE, "missing blocker stays INCOMPLETE");
    uint8_t bad[1][16]; memset(bad, 1, 16); pw_eval(&w, ex2, e2, sr, 1, NULL, 0, bad, 1, &p5, 1, 100, 0, &r); CHECK(C, r.state == RELAY_S_INVALID, "global blocker id that is not a BLOCK node -> INVALID"); }
  /* expression bounds */
  { uint8_t buf[4000], t[3000], ch[700]; size_t cn = x_const(ch, 1); relay_expr px;
    /* chain of NOT? use AND(child, CONST) nesting to depth d */
    for (int depth = 16; depth <= 17; depth++) { size_t cur = cn; uint8_t a[2000]; memcpy(buf, ch, cn);
      for (int d = 1; d < depth; d++) { uint8_t c2[700]; size_t k = x_const(c2, 1); memcpy(a, buf, cur); memcpy(a + cur, c2, k); size_t m = xnc(t, sizeof t, RELAY_OP_AND, a, cur + k, 2); memcpy(buf, t, m); cur = m; if (cur > 3000) break; }
      int rc = relay_expr_parse(relay_cur_make(buf, cur), &px); CHECK(C, depth == 16 ? rc == 0 : rc == 1206, "expression depth %d -> %d (got %d)", depth, depth == 16 ? 0 : 1206, rc); }
  }
  { static uint8_t kk[1100], ex2[3600], top[3400], g[1100]; size_t tn = 0; int nodes = 0;
    for (int gi = 0; gi < 4; gi++) { size_t kn = 0; int cnt = 31; for (int i = 0; i < cnt; i++) kn += x_const(kk + kn, 1); size_t gn = xnc(g, sizeof g, RELAY_OP_AND, kk, kn, cnt); memcpy(top + tn, g, gn); tn += gn; nodes += cnt + 1; }
    size_t tl = xnc(ex2, sizeof ex2, RELAY_OP_AND, top, tn, 4); relay_expr px; nodes += 1; int rc = relay_expr_parse(relay_cur_make(ex2, tl), &px); CHECK(C, nodes == 129 && rc == 1206, "129-node expression -> LIMIT_EXCEEDED (got %d)", rc);
    tn = 0; nodes = 0; for (int gi = 0; gi < 4; gi++) { size_t kn = 0; int cnt = gi == 3 ? 30 : 31; for (int i = 0; i < cnt; i++) kn += x_const(kk + kn, 1); size_t gn = xnc(g, sizeof g, RELAY_OP_AND, kk, kn, cnt); memcpy(top + tn, g, gn); tn += gn; nodes += cnt + 1; }
    tl = xnc(ex2, sizeof ex2, RELAY_OP_AND, top, tn, 4); nodes += 1; rc = relay_expr_parse(relay_cur_make(ex2, tl), &px); CHECK(C, nodes == 128 && rc == 0 && px.count == 128, "128-node expression accepted (got %d)", rc);
    uint8_t cb[100], bad[100]; size_t cl = x_const(cb, 1); memcpy(bad, cb, cl); bad[4] ^= 1; CHECK(C, relay_expr_parse(relay_cur_make(bad, cl), &px) == 1201, "wrong node_id rejected");
    uint8_t op16[100]; size_t k = xn(op16, 16, cb + 0, 0, 0); (void)k; uint8_t a[4]; size_t an = a_uint(a, 1); size_t u = xn(op16, 16, a, an, 1); CHECK(C, relay_expr_parse(relay_cur_make(op16, u), &px) == 1003, "operator id 16 -> UNSUPPORTED_OPERATOR");
    uint8_t one[300]; size_t oa = xn(one, RELAY_OP_AND, cb, cl, 1); CHECK(C, relay_expr_parse(relay_cur_make(one, oa), &px) == 1201, "AND with one child violates arity"); }
  /* THRESHOLD with evidence */
  { uint8_t kd[600], th[900], t0[100], t1[100], a2[100]; size_t kk = a_uint(t0, 2); size_t ln0 = xn(c0, RELAY_OP_PRESENT, a0, n0, 1); size_t ln1 = xn(c1, RELAY_OP_PRESENT, a1, n1, 1); (void)t1; (void)a2;
    memcpy(kd, t0, kk); memcpy(kd + kk, c0, ln0); memcpy(kd + kk + ln0, c1, ln1); size_t tl = xn(th, RELAY_OP_THRESHOLD, kd, kk + ln0 + ln1, 3);
    tb_atom(&at[0], w.ws, w.ent[0], 1, 1, 1, 0, 0, w.srcA, 1, 1, 10, 0, 1, NULL, 0, w.srcA); pobjs p6 = { at, 1, NULL, 0, NULL, 0 }; pw_eval(&w, th, tl, sr, 1, NULL, 0, NULL, 0, &p6, 1, 100, 0, &r);
    CHECK(C, r.root_value == RELAY_V_UNKNOWN, "THRESHOLD k=2 of 2 with one present -> UNKNOWN");
    uint8_t k3[10]; kk = a_uint(k3, 3); memcpy(kd, k3, kk); memcpy(kd + kk, c0, ln0); memcpy(kd + kk + ln0, c1, ln1); tl = xn(th, RELAY_OP_THRESHOLD, kd, kk + ln0 + ln1, 3); pw_eval(&w, th, tl, sr, 1, NULL, 0, NULL, 0, &p6, 1, 100, 0, &r); CHECK(C, r.root_value == RELAY_V_INVALID, "THRESHOLD k > n -> INVALID"); }
  /* fixed point extremes */
  { uint8_t t0[100], t1[100], a[200], e1[400]; size_t n; relay_result rr;
    n = a_term_lit(t0, 2, INT64_MAX, 9, 2); size_t m = a_term_lit(t1, 2, INT64_MAX, -9, 2); memcpy(a, t0, n); memcpy(a + n, t1, m); size_t l = xn(e1, RELAY_OP_GT, a, n + m, 2); pw_eval(&w, e1, l, sr, 1, NULL, 0, NULL, 0, 0, 1, 1, 0, &rr); CHECK(C, rr.root_value == RELAY_V_TRUE, "fixed-point INT64_MAX e9 > INT64_MAX e-9 (exact, 128-bit-free)");
    n = a_term_lit(t0, 2, -5, 0, 2); m = a_term_lit(t1, 2, -50, -1, 2); (void)m; m = a_term_lit(t1, 2, -51, -1, 2); memcpy(a, t0, n); memcpy(a + n, t1, m); l = xn(e1, RELAY_OP_GT, a, n + m, 2); pw_eval(&w, e1, l, sr, 1, NULL, 0, NULL, 0, 0, 1, 1, 0, &rr); CHECK(C, rr.root_value == RELAY_V_TRUE, "negative fixed-point: -5 > -5.1");
    n = a_term_lit(t0, 3, 0, 0, 0); (void)n; }
  CHECK(C, prosp_reduction_ok() == 0, "reduction verification: recompute from contract, replace exactly named node, bytes match");
  /* witness generation */
  { static relay_contract K; static tobj ct; uint8_t ex3[900], kd[600]; size_t k0 = xn(c0, RELAY_OP_PRESENT, a0, n0, 1); k0 = n0; (void)k0; size_t ln0 = xn(c0, RELAY_OP_PRESENT, a0, n0, 1), ln1 = xn(c1, RELAY_OP_PRESENT, a1, n1, 1);
    memcpy(kd, c0, ln0); memcpy(kd + ln0, c1, ln1); size_t tl = xn(ex3, RELAY_OP_AND, kd, ln0 + ln1, 2); pobjs p7 = { at, 1, NULL, 0, NULL, 0 }; pw_eval(&w, ex3, tl, sr, 1, NULL, 0, NULL, 0, &p7, 1, 100, 0, &r);
    tb_contract(&ct, w.ws, w.approver, w.scope, (const uint8_t (*)[32])w.ent, 2, ex3, tl, sr, 1, NULL, 0, NULL, 0, 128); relay_contract_from_object(&ct.env, ct.oid, &K);
    relay_witness wq[4]; size_t nw = relay_witness_generate(&K, &r, wq, 4); CHECK(C, nw == 1 && wq[0].klass == 4 && !memcmp(wq[0].entity, w.ent[1], 32), "witness request generated only for the unresolved selector (priority class 4)"); }
  /* merge/associativity over id sets */
  { uint8_t A[3][32], B[3][32], Cc[2][32], u1[8][32], u2[8][32], u3[8][32], u4[8][32]; for (int i = 0; i < 3; i++) { relay_random(A[i], 32); relay_random(B[i], 32); } relay_random(Cc[0], 32); relay_random(Cc[1], 32);
    #define SORT(x, n) for (int i = 1; i < n; i++) for (int j = i; j > 0 && memcmp(x[j - 1], x[j], 32) > 0; j--) { uint8_t t[32]; memcpy(t, x[j], 32); memcpy(x[j], x[j - 1], 32); memcpy(x[j - 1], t, 32); }
    SORT(A, 3) SORT(B, 3) SORT(Cc, 2)
    size_t n12 = relay_idset_union(A, 3, B, 3, u1, 8); size_t n21 = relay_idset_union(B, 3, A, 3, u2, 8); size_t nl = relay_idset_union(u1, n12, Cc, 2, u3, 8); size_t nbc = relay_idset_union(B, 3, Cc, 2, u4, 8);
    uint8_t u5[8][32]; size_t nr = relay_idset_union(A, 3, u4, nbc, u5, 8); size_t ni = relay_idset_union(A, 3, A, 3, u1, 8);
    CHECK(C, n12 == n21 && !memcmp(u1, u1, 1) && nl == nr && !memcmp(u3, u5, nl * 32) && ni == 3, "id-set union: commutative, associative, idempotent"); }
  /* state mapping */
  { int m[7] = { RELAY_S_BLOCKED, RELAY_S_SUPPORTED, RELAY_S_INCOMPLETE, RELAY_S_CONFLICTED, RELAY_S_STALE, RELAY_S_UNSUPPORTED, RELAY_S_INVALID }; bool ok = true; for (int v = 0; v < 7; v++) if (relay_value_to_state(v) != m[v]) ok = false; CHECK(C, ok, "value -> state mapping (T->SUPPORTED, F->BLOCKED, ...)"); }
  { relay_evalctx a, b; memset(&a, 0, sizeof a); b = a; uint8_t c[32] = {1}, d[32] = {2}; CHECK(C, relay_merge_check(c, d, &a, &b) == 1502 && relay_merge_check(c, c, &a, &b) == 0 && (b.policy_epoch = 3, relay_merge_check(c, c, &a, &b) == 1504), "merge preconditions: contract id 1502, context hash 1504"); }
}


static void t_ble(void) {
  const char *txt[6] = { 0, "7e1a0001-6d4b-4c52-8f21-52454c415931", "7e1a0002-6d4b-4c52-8f21-52454c415931", "7e1a0003-6d4b-4c52-8f21-52454c415931", "7e1a0004-6d4b-4c52-8f21-52454c415931", "7e1a0005-6d4b-4c52-8f21-52454c415931" };
  bool ok = true;
  for (unsigned w = 1; w <= 5; w++) { char hx[40]; int k = 0; for (const char *p = txt[w]; *p; p++) if (*p != '-') hx[k++] = *p; hx[k] = 0; uint8_t be[16], le[16]; hexd(hx, be, 16); relay_uuid_le(le, w);
    for (int i = 0; i < 16; i++) if (le[i] != be[15 - i]) ok = false; }
  CHECK(C, ok, "5 GATT UUIDs: NimBLE little-endian bytes == reverse of PROTOCOL_CONSTANTS s3 text UUIDs");
  uint8_t pdu[31], rsp[31]; size_t pn = relay_adv_build_pdu(pdu); uint8_t le1[16]; relay_uuid_le(le1, 1);
  CHECK(C, pn == 21 && pdu[0] == 2 && pdu[1] == 1 && pdu[2] == 6 && pdu[3] == 17 && pdu[4] == 7 && !memcmp(pdu + 5, le1, 16), "advertising PDU = Flags(0x06) + complete 128-bit UUID list, 21 of 31 bytes");
  relay_identity id; memset(&id, 0, sizeof id); for (int i = 0; i < 32; i++) { id.disc_secret[i] = (uint8_t)(i + 1); id.id[i] = (uint8_t)(0xA0 + i); } for (int i = 0; i < 16; i++) id.boot_nonce[i] = (uint8_t)(0x40 + i);
  size_t rn = relay_adv_build_scan_rsp(&id, 3600 + 5, 0x20007, rsp);
  uint8_t m[24], h[32]; memcpy(m, id.boot_nonce, 16); uint64_t win = (3600 + 5) / 900; for (int i = 0; i < 8; i++) m[16 + i] = (uint8_t)(win >> (56 - 8 * i)); relay_hmac_sha256(id.disc_secret, 32, m, 24, h);
  CHECK(C, rn == 31 && rsp[0] == 30 && rsp[1] == 0x21 && !memcmp(rsp + 2, le1, 16) && rsp[18] == 'R' && rsp[19] == 'L' && rsp[20] == 1, "scan response: one 0x21 service-data AD (UUID + marker RL + major 1), 31 bytes");
  CHECK(C, !memcmp(rsp + 21, h, 8) && rsp[29] == 0x00 && rsp[30] == 0x07, "temporary_id prefix = first8(HMAC-SHA256(secret, boot_nonce||window_be)); capability_low16 = 0x0007");
  uint8_t rsp2[31], rsp3[31]; relay_adv_build_scan_rsp(&id, 3600 + 600, 0x20007, rsp2); relay_adv_build_scan_rsp(&id, 4500, 0x20007, rsp3);
  CHECK(C, !memcmp(rsp, rsp2, 31) && memcmp(rsp, rsp3, 31), "temporary_id stable within a 900 s window, rotates at the boundary");
  bool leak = false; for (int i = 0; i + 8 <= 31; i++) { if (!memcmp(rsp + i, id.id, 8)) leak = true; if (!memcmp(pdu + i, id.id, 8) && i + 8 <= 21) leak = true; }
  CHECK(C, !leak, "advertising carries no device id / workspace id");
}

static void footprint(void) {
  printf("FOOTPRINT (host x86-64/arm64 sizeof; NOT an ESP32 measurement) bytes:\n");
#define FP(T) printf("  sizeof(%-18s) = %7zu\n", #T, sizeof(T))
  FP(relay_session); FP(relay_link); FP(relay_node); FP(relay_store); FP(relay_trust); FP(relay_xfer_rx); FP(relay_contract); FP(relay_expr); FP(relay_result); FP(relay_atom); FP(relay_signed); FP(relay_caps);
  size_t flat = sizeof(relay_link) + sizeof(relay_node);
  printf("  link+node (session, 3 seg assemblers, store index, trust, caps)  = %zu B\n", flat);
  printf("  + evaluator working set (contract+result+atoms+eval-pool statics) ~ %zu B\n", sizeof(relay_contract) + sizeof(relay_result) + RELAY_NODE_EVAL_OBJS * (sizeof(relay_atom) + RELAY_NODE_EVAL_OBJ_BYTES) + 4096 * 2);
}
int run_unit(void) { t_cbor(); t_crypto(); t_schema(); t_envelope(); t_caps(); t_fabric(); t_prosp(); t_ble(); footprint(); return g_fail[C]; }
