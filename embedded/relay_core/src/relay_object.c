#include "relay/relay_object.h"
#include "relay/relay_crypto.h"
#include <string.h>

const uint8_t RELAY_TRUST_POLICY_ID[32] = {
  0xaa,0x6a,0xbe,0x33,0xeb,0x0c,0x47,0xb3,0xfa,0x52,0x0d,0x05,0x77,0xae,0x5c,0x8c,
  0xbd,0xad,0x9d,0x18,0xce,0x86,0xd5,0x82,0x56,0xdf,0x91,0x35,0xb2,0xb7,0x0f,0xdb };

static const uint8_t N_ORDER[32] = {0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xBC,0xE6,0xFA,0xAD,0xA7,0x17,0x9E,0x84,0xF3,0xB9,0xCA,0xC2,0xFC,0x63,0x25,0x51};
static const uint8_t N_HALF[32] = {0x7F,0xFF,0xFF,0xFF,0x80,0x00,0x00,0x00,0x7F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xDE,0x73,0x7D,0x56,0xD3,0x8B,0xCF,0x42,0x79,0xDC,0xE5,0x61,0x7E,0x31,0x92,0xA8};

static bool is_zero32(const uint8_t *p) { uint8_t a = 0; for (int i = 0; i < 32; i++) a |= p[i]; return a == 0; }
bool relay_sig_scalars_ok(const uint8_t sig[64]) {
  if (is_zero32(sig) || is_zero32(sig + 32)) return false;
  if (memcmp(sig, N_ORDER, 32) >= 0) return false;
  if (memcmp(sig + 32, N_HALF, 32) > 0) return false; /* high-S rejected (N_HALF = floor(n/2)) */
  return true;
}
void relay_sig_normalize_low_s(uint8_t sig[64]) {
  if (memcmp(sig + 32, N_HALF, 32) <= 0) return;
  /* s = n - s (big-endian subtract) */
  int borrow = 0;
  for (int i = 31; i >= 0; i--) {
    int d = (int)N_ORDER[i] - (int)sig[32 + i] - borrow;
    borrow = d < 0; if (d < 0) d += 256; sig[32 + i] = (uint8_t)d;
  }
}

/* ------------------------------ COSE_Key ------------------------------ */
size_t relay_cose_key_encode(const uint8_t x[32], const uint8_t y[32], uint8_t *out, size_t cap) {
  relay_w w; relay_w_init(&w, out, cap);
  relay_w_map(&w, 4); relay_w_uint(&w, 1); relay_w_uint(&w, 2); relay_w_int(&w, -1); relay_w_uint(&w, 1);
  relay_w_int(&w, -2); relay_w_bstr(&w, x, 32); relay_w_int(&w, -3); relay_w_bstr(&w, y, 32);
  return w.ovf ? 0 : w.len;
}
void relay_device_id_from_key(const uint8_t x[32], const uint8_t y[32], uint8_t id[32]) {
  uint8_t b[80]; size_t n = relay_cose_key_encode(x, y, b, sizeof b); relay_sha256(b, n, id);
}
int relay_cose_key_parse(relay_cur c, uint8_t x[32], uint8_t y[32]) {
  size_t n; int64_t k, v; uint64_t u; const uint8_t *p; size_t pn;
  if (!rc_map(&c, &n) || n != 4) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(&c, &u) || u != 1 || !rc_uint(&c, &u) || u != 2) return RELAY_E_INVALID_OBJECT;
  if (!rc_int(&c, &k) || k != -1 || !rc_uint(&c, &u) || u != 1) return RELAY_E_INVALID_OBJECT;
  if (!rc_int(&c, &k) || k != -2 || !rc_bstr(&c, &p, &pn) || pn != 32) return RELAY_E_INVALID_OBJECT;
  memcpy(x, p, 32);
  if (!rc_int(&c, &k) || k != -3 || !rc_bstr(&c, &p, &pn) || pn != 32) return RELAY_E_INVALID_OBJECT;
  memcpy(y, p, 32); (void)v;
  if (!relay_p256_pub_valid(x, y)) return RELAY_E_INVALID_SIGNATURE; /* off-curve: negative vector expects 1101 */
  return 0;
}

/* ------------------------------ COSE_Sign1 ------------------------------ */
static size_t protected_bytes(const uint8_t kid[32], uint8_t *out, size_t cap) {
  relay_w w; relay_w_init(&w, out, cap);
  relay_w_map(&w, 3); relay_w_uint(&w, 1); relay_w_int(&w, -7); relay_w_uint(&w, 3);
  relay_w_tstr(&w, "application/relay+cbor"); relay_w_uint(&w, 4); relay_w_bstr(&w, kid, 32);
  return w.ovf ? 0 : w.len;
}
int relay_cose_parse(const uint8_t *b, size_t n, relay_cose *o) {
  int rc = relay_cbor_validate(b, n, RELAY_CBOR_ALLOW_TAG18);
  if (rc) return rc;
  relay_cur c = relay_cur_make(b, n); size_t cnt; const uint8_t *p; size_t pn;
  o->tagged = rc_tag18(&c);
  if (!rc_arr(&c, &cnt) || cnt != 4) return RELAY_E_INVALID_OBJECT;
  if (!rc_bstr(&c, &o->prot, &o->prot_n)) return RELAY_E_INVALID_OBJECT;
  if (!rc_map(&c, &cnt) || cnt != 0) return RELAY_E_INVALID_OBJECT;         /* unprotected must be empty */
  if (!rc_bstr(&c, &o->payload, &o->payload_n)) return RELAY_E_INVALID_OBJECT;
  if (!rc_bstr(&c, &p, &pn) || pn != 64) return RELAY_E_INVALID_OBJECT;
  o->sig = p;
  /* protected header: exact canonical {1:-7,3:"application/relay+cbor",4:kid} */
  if ((rc = relay_cbor_validate(o->prot, o->prot_n, 0)) != 0) return rc;
  relay_cur pc = relay_cur_make(o->prot, o->prot_n); int64_t k; uint64_t u;
  if (!rc_map(&pc, &cnt) || cnt != 3 || !rc_uint(&pc, &u) || u != 1 || !rc_int(&pc, &k) || k != -7) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(&pc, &u) || u != 3 || !rc_tstr(&pc, &p, &pn) || pn != 22 || memcmp(p, "application/relay+cbor", 22)) return RELAY_E_INVALID_OBJECT;
  if (!rc_uint(&pc, &u) || u != 4 || !rc_bstr(&pc, &p, &pn) || pn != 32) return RELAY_E_INVALID_OBJECT;
  memcpy(o->kid, p, 32);
  return 0;
}
static void hash_bstr_head(relay_sha256_ctx *h, size_t n) {
  uint8_t t[9]; relay_w x; relay_w_init(&x, t, sizeof t); relay_w_bstr(&x, NULL, 0);
  x.len = 0; relay_w_uint(&x, n); t[0] |= 0x40; /* major 2 head */
  relay_sha256_update(h, t, x.len);
}
static void sigstruct_digest(const relay_cose *c, uint8_t d[32]) {
  /* Sig_structure = ['Signature1', protected, h'', payload], hashed incrementally (payload never copied) */
  relay_sha256_ctx h; relay_sha256_init(&h);
  relay_sha256_update(&h, "\x84\x6a" "Signature1", 12);
  hash_bstr_head(&h, c->prot_n); relay_sha256_update(&h, c->prot, c->prot_n);
  relay_sha256_update(&h, "\x40", 1);
  hash_bstr_head(&h, c->payload_n); relay_sha256_update(&h, c->payload, c->payload_n);
  relay_sha256_final(&h, d);
}
int relay_cose_verify(const relay_cose *c, const uint8_t x[32], const uint8_t y[32]) {
  uint8_t d[32];
  if (!relay_sig_scalars_ok(c->sig)) return RELAY_E_INVALID_SIGNATURE;
  sigstruct_digest(c, d);
  return relay_ecdsa_verify_digest(x, y, d, c->sig) ? 0 : RELAY_E_INVALID_SIGNATURE;
}
int relay_cose_sign(const uint8_t priv[32], const uint8_t kid[32], const uint8_t *payload, size_t pn, uint8_t *out, size_t cap, size_t *outn) {
  uint8_t prot[64]; size_t prn = protected_bytes(kid, prot, sizeof prot);
  relay_cose c = { prot, prn, payload, pn, NULL, {0}, false }; uint8_t d[32], sig[64];
  uint8_t dummy[64] = {0}; c.sig = dummy; sigstruct_digest(&c, d);
  if (relay_ecdsa_sign_digest(priv, d, sig) != 0) return RELAY_L_CRYPTO;
  relay_sig_normalize_low_s(sig);
  relay_w w; relay_w_init(&w, out, cap);
  relay_w_arr(&w, 4); relay_w_bstr(&w, prot, prn); relay_w_map(&w, 0); relay_w_bstr(&w, payload, pn); relay_w_bstr(&w, sig, 64);
  if (w.ovf) return RELAY_L_BUFFER;
  *outn = w.len; return 0;
}
int relay_record_encode(const uint8_t oid[32], const uint8_t *cose, size_t cn, uint8_t *out, size_t cap, size_t *outn) {
  relay_w w; relay_w_init(&w, out, cap);
  relay_w_map(&w, 2); relay_w_uint(&w, 0); relay_w_bstr(&w, oid, 32); relay_w_uint(&w, 1); relay_w_bstr(&w, cose, cn);   /* COSE_Sign1 travels as a bstr (golden vector: key 1 = 58 ee ...) */
  if (w.ovf) return RELAY_L_BUFFER; *outn = w.len; return 0;
}
int relay_record_split(const uint8_t *rec, size_t n, uint8_t oid[32], const uint8_t **cose, size_t *cn) {
  int rc = relay_cbor_validate(rec, n, 0); if (rc) return rc;
  relay_cur c = relay_cur_make(rec, n); size_t m; uint64_t u; const uint8_t *p; size_t pn;
  if (!rc_map(&c, &m) || m != 2 || !rc_uint(&c, &u) || u != 0 || !rc_bstr(&c, &p, &pn) || pn != 32) return RELAY_E_INVALID_OBJECT;
  memcpy(oid, p, 32);
  if (!rc_uint(&c, &u) || u != 1) return RELAY_E_INVALID_OBJECT;
  if (!rc_bstr(&c, cose, cn) || c.p != rec + n) return RELAY_E_INVALID_OBJECT;
  return 0;
}

/* ------------------------------ epoch ------------------------------ */
void relay_w_epoch(relay_w *w, const relay_epoch *e) {
  relay_w_map(w, 3); relay_w_uint(w, 0); relay_w_uint(w, e->kind); relay_w_uint(w, 1); relay_w_uint(w, e->value);
  relay_w_uint(w, 2); relay_w_uint(w, e->uncertainty);
}
bool relay_epoch_read(relay_cur *c, relay_epoch *e) {
  size_t n; uint64_t k, v, u;
  if (!rc_map(c, &n) || n != 3) return false;
  if (!rc_uint(c, &k) || k != 0 || !rc_uint(c, &v) || v > 2) return false; e->kind = (uint8_t)v;
  if (!rc_uint(c, &k) || k != 1 || !rc_uint(c, &e->value)) return false;
  if (!rc_uint(c, &k) || k != 2 || !rc_uint(c, &u) || u > 0xFFFFFFFFu) return false; e->uncertainty = (uint32_t)u;
  return true;
}

/* ------------------------------ schema engine ------------------------------ */
enum { K_UINT, K_INT, K_BOOL, K_BSTR, K_TSTR, K_ARR, K_TUP, K_MAP, K_FIXED, K_TYPED, K_EXPR, K_COSEKEY, K_AUD, K_NULL, K_ANY };
enum { F_NULLABLE = 1, F_SORTED = 2, F_PAYLOAD = 4, F_RANGES = 8 };
typedef struct relay_sch relay_sch;
typedef struct { uint16_t key; const relay_sch *s; uint8_t opt; } relay_sfield;
struct relay_sch {
  uint8_t k, fl; uint64_t min, max; const relay_sch *elem;
  const relay_sfield *f; uint8_t nf; const relay_sch *const *tup; uint8_t nt;
};
#define NF(a) (uint8_t)(sizeof(a) / sizeof((a)[0]))
#define UINTS(nm, mn, mx) static const relay_sch nm = { .k = K_UINT, .min = (mn), .max = (mx) }
#define BSTRS(nm, mn, mx) static const relay_sch nm = { .k = K_BSTR, .min = (mn), .max = (mx) }
UINTS(S_U8, 0, 255); UINTS(S_U16, 0, 65535); UINTS(S_U32, 0, 0xFFFFFFFFull); UINTS(S_U64, 0, UINT64_MAX);
UINTS(S_U2, 0, 2); UINTS(S_U0, 0, 0); UINTS(S_U3, 0, 3); UINTS(S_U4, 0, 4); UINTS(S_U6, 0, 6); UINTS(S_U1, 0, 1);
UINTS(S_U16_64, 64, 65535); UINTS(S_CAPS64, 0, 0x3FFFF); UINTS(S_CAPS32, 0, 0x3FFFF);
static const relay_sch S_BOOL = { .k = K_BOOL };
BSTRS(S_B32, 32, 32); BSTRS(S_B16, 16, 16); BSTRS(S_B64, 64, 64); BSTRS(S_B97, 97, 97); BSTRS(S_B2, 2, 2); BSTRS(S_CRED, 1, 2048);
static const relay_sch S_B32N = { .k = K_BSTR, .fl = F_NULLABLE, .min = 32, .max = 32 };
static const relay_sch S_NULL = { .k = K_NULL };
static const relay_sch S_FIXED = { .k = K_FIXED }, S_TYPED = { .k = K_TYPED }, S_EXPR = { .k = K_EXPR }, S_COSEKEY = { .k = K_COSEKEY };
static const relay_sch S_COSEKEYN = { .k = K_COSEKEY, .fl = F_NULLABLE };
static const relay_sch S_AUD = { .k = K_AUD };
static const relay_sch S_TS_Q = { .k = K_TSTR, .min = 1, .max = 256 }, S_TS_MSG = { .k = K_TSTR, .min = 0, .max = 1024 };
static const relay_sfield F_EPOCH[] = { {0, &S_U2, 0}, {1, &S_U64, 0}, {2, &S_U32, 0} };
static const relay_sch S_EPOCH = { .k = K_MAP, .f = F_EPOCH, .nf = NF(F_EPOCH) };
static const relay_sch S_EPOCHN = { .k = K_MAP, .fl = F_NULLABLE, .f = F_EPOCH, .nf = NF(F_EPOCH) };
static const relay_sch S_ARR_B32_0_32S = { .k = K_ARR, .fl = F_SORTED, .min = 0, .max = 32, .elem = &S_B32 };
static const relay_sfield F_SCOPE[] = { {0, &S_B32, 0}, {1, &S_ARR_B32_0_32S, 0} };
static const relay_sch S_SCOPE = { .k = K_MAP, .f = F_SCOPE, .nf = NF(F_SCOPE) };
static const relay_sfield F_ECTX[] = { {0, &S_SCOPE, 0}, {1, &S_EPOCH, 0}, {2, &S_U2, 0}, {3, &S_U64, 0}, {4, &S_B32, 0} };
static const relay_sch S_ECTX = { .k = K_MAP, .f = F_ECTX, .nf = NF(F_ECTX) };
static const relay_sch S_OBJREFS = { .k = K_ARR, .fl = F_SORTED, .min = 0, .max = 64, .elem = &S_B32 };
static const relay_sch S_ARR_B16_0_128 = { .k = K_ARR, .min = 0, .max = 128, .elem = &S_B16 };
static const relay_sch S_ARR_B16_1_128 = { .k = K_ARR, .min = 1, .max = 128, .elem = &S_B16 };
static const relay_sch S_ARR_B16_0_32 = { .k = K_ARR, .min = 0, .max = 32, .elem = &S_B16 };
static const relay_sch S_ARR_B16_1_32 = { .k = K_ARR, .min = 1, .max = 32, .elem = &S_B16 };
static const relay_sch S_ARR_B32_0_32 = { .k = K_ARR, .fl = F_SORTED, .min = 0, .max = 32, .elem = &S_B32 };
static const relay_sch S_ARR_U32_1_32 = { .k = K_ARR, .min = 1, .max = 32, .elem = &S_U32 };
static const relay_sch S_ARR_EMPTY = { .k = K_ARR, .min = 0, .max = 0, .elem = &S_U8 };

/* tuples */
static const relay_sch *const T_VER[] = { &S_U8, &S_U8, &S_U8 };
static const relay_sch S_VER = { .k = K_TUP, .tup = T_VER, .nt = 3 };
static const relay_sch S_VERS = { .k = K_ARR, .min = 1, .max = 4, .elem = &S_VER };
static const relay_sch S_PROFILES = { .k = K_ARR, .fl = F_SORTED, .min = 0, .max = 16, .elem = &S_U16 };
static const relay_sch *const T_INV[] = { &S_B32, &S_U16, &S_U32, &S_U8, &S_EPOCHN };
static const relay_sch S_INVE = { .k = K_TUP, .tup = T_INV, .nt = 5 };
static const relay_sch S_INVES = { .k = K_ARR, .fl = F_SORTED, .min = 0, .max = 128, .elem = &S_INVE };
static const relay_sch S_IDS_1_64 = { .k = K_ARR, .fl = F_SORTED, .min = 1, .max = 64, .elem = &S_B32 };
static const relay_sch *const T_RES[] = { &S_B32, &S_U32 };
static const relay_sch S_RESE = { .k = K_TUP, .tup = T_RES, .nt = 2 };
static const relay_sch S_RESES = { .k = K_ARR, .fl = F_SORTED, .min = 0, .max = 64, .elem = &S_RESE };
static const relay_sch *const T_SRC[] = { &S_U32, &S_U32 };
static const relay_sch S_SRCE = { .k = K_TUP, .tup = T_SRC, .nt = 2 };
static const relay_sch S_SRCS = { .k = K_ARR, .min = 0, .max = 32, .elem = &S_SRCE };
static const relay_sch *const T_FR[] = { &S_U32, &S_U64, &S_U2, &S_U2 };
static const relay_sch S_FRE = { .k = K_TUP, .tup = T_FR, .nt = 4 };
static const relay_sch S_FREN = { .k = K_TUP, .fl = F_NULLABLE, .tup = T_FR, .nt = 4 };
static const relay_sch S_FRS = { .k = K_ARR, .min = 0, .max = 32, .elem = &S_FRE };
static const relay_sch *const T_CV[] = { &S_U32, &S_B32, &S_BOOL };
static const relay_sch S_CVE = { .k = K_TUP, .tup = T_CV, .nt = 3 };
static const relay_sch S_CVEN = { .k = K_TUP, .fl = F_NULLABLE, .tup = T_CV, .nt = 3 };
static const relay_sch S_CVS = { .k = K_ARR, .min = 0, .max = 32, .elem = &S_CVE };
static const relay_sch *const T_LIM[] = { &S_U16, &S_U8, &S_U16 };
static const relay_sch S_LIM = { .k = K_TUP, .tup = T_LIM, .nt = 3 };
static const relay_sch *const T_GAP[] = { &S_U64, &S_U64 };
static const relay_sch S_GAP = { .k = K_TUP, .tup = T_GAP, .nt = 2 };
static const relay_sch S_GAPS = { .k = K_ARR, .fl = F_RANGES, .min = 0, .max = 32, .elem = &S_GAP };
static const relay_sch S_ARR_B32_2_16S = { .k = K_ARR, .fl = F_SORTED, .min = 2, .max = 16, .elem = &S_B32 };

#define FLD(n, s) { n, &s, 0 }
static const relay_sfield F_HELLO[] = { FLD(0,S_VERS), FLD(1,S_B32), FLD(2,S_B16), FLD(3,S_CAPS64), FLD(4,S_U16_64), FLD(5,S_COSEKEY), FLD(6,S_U1) };
static const relay_sfield F_CAPS[] = { FLD(0,S_B32), FLD(1,S_PROFILES), FLD(2,S_B97), FLD(3,S_U32), FLD(4,S_U32), FLD(5,S_U8), FLD(6,S_U16_64),
  FLD(7,S_U32), FLD(8,S_U8), FLD(9,S_B2), FLD(10,S_U16), FLD(11,S_U8), FLD(12,S_U16), FLD(13,S_U16), FLD(14,S_U16), FLD(15,S_U16), FLD(16,S_U16),
  FLD(17,S_U16), FLD(18,S_CAPS32), FLD(19,S_U64) };
static const relay_sfield F_ACH[] = { FLD(0,S_B32), FLD(1,S_B32), FLD(2,S_B32), FLD(3,S_B32) };
static const relay_sfield F_ARS[] = { FLD(0,S_B32), FLD(1,S_B64), FLD(2,S_CRED), FLD(3,S_U64) };
static const relay_sfield F_INVT[] = { FLD(0,S_U32), FLD(1,S_BOOL), FLD(2,S_INVES) };
static const relay_sfield F_REQ[] = { FLD(0,S_IDS_1_64), FLD(1,S_RESES) };
static const relay_sfield F_ACK[] = { FLD(0,S_B32), FLD(1,S_U3), FLD(2,S_BOOL), FLD(3,S_EPOCH), FLD(4,S_B32N) };
static const relay_sfield F_ERR[] = { FLD(0,S_U16), FLD(1,S_B32N), FLD(2,S_BOOL), FLD(3,S_U16) };
static const relay_sfield F_CLOSE[] = { FLD(0,S_U16), FLD(1,S_U64) };
static const relay_sfield F_MC[] = { FLD(0,S_U32), FLD(1,S_TS_Q), FLD(2,S_SCOPE), FLD(3,S_EXPR), FLD(4,S_SRCS), FLD(5,S_FRS), FLD(6,S_CVS),
  FLD(7,S_B32), FLD(8,S_ARR_EMPTY), FLD(9,S_LIM), FLD(10,S_ARR_B16_0_32) };
static const relay_sfield F_CAP[] = { FLD(0,S_B32), FLD(1,S_U32), FLD(2,S_SCOPE), FLD(3,S_ECTX), FLD(4,S_EXPR), FLD(5,S_ARR_B16_0_128),
  FLD(6,S_ARR_B16_0_128), FLD(7,S_OBJREFS), FLD(8,S_OBJREFS), FLD(9,S_OBJREFS), FLD(10,S_OBJREFS), FLD(11,S_OBJREFS), FLD(12,S_EPOCHN), FLD(13,S_U8) };
static const relay_sfield F_WR[] = { FLD(0,S_B32), FLD(1,S_ARR_B16_1_32), FLD(2,S_ARR_U32_1_32), FLD(3,S_ARR_B32_0_32), FLD(4,S_FREN), FLD(5,S_CVEN), FLD(6,S_U32), FLD(7,S_EPOCH) };
static const relay_sfield F_EV[] = { FLD(0,S_B32), FLD(1,S_U32), FLD(2,S_TYPED), FLD(3,S_U16), FLD(4,S_B32), FLD(5,S_U64), FLD(6,S_EPOCH), FLD(7,S_NULL),
  FLD(8,S_U2), FLD(9,S_B32), FLD(10,S_OBJREFS), FLD(11,S_B32) };
static const relay_sfield F_COV[] = { FLD(0,S_B32), FLD(1,S_SCOPE), FLD(2,S_U64), FLD(3,S_U64), FLD(4,S_EPOCH), FLD(5,S_EPOCH), FLD(6,S_B32), FLD(7,S_GAPS) };
static const relay_sfield F_RED[] = { FLD(0,S_B32), FLD(1,S_B32), FLD(2,S_ECTX), FLD(3,S_B32), FLD(4,S_EXPR), FLD(5,S_ARR_B16_1_128), FLD(6,S_OBJREFS), FLD(7,S_OBJREFS), FLD(8,S_OBJREFS) };
static const relay_sfield F_MRG[] = { FLD(0,S_B32), FLD(1,S_ECTX), FLD(2,S_ARR_B32_2_16S), FLD(3,S_OBJREFS), FLD(4,S_OBJREFS), FLD(5,S_OBJREFS), FLD(6,S_B32) };
static const relay_sfield F_INV[] = { FLD(0,S_IDS_1_64), FLD(1,S_SCOPE), FLD(2,S_U16), FLD(3,S_OBJREFS), FLD(4,S_EPOCH), FLD(5,S_OBJREFS), FLD(6,S_U0) };
static const relay_sfield F_VR[] = { FLD(0,S_B32), FLD(1,S_SCOPE), FLD(2,S_ECTX), FLD(3,S_U6), FLD(4,S_U6), FLD(5,S_OBJREFS), FLD(6,S_OBJREFS), FLD(7,S_OBJREFS), FLD(8,S_B32N), FLD(9,S_EPOCH) };
static const relay_sfield F_MSG[] = { FLD(0,S_U0), FLD(1,S_TS_MSG), FLD(2,S_B32N) };
static const relay_sfield F_WU[] = { FLD(0,S_U4), FLD(1,S_U64), FLD(2,S_B32), FLD(3,S_U32), FLD(4,S_EPOCH), FLD(5,S_EPOCHN), FLD(6,S_COSEKEYN), FLD(7,S_U16) };
#define PAY(nm, arr) static const relay_sch nm = { .k = K_MAP, .fl = F_PAYLOAD, .f = arr, .nf = NF(arr) }
PAY(P_HELLO, F_HELLO); PAY(P_CAPS, F_CAPS); PAY(P_ACH, F_ACH); PAY(P_ARS, F_ARS); PAY(P_INVT, F_INVT); PAY(P_REQ, F_REQ); PAY(P_ACK, F_ACK);
PAY(P_ERR, F_ERR); PAY(P_CLOSE, F_CLOSE); PAY(P_MC, F_MC); PAY(P_CAP, F_CAP); PAY(P_WR, F_WR); PAY(P_EV, F_EV); PAY(P_COV, F_COV);
PAY(P_RED, F_RED); PAY(P_MRG, F_MRG); PAY(P_INV, F_INV); PAY(P_VR, F_VR); PAY(P_MSG, F_MSG); PAY(P_WU, F_WU);

/* envelope: keys 0..10; 7,8,9 optional */
static const relay_sch S_U1X = { .k = K_UINT, .min = 1, .max = 1 };
static const relay_sch *const T_PROTO[] = { &S_U1X, &S_U0 };
static const relay_sch S_PROTO = { .k = K_TUP, .tup = T_PROTO, .nt = 2 };
static const relay_sch S_PAYMAP = { .k = K_ANY };

/* sort key of the element at c: bstr bytes, or first bstr/uint of a tuple */
static bool sortkey(relay_cur c, bool tup, const uint8_t **p, size_t *n, uint64_t *u, bool *isu) {
  size_t cnt;
  if (tup && !rc_arr(&c, &cnt)) return false;
  *isu = false;
  if (rc_bstr(&c, p, n)) return true;
  if (rc_uint(&c, u)) { *isu = true; return true; }
  return false;
}

static int sch_check(relay_cur *c, const relay_sch *s, int lvl) {
  if (lvl > 8) return RELAY_E_INVALID_OBJECT;
  if ((s->fl & F_NULLABLE) && rc_null(c)) return 0;
  uint64_t u; int64_t i; const uint8_t *p; size_t n; bool b;
  switch (s->k) {
    case K_UINT: if (!rc_uint(c, &u) || u < s->min || u > s->max) return RELAY_E_INVALID_OBJECT; return 0;
    case K_INT:  if (!rc_int(c, &i)) return RELAY_E_INVALID_OBJECT; return 0;
    case K_BOOL: return rc_bool(c, &b) ? 0 : RELAY_E_INVALID_OBJECT;
    case K_NULL: return rc_null(c) ? 0 : RELAY_E_INVALID_OBJECT;
    case K_BSTR: if (!rc_bstr(c, &p, &n) || n < s->min || n > s->max) return RELAY_E_INVALID_OBJECT; return 0;
    case K_TSTR: if (!rc_tstr(c, &p, &n) || n < s->min || n > s->max) return RELAY_E_INVALID_OBJECT; return 0;
    case K_ANY:  return rc_skip(c) ? 0 : RELAY_E_INVALID_OBJECT;
    case K_COSEKEY: { /* shape only here; curve validity is checked by relay_cose_key_parse at use */
      uint8_t x[32], y[32]; const uint8_t *sp; size_t sn; if (!rc_span(c, &sp, &sn)) return RELAY_E_INVALID_OBJECT;
      int rc = relay_cose_key_parse(relay_cur_make(sp, sn), x, y); if (rc == RELAY_E_INVALID_SIGNATURE) rc = 0; /* shape ok; curve later */
      if (rc) return rc; return rc_skip(c) ? 0 : RELAY_E_INVALID_OBJECT; }
    case K_AUD: {
      if (rc_bstr(c, &p, &n)) return n == 32 ? 0 : RELAY_E_INVALID_OBJECT;
      size_t cnt; if (!rc_arr(c, &cnt) || cnt < 1 || cnt > 16) return RELAY_E_INVALID_OBJECT;
      for (size_t k = 0; k < cnt; k++) if (!rc_bstr(c, &p, &n) || n != 32) return RELAY_E_INVALID_OBJECT;
      return 0; }
    case K_FIXED: {
      size_t cnt; int64_t co, ex;
      if (!rc_arr(c, &cnt) || cnt != 2 || !rc_int(c, &co) || !rc_int(c, &ex) || ex < -9 || ex > 9) return RELAY_E_INVALID_OBJECT;
      if (co == 0 && ex != 0) return RELAY_E_INVALID_OBJECT;
      if (co != 0 && co % 10 == 0 && ex != 9) return RELAY_E_INVALID_OBJECT;
      return 0; }
    case K_TYPED: {
      size_t cnt; uint64_t t;
      if (!rc_arr(c, &cnt) || cnt != 2 || !rc_uint(c, &t)) return RELAY_E_INVALID_OBJECT;
      switch (t) {
        case 0: return rc_bool(c, &b) ? 0 : RELAY_E_INVALID_OBJECT;
        case 1: return rc_int(c, &i) ? 0 : RELAY_E_INVALID_OBJECT;
        case 2: return sch_check(c, &S_FIXED, lvl + 1);
        case 3: return (rc_tstr(c, &p, &n) && n <= 128) ? 0 : RELAY_E_INVALID_OBJECT;
        case 4: return (rc_bstr(c, &p, &n) && n <= 256) ? 0 : RELAY_E_INVALID_OBJECT;
        default: return RELAY_E_INVALID_OBJECT;
      } }
    case K_EXPR: { int err = 0; relay_cur t = *c; if (!relay_expr_syntax_ok(t, &err)) return err ? err : RELAY_E_INVALID_OBJECT;
      return rc_skip(c) ? 0 : RELAY_E_INVALID_OBJECT; }
    case K_ARR: case K_TUP: {
      size_t cnt; if (!rc_arr(c, &cnt)) return RELAY_E_INVALID_OBJECT;
      if (s->k == K_TUP) {
        if (cnt != s->nt) return RELAY_E_INVALID_OBJECT;
        for (size_t k = 0; k < cnt; k++) { int rc = sch_check(c, s->tup[k], lvl + 1); if (rc) return rc; }
        return 0;
      }
      if (cnt < s->min || cnt > s->max) return RELAY_E_INVALID_OBJECT;
      const uint8_t *pp = NULL; size_t pn = 0; uint64_t pu = 0; bool pisu = false, have = false; uint64_t prev_end = 0;
      for (size_t k = 0; k < cnt; k++) {
        if (s->fl & F_SORTED) {
          const uint8_t *kp = NULL; size_t kn = 0; uint64_t ku = 0; bool isu = false;
          if (!sortkey(*c, s->elem->k == K_TUP, &kp, &kn, &ku, &isu)) return RELAY_E_INVALID_OBJECT;
          if (have) {
            int cmp = isu ? (ku > pu) - (ku < pu) : 0;
            if (!isu) { size_t m = kn < pn ? kn : pn; cmp = memcmp(kp, pp, m); if (!cmp) cmp = (kn > pn) - (kn < pn); }
            (void)pisu;
            if (cmp <= 0) return RELAY_E_INVALID_OBJECT;       /* unsorted or duplicate set member */
          }
          pp = kp; pn = kn; pu = ku; pisu = isu; have = true;
        }
        if (s->fl & F_RANGES) {
          relay_cur t = *c; size_t tc; uint64_t a, e2;
          if (!rc_arr(&t, &tc) || !rc_uint(&t, &a) || !rc_uint(&t, &e2) || a > e2 || (k > 0 && a <= prev_end)) return RELAY_E_INVALID_OBJECT;
          prev_end = e2;
        }
        int rc = sch_check(c, s->elem, lvl + 1); if (rc) return rc;
      }
      return 0; }
    case K_MAP: {
      size_t cnt; if (!rc_map(c, &cnt)) return RELAY_E_INVALID_OBJECT;
      uint32_t seen = 0; int first_err = 0;
      for (size_t k = 0; k < cnt; k++) {
        uint64_t key; if (!rc_uint(c, &key)) return RELAY_E_INVALID_OBJECT;
        const relay_sfield *f = NULL;
        for (uint8_t j = 0; j < s->nf; j++) if (s->f[j].key == key) { f = &s->f[j]; seen |= 1u << j; break; }
        if (f) { int rc = sch_check(c, f->s, lvl + 1); if (rc) return rc; }
        else {
          if (!rc_skip(c)) return RELAY_E_INVALID_OBJECT;
          if (key < 128) { if (!first_err) first_err = (s->fl & F_PAYLOAD) ? RELAY_E_UNSUPPORTED_SCHEMA : RELAY_E_INVALID_OBJECT; }
          else if (key > 255 || !(s->fl & F_PAYLOAD)) { if (!first_err) first_err = RELAY_E_INVALID_OBJECT; } /* 128..255 ignored in payload only */
        }
      }
      if (first_err) return first_err;
      for (uint8_t j = 0; j < s->nf; j++) if (!(seen & (1u << j)) && !s->f[j].opt) return RELAY_E_INVALID_OBJECT;
      return 0; }
  }
  return RELAY_E_INVALID_OBJECT;
}

static const relay_sch *schema_for(uint16_t t) {
  switch (t) {
    case RELAY_MT_HELLO: return &P_HELLO; case RELAY_MT_CAPABILITIES: return &P_CAPS;
    case RELAY_MT_AUTH_CHALLENGE: return &P_ACH; case RELAY_MT_AUTH_RESPONSE: return &P_ARS;
    case RELAY_MT_INVENTORY: return &P_INVT; case RELAY_MT_OBJECT_REQUEST: return &P_REQ;
    case RELAY_MT_ACK: return &P_ACK; case RELAY_MT_ERROR: return &P_ERR; case RELAY_MT_SESSION_CLOSE: return &P_CLOSE;
    case RELAY_MT_MISSION_CONTRACT: return &P_MC; case RELAY_MT_PROOF_CAPSULE: return &P_CAP;
    case RELAY_MT_WITNESS_REQUEST: return &P_WR; case RELAY_MT_EVIDENCE_ATOM: return &P_EV;
    case RELAY_MT_COVERAGE_ATTESTATION: return &P_COV; case RELAY_MT_PROOF_REDUCTION: return &P_RED;
    case RELAY_MT_PROOF_MERGE: return &P_MRG; case RELAY_MT_INVALIDATION: return &P_INV;
    case RELAY_MT_VERIFICATION_RESULT: return &P_VR; case RELAY_MT_MESSAGE: return &P_MSG;
    case RELAY_MT_WORKSPACE_UPDATE: return &P_WU;
    default: return NULL;
  }
}
bool relay_type_is_mip1(uint16_t t) { return schema_for(t) != NULL; }
bool relay_type_is_control(uint16_t t) { return t >= 1 && t <= 10; }
int relay_payload_check(uint16_t type, relay_cur payload) {
  const relay_sch *s = schema_for(type);
  if (!s) return RELAY_E_UNSUPPORTED_SCHEMA;
  return sch_check(&payload, s, 0);
}

/* ------------------------------ envelope ------------------------------ */
int relay_env_parse(const uint8_t *obj, size_t n, relay_env *e) {
  int rc = relay_cbor_validate(obj, n, 0); if (rc) return rc;
  relay_cur c = relay_cur_make(obj, n); size_t cnt; uint32_t seen = 0; memset(e, 0, sizeof *e);
  if (!rc_map(&c, &cnt)) return RELAY_E_INVALID_OBJECT;
  int first_err = 0;
  for (size_t k = 0; k < cnt; k++) {
    uint64_t key, u; const uint8_t *p; size_t pn;
    if (!rc_uint(&c, &key)) return RELAY_E_INVALID_OBJECT;
    switch (key) {
      case 0: { size_t m; relay_cur t = c; (void)m; rc = sch_check(&t, &S_PROTO, 1); if (rc) return rc; rc_skip(&c); break; }
      case 1: if (!rc_uint(&c, &u) || u > 65535) return RELAY_E_INVALID_OBJECT; e->type = (uint16_t)u; break;
      case 2: if (!rc_bstr(&c, &p, &pn) || pn != 32) return RELAY_E_INVALID_OBJECT; memcpy(e->ws, p, 32); break;
      case 3: if (!rc_bstr(&c, &p, &pn) || pn != 32) return RELAY_E_INVALID_OBJECT; memcpy(e->origin, p, 32); break;
      case 4: if (!rc_uint(&c, &e->seq)) return RELAY_E_INVALID_OBJECT; break;
      case 5: if (!rc_uint(&c, &u) || u != 1) return RELAY_E_UNSUPPORTED_SCHEMA; break;
      case 6: { e->payload = c; size_t m; relay_cur t = c; if (!rc_map(&t, &m)) return RELAY_E_INVALID_OBJECT; if (!rc_skip(&c)) return RELAY_E_INVALID_OBJECT; break; }
      case 7: { relay_cur t = c; rc = sch_check(&t, &S_AUD, 1); if (rc) return rc;
        if (rc_bstr(&t, &p, &pn)) { e->aud_n = 1; e->aud = c; } else { relay_cur t2 = c; size_t m; rc_arr(&t2, &m); e->aud_n = m; e->aud = t2; }
        rc_skip(&c); break; }
      case 8: if (!relay_epoch_read(&c, &e->nb)) return RELAY_E_INVALID_OBJECT; e->has_nb = true; break;
      case 9: if (!relay_epoch_read(&c, &e->exp)) return RELAY_E_INVALID_OBJECT; e->has_exp = true; break;
      case 10: if (!rc_uint(&c, &u) || u != 0) return RELAY_E_INVALID_OBJECT; break;
      default: if (!first_err) first_err = RELAY_E_UNSUPPORTED_SCHEMA; if (!rc_skip(&c)) return RELAY_E_INVALID_OBJECT; /* 11..127 and 128+ */
    }
    if (key <= 10) seen |= 1u << key;
  }
  if (first_err) return first_err;
  if ((seen & 0x47Fu) != 0x47Fu) return RELAY_E_INVALID_OBJECT;   /* keys 0..6 and 10 are required */
  if (e->payload.p == NULL) return RELAY_E_INVALID_OBJECT;
  (void)S_PAYMAP;
  return 0;
}
int relay_env_build(const relay_envspec *s, uint8_t *out, size_t cap, size_t *n) {
  relay_w w; relay_w_init(&w, out, cap);
  relay_w_map(&w, 8 + (s->aud_n ? 1 : 0) + (s->nb ? 1 : 0) + (s->exp ? 1 : 0));
  relay_w_uint(&w, 0); relay_w_arr(&w, 2); relay_w_uint(&w, 1); relay_w_uint(&w, 0);
  relay_w_uint(&w, 1); relay_w_uint(&w, s->type);
  relay_w_uint(&w, 2); relay_w_bstr(&w, s->ws, 32);
  relay_w_uint(&w, 3); relay_w_bstr(&w, s->origin, 32);
  relay_w_uint(&w, 4); relay_w_uint(&w, s->seq);
  relay_w_uint(&w, 5); relay_w_uint(&w, 1);
  relay_w_uint(&w, 6); relay_w_raw(&w, s->payload, s->payload_n);
  if (s->aud_n) { relay_w_uint(&w, 7); if (s->aud_n == 1) relay_w_bstr(&w, s->aud, 32); else { relay_w_arr(&w, s->aud_n); for (size_t i = 0; i < s->aud_n; i++) relay_w_bstr(&w, s->aud + 32 * i, 32); } }
  if (s->nb) { relay_w_uint(&w, 8); relay_w_epoch(&w, s->nb); }
  if (s->exp) { relay_w_uint(&w, 9); relay_w_epoch(&w, s->exp); }
  relay_w_uint(&w, 10); relay_w_uint(&w, 0);
  if (w.ovf) return RELAY_L_BUFFER; *n = w.len; return 0;
}

/* ------------------------------ ingest pipeline ------------------------------ */
int relay_signed_ingest(const uint8_t *rec, size_t n, size_t max_len, relay_keyfn kf, void *ku, relay_signed *o) {
  int rc; uint8_t rid[32];
  memset(o, 0, sizeof *o);
  if (n > max_len) return RELAY_E_OBJECT_TOO_LARGE;                         /* transport bounds */
  if ((rc = relay_record_split(rec, n, rid, &o->cose_b, &o->cose_n)) != 0) return rc; /* CBOR syntax + determinism */
  if ((rc = relay_cose_parse(o->cose_b, o->cose_n, &o->cose)) != 0) return rc;        /* protected header exact */
  o->obj = o->cose.payload; o->obj_n = o->cose.payload_n;
  if (o->obj_n > RELAY_MAX_OBJECT_RECORD) return RELAY_E_OBJECT_TOO_LARGE;
  if ((rc = relay_env_parse(o->obj, o->obj_n, &o->env)) != 0) return rc;
  /* known-key lookup + key/device-id binding */
  if (o->env.type == RELAY_MT_HELLO) {
    relay_cur f;
    if (!rc_map_find(&o->env.payload, 5, &f)) return RELAY_E_INVALID_OBJECT;
    if ((rc = relay_cose_key_parse(f, o->x, o->y)) != 0) return rc;
    uint8_t id[32]; relay_device_id_from_key(o->x, o->y, id);
    if (memcmp(id, o->env.origin, 32) || memcmp(id, o->cose.kid, 32)) return RELAY_E_INVALID_SIGNATURE;
  } else {
    if (memcmp(o->env.origin, o->cose.kid, 32)) return RELAY_E_INVALID_SIGNATURE;
    if (!kf || !kf(ku, o->env.origin, o->x, o->y)) return RELAY_E_UNAUTHORIZED_SOURCE;
  }
  relay_sha256(o->obj, o->obj_n, o->oid);                                    /* object-id recomputation */
  if (memcmp(o->oid, rid, 32)) return RELAY_E_INVALID_OBJECT;
  if ((rc = relay_cose_verify(&o->cose, o->x, o->y)) != 0) return rc;        /* low-S signature */
  return relay_payload_check(o->env.type, o->env.payload);                   /* payload schema */
}
