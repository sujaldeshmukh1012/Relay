/* Host test backend (OpenSSL 3). Not used on ESP32. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include "relay/relay_crypto.h"
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>
#include <string.h>
_Static_assert(sizeof(SHA256_CTX) <= sizeof(relay_sha256_ctx), "ctx size");

void relay_sha256_init(relay_sha256_ctx *c) { SHA256_Init((SHA256_CTX *)c); }
void relay_sha256_update(relay_sha256_ctx *c, const void *p, size_t n) { SHA256_Update((SHA256_CTX *)c, p, n); }
void relay_sha256_final(relay_sha256_ctx *c, uint8_t out[32]) { SHA256_Final(out, (SHA256_CTX *)c); }
void relay_sha256(const void *p, size_t n, uint8_t out[32]) { SHA256(p, n, out); }
void relay_hmac_sha256(const uint8_t *k, size_t kl, const uint8_t *m, size_t ml, uint8_t out[32]) {
  unsigned int ol = 32; HMAC(EVP_sha256(), k, (int)kl, m, ml, out, &ol);
}
int relay_random(uint8_t *out, size_t n) { return RAND_bytes(out, (int)n) == 1 ? 0 : RELAY_L_CRYPTO; }

static EC_KEY *mk(const uint8_t *priv, const uint8_t *x, const uint8_t *y) {
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!k) return NULL;
  if (priv) {
    BIGNUM *d = BN_bin2bn(priv, 32, NULL);
    int ok = d && EC_KEY_set_private_key(k, d);
    BN_free(d);
    if (!ok) { EC_KEY_free(k); return NULL; }
  }
  if (x) {
    BIGNUM *bx = BN_bin2bn(x, 32, NULL), *by = BN_bin2bn(y, 32, NULL);
    int ok = bx && by && EC_KEY_set_public_key_affine_coordinates(k, bx, by);
    BN_free(bx); BN_free(by);
    if (!ok) { EC_KEY_free(k); return NULL; }
  }
  return k;
}
static int pub_out(EC_KEY *k, uint8_t x[32], uint8_t y[32]) {
  BIGNUM *bx = BN_new(), *by = BN_new();
  const EC_POINT *p = EC_KEY_get0_public_key(k);
  int ok = EC_POINT_get_affine_coordinates(EC_KEY_get0_group(k), p, bx, by, NULL) &&
           BN_bn2binpad(bx, x, 32) == 32 && BN_bn2binpad(by, y, 32) == 32;
  BN_free(bx); BN_free(by);
  return ok ? 0 : RELAY_L_CRYPTO;
}
int relay_p256_keygen(uint8_t priv[32], uint8_t x[32], uint8_t y[32]) {
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!k || !EC_KEY_generate_key(k)) { EC_KEY_free(k); return RELAY_L_CRYPTO; }
  int r = BN_bn2binpad(EC_KEY_get0_private_key(k), priv, 32) == 32 ? pub_out(k, x, y) : RELAY_L_CRYPTO;
  EC_KEY_free(k); return r;
}
int relay_p256_pub_from_priv(const uint8_t priv[32], uint8_t x[32], uint8_t y[32]) {
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!k) return RELAY_L_CRYPTO;
  BIGNUM *d = BN_bin2bn(priv, 32, NULL);
  const EC_GROUP *g = EC_KEY_get0_group(k);
  EC_POINT *q = EC_POINT_new(g);
  int ok = d && q && EC_POINT_mul(g, q, d, NULL, NULL, NULL) && EC_KEY_set_public_key(k, q);
  int r = ok ? pub_out(k, x, y) : RELAY_L_CRYPTO;
  BN_free(d); EC_POINT_free(q); EC_KEY_free(k); return r;
}
bool relay_p256_pub_valid(const uint8_t x[32], const uint8_t y[32]) {
  EC_KEY *k = mk(NULL, x, y); /* set_public_key_affine_coordinates checks on-curve + range */
  if (!k) return false;
  bool ok = EC_KEY_check_key(k) == 1; EC_KEY_free(k); return ok;
}
int relay_ecdsa_sign_digest(const uint8_t priv[32], const uint8_t digest[32], uint8_t sig[64]) {
  EC_KEY *k = mk(priv, NULL, NULL);
  if (!k) return RELAY_L_CRYPTO;
  ECDSA_SIG *s = ECDSA_do_sign(digest, 32, k);
  int r = RELAY_L_CRYPTO;
  if (s) {
    const BIGNUM *br, *bs; ECDSA_SIG_get0(s, &br, &bs);
    if (BN_bn2binpad(br, sig, 32) == 32 && BN_bn2binpad(bs, sig + 32, 32) == 32) r = 0;
    ECDSA_SIG_free(s);
  }
  EC_KEY_free(k); return r;
}
bool relay_ecdsa_verify_digest(const uint8_t x[32], const uint8_t y[32], const uint8_t digest[32], const uint8_t sig[64]) {
  EC_KEY *k = mk(NULL, x, y);
  if (!k) return false;
  ECDSA_SIG *s = ECDSA_SIG_new();
  BIGNUM *r = BN_bin2bn(sig, 32, NULL), *ss = BN_bin2bn(sig + 32, 32, NULL);
  bool ok = false;
  if (s && r && ss && ECDSA_SIG_set0(s, r, ss)) { ok = ECDSA_do_verify(digest, 32, s, k) == 1; r = ss = NULL; }
  BN_free(r); BN_free(ss); ECDSA_SIG_free(s); EC_KEY_free(k);
  return ok;
}
