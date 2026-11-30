/* mbedTLS backend for ESP-IDF (mbedTLS 3.x API as shipped with ESP-IDF 5.x).
 * STATUS: UNBUILT / UNTESTED -- ESP-IDF was not available when this was written.
 * Uses mbedtls_ecdsa_* directly on a pre-hashed digest, so no second hash occurs.
 * Deliberately avoids PSA so that private-key bytes can be persisted by the caller. */
#include "relay/relay_crypto.h"
#include "mbedtls/sha256.h"
#include "mbedtls/md.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/bignum.h"
#include "esp_random.h"
#include <string.h>
_Static_assert(sizeof(mbedtls_sha256_context) <= sizeof(relay_sha256_ctx), "ctx size");

void relay_sha256_init(relay_sha256_ctx *c) { mbedtls_sha256_init((void *)c); mbedtls_sha256_starts((void *)c, 0); }
void relay_sha256_update(relay_sha256_ctx *c, const void *p, size_t n) { mbedtls_sha256_update((void *)c, p, n); }
void relay_sha256_final(relay_sha256_ctx *c, uint8_t out[32]) { mbedtls_sha256_finish((void *)c, out); mbedtls_sha256_free((void *)c); }
void relay_sha256(const void *p, size_t n, uint8_t out[32]) { mbedtls_sha256(p, n, out, 0); }
void relay_hmac_sha256(const uint8_t *k, size_t kl, const uint8_t *m, size_t ml, uint8_t out[32]) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), k, kl, m, ml, out);
}
/* esp_fill_random is a true RNG only once RF/entropy source is active; caller guarantees (see node init). */
int relay_random(uint8_t *out, size_t n) { esp_fill_random(out, n); return 0; }
static int rng_cb(void *ctx, unsigned char *b, size_t n) { (void)ctx; esp_fill_random(b, n); return 0; }

int relay_p256_pub_from_priv(const uint8_t priv[32], uint8_t x[32], uint8_t y[32]) {
  mbedtls_ecp_group g; mbedtls_mpi d; mbedtls_ecp_point q; int r = RELAY_L_CRYPTO;
  mbedtls_ecp_group_init(&g); mbedtls_mpi_init(&d); mbedtls_ecp_point_init(&q);
  if (mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1) == 0 && mbedtls_mpi_read_binary(&d, priv, 32) == 0 &&
      mbedtls_ecp_mul(&g, &q, &d, &g.G, rng_cb, NULL) == 0 &&
      mbedtls_mpi_write_binary(&q.MBEDTLS_PRIVATE(X), x, 32) == 0 &&
      mbedtls_mpi_write_binary(&q.MBEDTLS_PRIVATE(Y), y, 32) == 0) r = 0;
  mbedtls_ecp_group_free(&g); mbedtls_mpi_free(&d); mbedtls_ecp_point_free(&q);
  return r;
}
int relay_p256_keygen(uint8_t priv[32], uint8_t x[32], uint8_t y[32]) {
  mbedtls_ecp_group g; mbedtls_mpi d; mbedtls_ecp_point q; int r = RELAY_L_CRYPTO;
  mbedtls_ecp_group_init(&g); mbedtls_mpi_init(&d); mbedtls_ecp_point_init(&q);
  if (mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
      mbedtls_ecp_gen_keypair(&g, &d, &q, rng_cb, NULL) == 0 &&
      mbedtls_mpi_write_binary(&d, priv, 32) == 0 &&
      mbedtls_mpi_write_binary(&q.MBEDTLS_PRIVATE(X), x, 32) == 0 &&
      mbedtls_mpi_write_binary(&q.MBEDTLS_PRIVATE(Y), y, 32) == 0) r = 0;
  mbedtls_ecp_group_free(&g); mbedtls_mpi_free(&d); mbedtls_ecp_point_free(&q);
  return r;
}
bool relay_p256_pub_valid(const uint8_t x[32], const uint8_t y[32]) {
  mbedtls_ecp_group g; mbedtls_ecp_point q; bool ok = false;
  mbedtls_ecp_group_init(&g); mbedtls_ecp_point_init(&q);
  if (mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
      mbedtls_mpi_read_binary(&q.MBEDTLS_PRIVATE(X), x, 32) == 0 &&
      mbedtls_mpi_read_binary(&q.MBEDTLS_PRIVATE(Y), y, 32) == 0 &&
      mbedtls_mpi_lset(&q.MBEDTLS_PRIVATE(Z), 1) == 0 &&
      mbedtls_ecp_check_pubkey(&g, &q) == 0) ok = true; /* checks range + on-curve + not infinity */
  mbedtls_ecp_group_free(&g); mbedtls_ecp_point_free(&q);
  return ok;
}
int relay_ecdsa_sign_digest(const uint8_t priv[32], const uint8_t digest[32], uint8_t sig[64]) {
  mbedtls_ecp_group g; mbedtls_mpi d, r, s; int rc = RELAY_L_CRYPTO;
  mbedtls_ecp_group_init(&g); mbedtls_mpi_init(&d); mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
  if (mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1) == 0 && mbedtls_mpi_read_binary(&d, priv, 32) == 0 &&
      mbedtls_ecdsa_sign(&g, &r, &s, &d, digest, 32, rng_cb, NULL) == 0 &&
      mbedtls_mpi_write_binary(&r, sig, 32) == 0 && mbedtls_mpi_write_binary(&s, sig + 32, 32) == 0) rc = 0;
  mbedtls_ecp_group_free(&g); mbedtls_mpi_free(&d); mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
  return rc;
}
bool relay_ecdsa_verify_digest(const uint8_t x[32], const uint8_t y[32], const uint8_t digest[32], const uint8_t sig[64]) {
  mbedtls_ecp_group g; mbedtls_ecp_point q; mbedtls_mpi r, s; bool ok = false;
  mbedtls_ecp_group_init(&g); mbedtls_ecp_point_init(&q); mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
  if (mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
      mbedtls_mpi_read_binary(&q.MBEDTLS_PRIVATE(X), x, 32) == 0 && mbedtls_mpi_read_binary(&q.MBEDTLS_PRIVATE(Y), y, 32) == 0 &&
      mbedtls_mpi_lset(&q.MBEDTLS_PRIVATE(Z), 1) == 0 && mbedtls_ecp_check_pubkey(&g, &q) == 0 &&
      mbedtls_mpi_read_binary(&r, sig, 32) == 0 && mbedtls_mpi_read_binary(&s, sig + 32, 32) == 0 &&
      mbedtls_ecdsa_verify(&g, digest, 32, &q, &r, &s) == 0) ok = true;
  mbedtls_ecp_group_free(&g); mbedtls_ecp_point_free(&q); mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
  return ok;
}
