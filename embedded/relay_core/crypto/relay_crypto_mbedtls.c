/* PSA Crypto backend for ESP-IDF 6 / mbedTLS 4.
 * PSA represents P-256 public keys as 0x04 || X || Y and ECDSA signatures
 * as the protocol-required fixed-width r || s bytes. */
#include "relay/relay_crypto.h"
#include "psa/crypto.h"
#include "esp_random.h"
#include <string.h>

_Static_assert(sizeof(psa_hash_operation_t) <= sizeof(relay_sha256_ctx), "ctx size");

static void crypto_init(void) { (void)psa_crypto_init(); }

void relay_sha256_init(relay_sha256_ctx *c) {
  crypto_init();
  psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
  memcpy(c, &op, sizeof op);
  (void)psa_hash_setup((psa_hash_operation_t *)(void *)c, PSA_ALG_SHA_256);
}
void relay_sha256_update(relay_sha256_ctx *c, const void *p, size_t n) {
  (void)psa_hash_update((psa_hash_operation_t *)(void *)c, p, n);
}
void relay_sha256_final(relay_sha256_ctx *c, uint8_t out[32]) {
  size_t n = 0;
  (void)psa_hash_finish((psa_hash_operation_t *)(void *)c, out, 32, &n);
}
void relay_sha256(const void *p, size_t n, uint8_t out[32]) {
  size_t out_n = 0;
  crypto_init();
  (void)psa_hash_compute(PSA_ALG_SHA_256, p, n, out, 32, &out_n);
}
void relay_hmac_sha256(const uint8_t *k, size_t kl, const uint8_t *m, size_t ml, uint8_t out[32]) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  size_t out_n = 0;
  crypto_init();
  psa_set_key_type(&a, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&a, kl * 8);
  psa_set_key_usage_flags(&a, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&a, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  if (psa_import_key(&a, k, kl, &key) == PSA_SUCCESS) {
    (void)psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), m, ml, out, 32, &out_n);
    (void)psa_destroy_key(key);
  }
  psa_reset_key_attributes(&a);
}

int relay_random(uint8_t *out, size_t n) {
  esp_fill_random(out, n);
  return 0;
}

static void key_attrs(psa_key_attributes_t *a, psa_key_type_t type, psa_key_usage_t usage) {
  psa_set_key_type(a, type);
  psa_set_key_bits(a, 256);
  psa_set_key_usage_flags(a, usage);
  psa_set_key_algorithm(a, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
}
static int export_public(psa_key_id_t key, uint8_t x[32], uint8_t y[32]) {
  uint8_t sec1[65];
  size_t n = 0;
  if (psa_export_public_key(key, sec1, sizeof sec1, &n) != PSA_SUCCESS ||
      n != 65 || sec1[0] != 4) return RELAY_L_CRYPTO;
  memcpy(x, sec1 + 1, 32);
  memcpy(y, sec1 + 33, 32);
  return 0;
}

int relay_p256_pub_from_priv(const uint8_t priv[32], uint8_t x[32], uint8_t y[32]) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  int rc = RELAY_L_CRYPTO;
  crypto_init();
  key_attrs(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_SIGN_HASH);
  if (psa_import_key(&a, priv, 32, &key) == PSA_SUCCESS) {
    rc = export_public(key, x, y);
    (void)psa_destroy_key(key);
  }
  psa_reset_key_attributes(&a);
  return rc;
}
int relay_p256_keygen(uint8_t priv[32], uint8_t x[32], uint8_t y[32]) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  size_t n = 0;
  int rc = RELAY_L_CRYPTO;
  crypto_init();
  key_attrs(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
            PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
  if (psa_generate_key(&a, &key) == PSA_SUCCESS &&
      psa_export_key(key, priv, 32, &n) == PSA_SUCCESS && n == 32 &&
      export_public(key, x, y) == 0) rc = 0;
  if (key) (void)psa_destroy_key(key);
  psa_reset_key_attributes(&a);
  return rc;
}
bool relay_p256_pub_valid(const uint8_t x[32], const uint8_t y[32]) {
  uint8_t sec1[65] = {4};
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  crypto_init();
  memcpy(sec1 + 1, x, 32);
  memcpy(sec1 + 33, y, 32);
  key_attrs(&a, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_VERIFY_HASH);
  bool ok = psa_import_key(&a, sec1, sizeof sec1, &key) == PSA_SUCCESS;
  if (key) (void)psa_destroy_key(key);
  psa_reset_key_attributes(&a);
  return ok;
}
int relay_ecdsa_sign_digest(const uint8_t priv[32], const uint8_t digest[32], uint8_t sig[64]) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  size_t n = 0;
  int rc = RELAY_L_CRYPTO;
  crypto_init();
  key_attrs(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_SIGN_HASH);
  if (psa_import_key(&a, priv, 32, &key) == PSA_SUCCESS &&
      psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, 32,
                    sig, 64, &n) == PSA_SUCCESS && n == 64) rc = 0;
  if (key) (void)psa_destroy_key(key);
  psa_reset_key_attributes(&a);
  return rc;
}
bool relay_ecdsa_verify_digest(const uint8_t x[32], const uint8_t y[32],
                               const uint8_t digest[32], const uint8_t sig[64]) {
  uint8_t sec1[65] = {4};
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  crypto_init();
  memcpy(sec1 + 1, x, 32);
  memcpy(sec1 + 33, y, 32);
  key_attrs(&a, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_VERIFY_HASH);
  bool ok = psa_import_key(&a, sec1, sizeof sec1, &key) == PSA_SUCCESS &&
            psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                            digest, 32, sig, 64) == PSA_SUCCESS;
  if (key) (void)psa_destroy_key(key);
  psa_reset_key_attributes(&a);
  return ok;
}
