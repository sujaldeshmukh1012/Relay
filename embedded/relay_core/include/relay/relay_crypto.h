/* Thin crypto interface. Backends: crypto/relay_crypto_mbedtls.c (ESP-IDF; UNBUILT),
 * crypto/relay_crypto_openssl.c (host tests). Everything else (low-S, range checks,
 * COSE) is portable code in relay_cose.c. */
#ifndef RELAY_CRYPTO_H
#define RELAY_CRYPTO_H
#include "relay_types.h"

typedef struct { uint64_t opaque[40]; } relay_sha256_ctx; /* >= backend ctx size (asserted in backend) */
void relay_sha256_init(relay_sha256_ctx *c);
void relay_sha256_update(relay_sha256_ctx *c, const void *p, size_t n);
void relay_sha256_final(relay_sha256_ctx *c, uint8_t out[32]);
void relay_sha256(const void *p, size_t n, uint8_t out[32]);
void relay_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]);

/* CSPRNG. Returns 0 or RELAY_L_CRYPTO. On ESP32 the caller must ensure entropy readiness (BLE/Wi-Fi
 * radio enabled or bootloader_random_enable()) before the first call. */
int relay_random(uint8_t *out, size_t n);

/* P-256 */
int  relay_p256_keygen(uint8_t priv[32], uint8_t x[32], uint8_t y[32]);
int  relay_p256_pub_from_priv(const uint8_t priv[32], uint8_t x[32], uint8_t y[32]);
bool relay_p256_pub_valid(const uint8_t x[32], const uint8_t y[32]); /* on curve, not infinity, in range */
/* Raw ECDSA over an ALREADY COMPUTED 32-byte digest (no second hash). sig = r||s big-endian. */
int  relay_ecdsa_sign_digest(const uint8_t priv[32], const uint8_t digest[32], uint8_t sig[64]);
bool relay_ecdsa_verify_digest(const uint8_t x[32], const uint8_t y[32], const uint8_t digest[32], const uint8_t sig[64]);
#endif
