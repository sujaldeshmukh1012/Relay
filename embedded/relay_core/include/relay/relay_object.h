/* COSE_Key / device ID, COSE_Sign1, transfer record, immutable-object envelope, payload schemas. */
#ifndef RELAY_OBJECT_H
#define RELAY_OBJECT_H
#include "relay_types.h"
#include "relay_cbor.h"

/* ---- COSE_Key {1:2,-1:1,-2:x,-3:y} and device id ---- */
size_t relay_cose_key_encode(const uint8_t x[32], const uint8_t y[32], uint8_t *out, size_t cap);
void   relay_device_id_from_key(const uint8_t x[32], const uint8_t y[32], uint8_t id[32]);
/* parse exact shape + curve validation. returns 0 or 1201/1101 */
int    relay_cose_key_parse(relay_cur c, uint8_t x[32], uint8_t y[32]);

/* ---- low-S / range policy ---- */
bool relay_sig_scalars_ok(const uint8_t sig[64]);  /* r,s in 1..n-1 and s <= n/2 */
void relay_sig_normalize_low_s(uint8_t sig[64]);

/* ---- COSE_Sign1 ---- */
typedef struct {
  const uint8_t *prot; size_t prot_n;
  const uint8_t *payload; size_t payload_n;
  const uint8_t *sig;                 /* 64 bytes */
  uint8_t kid[32]; bool tagged;
} relay_cose;
int relay_cose_parse(const uint8_t *b, size_t n, relay_cose *out);   /* canonical + exact protected header */
int relay_cose_verify(const relay_cose *c, const uint8_t x[32], const uint8_t y[32]); /* 0 or 1101 */
int relay_cose_sign(const uint8_t priv[32], const uint8_t dev_id[32], const uint8_t *payload, size_t pn,
                    uint8_t *out, size_t cap, size_t *outn);          /* untagged, low-S */
/* outer transfer record {0:object_id,1:cose_sign1} */
int relay_record_encode(const uint8_t oid[32], const uint8_t *cose, size_t cn, uint8_t *out, size_t cap, size_t *outn);
int relay_record_split(const uint8_t *rec, size_t n, uint8_t oid[32], const uint8_t **cose, size_t *cn);

/* ---- envelope (PROTOCOL_CONSTANTS s5) ---- */
typedef struct {
  uint16_t type; uint8_t ws[32]; uint8_t origin[32]; uint64_t seq;
  relay_cur payload;                    /* cursor at payload map */
  size_t aud_n; relay_cur aud;          /* aud_n==0: absent; cursor at first bstr32 */
  bool has_nb, has_exp; relay_epoch nb, exp;
} relay_env;
int relay_env_parse(const uint8_t *obj, size_t n, relay_env *e);  /* syntax+envelope schema (no payload schema) */
typedef struct {
  uint16_t type; const uint8_t *ws, *origin; uint64_t seq;
  const uint8_t *aud; size_t aud_n;                                  /* aud_n*32 bytes */
  const relay_epoch *nb, *exp; const uint8_t *payload; size_t payload_n;
} relay_envspec;
int relay_env_build(const relay_envspec *s, uint8_t *out, size_t cap, size_t *n);
void relay_w_epoch(relay_w *w, const relay_epoch *e);
bool relay_epoch_read(relay_cur *c, relay_epoch *e);
/* payload schema for message type; 0, 1002 (unknown type / unknown mandatory key) or 1201 */
int relay_payload_check(uint16_t type, relay_cur payload);
bool relay_type_is_mip1(uint16_t type);
bool relay_type_is_control(uint16_t type);   /* 1..10 */

/* ---- full pipeline for one signed record (steps up to and including signature + payload schema) ---- */
typedef bool (*relay_keyfn)(void *u, const uint8_t id[32], uint8_t x[32], uint8_t y[32]);
typedef struct {
  relay_env env; relay_cose cose; uint8_t oid[32]; uint8_t x[32], y[32];
  const uint8_t *obj; size_t obj_n;       /* immutable object bytes (inside the record buffer) */
  const uint8_t *cose_b; size_t cose_n;
} relay_signed;
int relay_signed_ingest(const uint8_t *rec, size_t n, size_t max_len, relay_keyfn kf, void *ku, relay_signed *out);

/* epoch/uint helpers used by schemas */
bool relay_expr_syntax_ok(relay_cur c, int *err);  /* provided by relay_prosp.c */
#endif
