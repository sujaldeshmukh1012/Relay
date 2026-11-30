/* Node: persistent identity, pinned workspace trust, member keyring, durable-object acceptance, local object creation. */
#ifndef RELAY_NODE_H
#define RELAY_NODE_H
#include "relay_types.h"
#include "relay_storage.h"
#include "relay_object.h"
#include "relay_caps.h"
#include "relay_prosp.h"

#define RELAY_CRED_MAX 1024      /* own credential kept in RAM/KV (spec allows up to 2048: see ISSUES/limitations) */
#define RELAY_MAX_REVOKED 8
#define RELAY_NODE_EVAL_OBJS 32        /* evidence/coverage/invalidation records resident during one evaluation */
#define RELAY_NODE_EVAL_OBJ_BYTES 448  /* per-record bound for that working set (larger records are skipped, never truncated) */
typedef struct {
  uint8_t priv[32], x[32], y[32], id[32], disc_secret[32], boot_nonce[16];
} relay_identity;
typedef struct { uint8_t id[32], x[32], y[32]; uint32_t roles; uint64_t role_epoch; bool used; } relay_member_k;
typedef struct {
  bool provisioned; uint8_t ws[32]; uint8_t auth_x[32], auth_y[32], auth_id[32];
  uint64_t policy_epoch; uint64_t workspace_epoch;
  uint8_t cred[RELAY_CRED_MAX]; size_t cred_n; uint8_t cred_oid[32];
  relay_member_k mem[RELAY_MAX_MEMBERS]; uint8_t revoked[RELAY_MAX_REVOKED][32]; uint64_t revoked_pe[RELAY_MAX_REVOKED]; uint8_t nrevoked;
} relay_trust;
typedef struct {
  relay_store store; relay_identity id; relay_trust trust; relay_caps caps;
  uint64_t next_seq;               /* durable-object sequence; high-water persisted BEFORE use */
  uint64_t seq_persisted;
  bool entropy_ready; uint8_t health;   /* infrastructure state (registry/states.csv) */
} relay_node;
enum { RELAY_IS_INITIALIZING = 0, RELAY_IS_READY = 1, RELAY_IS_FAULTED = 10, RELAY_IS_STORAGE_CONSTRAINED = 8 };

/* Automatic initialisation: open store (recovery) -> load identity or generate with CSPRNG (caller must have
 * established entropy readiness: sets node->entropy_ready) -> persist atomically -> load trust -> manifest.
 * Returns 0 or error; health reflects READY/FAULTED. Never emits an ACK. */
int relay_node_init(relay_node *n, const relay_logdev *dev, bool entropy_ready, uint64_t manifest_epoch);
/* Provision pinned authority + own ENROLL credential (factory/serial/NVS path; validated before persisting).
 * `workspace_epoch` is IGNORED since v1.0.1: the current WORKSPACE_EPOCH is the highest policy_epoch among held authority-signed updates. */
int relay_node_provision(relay_node *n, const uint8_t ws[32], const uint8_t auth_cose_key[], size_t auth_key_n,
                         const uint8_t *credential_record, size_t cred_n, uint64_t policy_epoch, uint64_t workspace_epoch);
bool relay_node_keylookup(void *node, const uint8_t id[32], uint8_t x[32], uint8_t y[32]);
uint32_t relay_node_roles(const relay_node *n, const uint8_t id[32]);
int relay_trust_add_member(relay_node *n, const uint8_t id[32], const uint8_t x[32], const uint8_t y[32], uint32_t roles);
/* validate membership credential (COSE_Sign1 WORKSPACE_UPDATE) for subject; outputs roles. 0 or error code (1104/1103/...) */
int relay_node_check_credential(relay_node *n, const uint8_t *cred, size_t cn, const uint8_t subject[32], const uint8_t ws[32],
                                uint64_t policy_epoch, uint32_t *roles, uint8_t cred_oid[32]);
/* create+sign+store a durable object originated by this device (payload = prebuilt canonical payload map). */
int relay_node_make_object(relay_node *n, uint16_t type, const uint8_t *payload, size_t pn, const relay_epoch *expires, uint8_t oid[32], uint8_t *rec_out, size_t cap, size_t *rec_n);
/* same, addressed to aud_n devices (aud: aud_n*32 bytes; aud_n==0: everyone) */
int relay_node_make_object_aud(relay_node *n, uint16_t type, const uint8_t *payload, size_t pn, const relay_epoch *expires, const uint8_t *aud, size_t aud_n, uint8_t oid[32], uint8_t *rec_out, size_t cap, size_t *rec_n);
/* accept an inbound durable record: full pipeline through commit. On success *ack_ok = true only AFTER commit. */
int relay_node_accept(relay_node *n, const uint8_t *rec, size_t rn, const uint8_t expect_oid[32], uint8_t oid_out[32], bool *duplicate);
/* store a bare COSE_Sign1 (e.g. a membership credential) as a durable WORKSPACE_UPDATE object; idempotent */
int relay_node_store_cose(relay_node *n, const uint8_t *cose, size_t cn);
/* promote retained-incomplete objects whose origin key/update has since arrived */
int relay_node_revalidate(relay_node *n);
void relay_discovery_temp_id(const relay_identity *id, uint64_t monotonic_s, uint8_t out16[16]);
/* devices with contracts: evaluate every stored contract and persist a VERIFICATION_RESULT (demo hook support) */
typedef struct { uint8_t contract_id[32]; uint8_t state; uint8_t result_oid[32]; } relay_eval_out;
int relay_node_evaluate_contract(relay_node *n, const uint8_t contract_id[32], const relay_epoch *eval_epoch, uint8_t tc, relay_eval_out *out);
/* persist=false: evaluate only (no VERIFICATION_RESULT object is created or stored; out->result_oid is zero). Bounded stores must not accumulate results. */
int relay_node_evaluate_contract_ex(relay_node *n, const uint8_t contract_id[32], const relay_epoch *eval_epoch, uint8_t tc, relay_eval_out *out, bool persist);
#endif
