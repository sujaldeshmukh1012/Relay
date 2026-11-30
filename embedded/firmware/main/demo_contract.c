/* Demo-contract evaluation hook. STATUS: UNBUILT / UNTESTED on target (the same library path is exercised on the host in
 * host_tests/src/t_sim.c t_evaluation, labelled "simulated transport").
 * Evaluates every stored MISSION_CONTRACT with the pure PROSP evaluator and persists a signed VERIFICATION_RESULT.
 * No wall clock: evaluation epoch is the WORKSPACE_EPOCH known to this device; time confidence UNTRUSTED. */
#include "relay_esp.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "relay_demo";
#if CONFIG_RELAY_PERSIST_RESULTS
#define PERSIST_RESULTS true
#else
#define PERSIST_RESULTS false
#endif
/* FNV-1a over the ids of every object that can change a verdict; evaluation is skipped when it is unchanged. */
static uint32_t s_last_fp;
static uint32_t input_fingerprint(relay_node *n) {
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&n->store, list, RELAY_STORE_MAX_OBJECTS); uint32_t h = 2166136261u;
  for (size_t i = 0; i < k; i++) {
    uint16_t t = list[i]->type;
    if (t != RELAY_MT_MISSION_CONTRACT && t != RELAY_MT_EVIDENCE_ATOM && t != RELAY_MT_COVERAGE_ATTESTATION && t != RELAY_MT_INVALIDATION) continue;
    for (int b = 0; b < 32; b++) { h ^= list[i]->oid[b]; h *= 16777619u; }
  }
  return h | 1u;
}
/* Incremental evaluation: begin() snapshots the contract list, step() evaluates ONE contract (~1-2 s) so BLE work can interleave. */
static uint8_t s_ids[RELAY_STORE_MAX_OBJECTS][32]; static size_t s_nids, s_idx; static uint32_t s_fp_pending;
bool demo_contract_begin(relay_node *n) {
  uint32_t fp = input_fingerprint(n); if (fp == s_last_fp) return false;       /* nothing that affects a verdict changed */
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&n->store, list, RELAY_STORE_MAX_OBJECTS);
  s_nids = 0; s_idx = 0; s_fp_pending = fp;
  for (size_t i = 0; i < k; i++) if (list[i]->type == RELAY_MT_MISSION_CONTRACT) memcpy(s_ids[s_nids++], list[i]->oid, 32);
  { size_t ev = 0, big = 0, cov = 0, inv = 0, maxsz = 0;
    for (size_t i = 0; i < k; i++) {
      uint16_t t = list[i]->type; if (t == RELAY_MT_EVIDENCE_ATOM) { ev++; if (list[i]->size > RELAY_NODE_EVAL_OBJ_BYTES) big++; if (list[i]->size > maxsz) maxsz = list[i]->size; }
      else if (t == RELAY_MT_COVERAGE_ATTESTATION) cov++; else if (t == RELAY_MT_INVALIDATION) inv++;
    }
    ESP_LOGI(TAG, "inputs: %u contracts, %u evidence (%u larger than the %u B evaluator cap, max %u B), %u coverage, %u invalidation, %u objects total",
             (unsigned)s_nids, (unsigned)ev, (unsigned)big, (unsigned)RELAY_NODE_EVAL_OBJ_BYTES, (unsigned)maxsz, (unsigned)cov, (unsigned)inv, (unsigned)k); }
  return s_nids > 0;
}
bool demo_contract_step(relay_node *n) {
  if (s_idx >= s_nids) return false;
  relay_epoch e = { RELAY_EPOCH_WORKSPACE, n->trust.workspace_epoch, 0 };
  const uint8_t *id = s_ids[s_idx++];
  relay_eval_out out; int rc = relay_node_evaluate_contract_ex(n, id, &e, RELAY_TC_UNTRUSTED, &out, PERSIST_RESULTS);
  if (rc == 0) { relay_status_set_verdict(id, out.state); ESP_LOGI(TAG, "contract %02x%02x%02x%02x -> %s", id[0], id[1], id[2], id[3], relay_state_name(out.state)); }
  else ESP_LOGW(TAG, "contract evaluation rc=%d (%s)", rc, relay_err_name(rc));
  if (s_idx >= s_nids) { s_last_fp = s_fp_pending; return false; }
  return true;
}
