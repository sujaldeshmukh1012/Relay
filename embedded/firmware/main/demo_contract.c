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
void demo_contract_evaluate_all(relay_node *n) {
  uint32_t fp = input_fingerprint(n); if (fp == s_last_fp) return;       /* nothing that affects a verdict changed */
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&n->store, list, RELAY_STORE_MAX_OBJECTS);
  uint8_t ids[RELAY_STORE_MAX_OBJECTS][32]; size_t nc = 0;
  for (size_t i = 0; i < k; i++) if (list[i]->type == RELAY_MT_MISSION_CONTRACT) memcpy(ids[nc++], list[i]->oid, 32);   /* copy: evaluation adds objects */
  { size_t ev = 0, big = 0, cov = 0, inv = 0, maxsz = 0;
    for (size_t i = 0; i < k; i++) {
      uint16_t t = list[i]->type; if (t == RELAY_MT_EVIDENCE_ATOM) { ev++; if (list[i]->size > RELAY_NODE_EVAL_OBJ_BYTES) big++; if (list[i]->size > maxsz) maxsz = list[i]->size; }
      else if (t == RELAY_MT_COVERAGE_ATTESTATION) cov++; else if (t == RELAY_MT_INVALIDATION) inv++;
    }
    ESP_LOGI(TAG, "inputs: %u contracts, %u evidence (%u larger than the %u B evaluator cap, max %u B), %u coverage, %u invalidation, %u objects total",
             (unsigned)nc, (unsigned)ev, (unsigned)big, (unsigned)RELAY_NODE_EVAL_OBJ_BYTES, (unsigned)maxsz, (unsigned)cov, (unsigned)inv, (unsigned)k); }
  relay_epoch e = { RELAY_EPOCH_WORKSPACE, n->trust.workspace_epoch, 0 };
  for (size_t i = 0; i < nc; i++) {
    vTaskDelay(pdMS_TO_TICKS(20));          /* let the idle task and the BLE tasks run between 2 s evaluations */
    relay_eval_out out; int rc = relay_node_evaluate_contract_ex(n, ids[i], &e, RELAY_TC_UNTRUSTED, &out, PERSIST_RESULTS);
    if (rc == 0) relay_status_set_verdict(ids[i], out.state);
    if (rc == 0) ESP_LOGI(TAG, "contract %02x%02x%02x%02x -> %s", ids[i][0], ids[i][1], ids[i][2], ids[i][3], relay_state_name(out.state));
    else ESP_LOGW(TAG, "contract evaluation rc=%d (%s)", rc, relay_err_name(rc));
  }
  s_last_fp = input_fingerprint(n);
}
