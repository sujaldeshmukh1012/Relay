/* Demo-contract evaluation hook. STATUS: UNBUILT / UNTESTED on target (the same library path is exercised on the host in
 * host_tests/src/t_sim.c t_evaluation, labelled "simulated transport").
 * Evaluates every stored MISSION_CONTRACT with the pure PROSP evaluator and persists a signed VERIFICATION_RESULT.
 * No wall clock: evaluation epoch is the WORKSPACE_EPOCH known to this device; time confidence UNTRUSTED. */
#include "relay_esp.h"
#include "esp_log.h"

static const char *TAG = "relay_demo";
void demo_contract_evaluate_all(relay_node *n) {
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&n->store, list, RELAY_STORE_MAX_OBJECTS);
  uint8_t ids[RELAY_STORE_MAX_OBJECTS][32]; size_t nc = 0;
  for (size_t i = 0; i < k; i++) if (list[i]->type == RELAY_MT_MISSION_CONTRACT) memcpy(ids[nc++], list[i]->oid, 32);   /* copy: evaluation adds objects */
  relay_epoch e = { RELAY_EPOCH_WORKSPACE, n->trust.workspace_epoch, 0 };
  for (size_t i = 0; i < nc; i++) {
    relay_eval_out out; int rc = relay_node_evaluate_contract(n, ids[i], &e, RELAY_TC_UNTRUSTED, &out);
    if (rc == 0) relay_status_set_verdict(ids[i], out.state);
    if (rc == 0) ESP_LOGI(TAG, "contract %02x%02x%02x%02x -> %s", ids[i][0], ids[i][1], ids[i][2], ids[i][3], relay_state_name(out.state));
    else ESP_LOGW(TAG, "contract evaluation rc=%d (%s)", rc, relay_err_name(rc));
  }
}
