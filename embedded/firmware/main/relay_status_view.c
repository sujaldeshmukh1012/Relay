/* UI status snapshot. Holds the last real runtime values; no LVGL dependency, so protocol operation never depends on a display. */
#include "relay_esp.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include <string.h>

static relay_status_t s_last;
static struct { uint8_t id4[4]; uint8_t state; bool used; } s_verdict[RELAY_UI_MAX_CONTRACTS];
static struct { bool has_peer; uint8_t peer8[8]; bool rssi_ok; int8_t rssi; uint16_t att; } s_link;
static uint32_t s_prev_stored, s_last_stored_s;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

void relay_status_set_verdict(const uint8_t oid[32], uint8_t state) {
  portENTER_CRITICAL(&s_mux);
  int slot = -1;
  for (int i = 0; i < RELAY_UI_MAX_CONTRACTS; i++) {
    if (s_verdict[i].used && !memcmp(s_verdict[i].id4, oid, 4)) { slot = i; break; }
    if (!s_verdict[i].used && slot < 0) slot = i;
  }
  if (slot >= 0) { memcpy(s_verdict[slot].id4, oid, 4); s_verdict[slot].state = state; s_verdict[slot].used = true; }
  portEXIT_CRITICAL(&s_mux);
}

void relay_status_set_link(bool has_peer, const uint8_t peer_id[32], bool rssi_ok, int rssi, uint16_t att) {
  portENTER_CRITICAL(&s_mux);
  s_link.has_peer = has_peer; if (has_peer && peer_id) memcpy(s_link.peer8, peer_id, 8); else if (!has_peer) memset(s_link.peer8, 0, 8);
  s_link.rssi_ok = rssi_ok; s_link.rssi = (int8_t)rssi; s_link.att = att;
  portEXIT_CRITICAL(&s_mux);
}

void relay_status_publish(relay_node *n, uint8_t session_state, bool connected, bool advertising, uint32_t stored, uint32_t rejected) {
  relay_status_t st; memset(&st, 0, sizeof st);
  st.health = n->health; st.session_state = session_state; st.connected = connected; st.advertising = advertising;
  st.provisioned = n->trust.provisioned; st.stored = stored; st.rejected = rejected; st.objects = (uint32_t)n->store.nidx;
  memcpy(st.device_id8, n->id.id, 8); memcpy(st.ws8, n->trust.ws, 8); memcpy(st.auth8, n->trust.auth_id, 8);
  st.policy_epoch = n->trust.policy_epoch;
  for (int i = 0; i < RELAY_MAX_MEMBERS; i++) {
    if (!n->trust.mem[i].used) continue;
    st.n_members++;
    if (st.n_members <= RELAY_UI_MAX_MEMBERS) { memcpy(st.members[st.n_members - 1].id4, n->trust.mem[i].id, 4); st.members[st.n_members - 1].roles = n->trust.mem[i].roles; }
  }
  if (st.n_members > RELAY_UI_MAX_MEMBERS) st.n_members = st.n_members;   /* count stays true; list is capped */
  st.log_used = n->store.wp; st.log_cap = n->store.dev.capacity;
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&n->store, list, RELAY_STORE_MAX_OBJECTS);
  for (size_t i = 0; i < k; i++) {
    switch (list[i]->type) {
      case RELAY_MT_MISSION_CONTRACT:
        st.n_contract++;
        if (st.n_contracts < RELAY_UI_MAX_CONTRACTS) { memcpy(st.contracts[st.n_contracts].id4, list[i]->oid, 4); st.contracts[st.n_contracts].state = -1; st.n_contracts++; }
        break;
      case RELAY_MT_EVIDENCE_ATOM: st.n_evidence++; break;
      case RELAY_MT_COVERAGE_ATTESTATION: st.n_coverage++; break;
      case RELAY_MT_INVALIDATION: st.n_invalidation++; break;
      default: st.n_other++; break;
    }
  }
  uint32_t up = (uint32_t)(esp_timer_get_time() / 1000000);
  portENTER_CRITICAL(&s_mux);
  if (st.stored > s_prev_stored) s_last_stored_s = up ? up : 1;
  if (st.stored < s_prev_stored) { /* new session: counters restarted; keep last_stored_s */ }
  s_prev_stored = st.stored;
  st.last_stored_s = s_last_stored_s;
  st.has_peer = s_link.has_peer && connected; memcpy(st.peer8, s_link.peer8, 8); st.rssi_ok = s_link.rssi_ok && connected; st.rssi = s_link.rssi; st.att = s_link.att;
  s_last = st;
  portEXIT_CRITICAL(&s_mux);
}

void relay_status_get(relay_status_t *out) {
  portENTER_CRITICAL(&s_mux);
  *out = s_last;
  for (int c = 0; c < out->n_contracts; c++)
    for (int i = 0; i < RELAY_UI_MAX_CONTRACTS; i++)
      if (s_verdict[i].used && !memcmp(s_verdict[i].id4, out->contracts[c].id4, 4)) out->contracts[c].state = (int8_t)s_verdict[i].state;
  portEXIT_CRITICAL(&s_mux);
}

void relay_status_view_start(void) { relay_display_start(); }
