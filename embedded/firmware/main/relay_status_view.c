/* UI status snapshot. Holds the last real runtime values; no LVGL dependency, so protocol operation never depends on a display. */
#include "relay_esp.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include <string.h>

static relay_status_t s_last;
static struct { uint8_t id4[4]; uint8_t state; bool used; } s_verdict[RELAY_UI_MAX_CONTRACTS];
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

void relay_status_publish(relay_node *n, uint8_t session_state, bool connected, bool advertising, uint32_t stored) {
  relay_status_t st; memset(&st, 0, sizeof st);
  st.health = n->health; st.session_state = session_state; st.connected = connected; st.advertising = advertising;
  st.provisioned = n->trust.provisioned; st.stored = stored; st.objects = (uint32_t)n->store.nidx;
  memcpy(st.device_id8, n->id.id, 8);
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&n->store, list, RELAY_STORE_MAX_OBJECTS);
  for (size_t i = 0; i < k; i++) {
    if (list[i]->type != RELAY_MT_MISSION_CONTRACT || st.n_contracts >= RELAY_UI_MAX_CONTRACTS) continue;
    memcpy(st.contracts[st.n_contracts].id4, list[i]->oid, 4); st.contracts[st.n_contracts].state = -1; st.n_contracts++;
  }
  portENTER_CRITICAL(&s_mux); s_last = st; portEXIT_CRITICAL(&s_mux);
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
