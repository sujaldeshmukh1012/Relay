/* UI status snapshot. Holds the last real runtime values; no LVGL dependency, so protocol operation never depends on a display. */
#include "relay_esp.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include <string.h>

static relay_status_t s_last;
static uint8_t s_rec[RELAY_MAX_OBJECT_RECORD];
static relay_ui_msg s_tmp[RELAY_STORE_MAX_OBJECTS];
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
  st.provisioned = n->trust.provisioned; st.audio_ready = relay_audio_ready();
  st.stored = stored; st.rejected = rejected; st.objects = (uint32_t)n->store.nidx;
  memcpy(st.device_id8, n->id.id, 8); memcpy(st.ws8, n->trust.ws, 8); memcpy(st.auth8, n->trust.auth_id, 8);
  st.policy_epoch = n->trust.policy_epoch;
  for (int i = 0; i < RELAY_MAX_MEMBERS; i++) {
    if (!n->trust.mem[i].used) continue;
    st.n_members++;
    if (st.n_members <= RELAY_UI_MAX_MEMBERS) { memcpy(st.members[st.n_members - 1].id4, n->trust.mem[i].id, 4); st.members[st.n_members - 1].roles = n->trust.mem[i].roles; }
  }
  if (st.n_members > RELAY_UI_MAX_MEMBERS) st.n_members = st.n_members;   /* count stays true; list is capped */
  st.log_used = n->store.wp; st.log_cap = n->store.dev.capacity; st.compactions = n->store.compactions;
  st.compacted_from = n->store.last_compacted_from; st.compacted_to = n->store.last_compacted_to;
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
  /* RELAY Lite messages (type 768, body "RL1|kind|epoch|text"): parse only, no signature work (verified when accepted). */
  size_t nt = 0;
  for (size_t i = 0; i < k && nt < RELAY_STORE_MAX_OBJECTS; i++) {
    if (list[i]->type != RELAY_MT_MESSAGE) continue;
    size_t rn = 0; uint8_t rid[32]; const uint8_t *cb; size_t cn; relay_cose c; relay_env e;
    if (relay_store_read(&n->store, list[i]->oid, s_rec, sizeof s_rec, &rn) != 0 || relay_record_split(s_rec, rn, rid, &cb, &cn) != 0 ||
        relay_cose_parse(cb, cn, &c) != 0 || relay_env_parse(c.payload, c.payload_n, &e) != 0) continue;
    bool mine = !memcmp(e.origin, n->id.id, 32), direct = e.aud_n > 0;
    if (direct && !mine) {
      bool me = false; relay_cur a = e.aud;
      for (size_t q = 0; q < e.aud_n; q++) { const uint8_t *p; size_t pn; if (!rc_bstr(&a, &p, &pn)) break; if (pn == 32 && !memcmp(p, n->id.id, 32)) me = true; }
      if (!me) { st.n_direct_other++; continue; }
    }
    relay_cur f; const uint8_t *tp; size_t tn;
    if (!rc_map_find(&e.payload, 1, &f) || !rc_tstr(&f, &tp, &tn)) continue;
    relay_ui_msg *m = &s_tmp[nt]; memset(m, 0, sizeof *m); m->kind = 'B'; m->direct = direct; m->mine = mine; memcpy(m->origin4, e.origin, 4); m->seq = (uint32_t)e.seq; m->state = list[i]->state;
    if (tn >= 7 && !memcmp(tp, "RL1|", 4) && tp[5] == '|') {
      m->kind = (char)tp[4]; size_t q = 6; uint32_t ts = 0; while (q < tn && tp[q] >= '0' && tp[q] <= '9') ts = ts * 10 + (uint32_t)(tp[q++] - '0');
      m->ts = ts; if (q < tn && tp[q] == '|') q++; tp += q; tn -= q;
    }
    size_t o = 0; for (size_t q = 0; q < tn && o < sizeof m->text - 1; q++) m->text[o++] = (tp[q] >= 0x20 && tp[q] <= 0x7e) ? (char)tp[q] : ' ';
    uint32_t roles = 0; for (int q = 0; q < RELAY_MAX_MEMBERS; q++) if (n->trust.mem[q].used && !memcmp(n->trust.mem[q].id, e.origin, 32)) roles = n->trust.mem[q].roles;
    m->official = (roles & 0x08) != 0 || !memcmp(e.origin, n->trust.auth_id, 32);
    if (!direct && !m->official && !mine) continue;      /* broadcasts and alerts only count when an admin sent them */
    st.n_msg++; if (m->kind == 'A') st.n_alert++;
    nt++;
  }
  /* sent history: this board'''s own messages, newest (highest sequence) first */
  for (size_t pass = 0; pass < RELAY_UI_MAX_SENT; pass++) {
    int best = -1; for (size_t a = 0; a < nt; a++) { if (!s_tmp[a].mine) continue; bool used = false; for (int q = 0; q < st.n_sent; q++) if (st.sent[q].seq == s_tmp[a].seq) used = true; if (!used && (best < 0 || s_tmp[a].seq > s_tmp[best].seq)) best = (int)a; }
    if (best < 0) { break; }
    st.sent[st.n_sent++] = s_tmp[best];
  }
  /* newest first; alerts (up to 3) before everything else */
  for (size_t a = 1; a < nt; a++) for (size_t b = a; b > 0 && s_tmp[b].ts > s_tmp[b - 1].ts; b--) { relay_ui_msg t = s_tmp[b]; s_tmp[b] = s_tmp[b - 1]; s_tmp[b - 1] = t; }
  for (size_t pass = 0; pass < 2; pass++)
    for (size_t a = 0; a < nt && st.n_msgs < RELAY_UI_MAX_MSGS; a++) {
      bool alert = s_tmp[a].kind == 'A'; if ((pass == 0) != alert) continue;
      if (pass == 0 && st.n_msgs >= 3) break;
      st.msgs[st.n_msgs++] = s_tmp[a];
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
