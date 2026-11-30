#ifndef RELAY_ESP_H
#define RELAY_ESP_H
#include "relay/relay_node.h"
#include "relay/relay_session.h"
#ifdef __cplusplus
extern "C" {
#endif
/* flash log device on the `relaylog` partition (UNTESTED on hardware) */
int relay_logdev_esp_open(relay_logdev *d);
/* GATT server / advertising (NimBLE). relay_gatt_start() must be called after relay_node_init succeeded. */
int relay_gatt_start(relay_node *n);
bool relay_gatt_connected(void);
/* Ask the protocol worker to sign and store a message from this board: kind 1 = alert to everyone, 2 = help request to the admins. */
void relay_gatt_post_send(int kind);
/* UART provisioning console + identity print */
void relay_console_start(relay_node *n);
/* demo hook + status */
bool demo_contract_begin(relay_node *n);   /* true if there is something to evaluate */
bool demo_contract_step(relay_node *n);    /* evaluates one contract; true if more remain */
/* ---- UI-facing status snapshot (display is optional; protocol never depends on it) ---- */
#define RELAY_UI_MAX_CONTRACTS 8
#define RELAY_UI_MAX_MEMBERS 6
typedef struct { uint8_t id4[4]; int8_t state; } relay_ui_contract;   /* state: -1 = not evaluated on this device, else RELAY_S_* */
typedef struct { uint8_t id4[4]; uint32_t roles; } relay_ui_member;
#define RELAY_UI_MAX_MSGS 6
typedef struct { uint8_t origin4[4]; uint32_t ts; uint32_t seq; uint8_t state; char kind; bool official, direct, mine; char text[96]; } relay_ui_msg;
#define RELAY_UI_MAX_SENT 5   /* kind: A alert, B broadcast, D direct */
typedef struct {
  uint8_t health, session_state; bool connected, advertising, provisioned;
  uint32_t stored, rejected, objects;             /* stored/rejected = this session; objects = objects in the local store */
  uint8_t device_id8[8], ws8[8], auth8[8], peer8[8]; bool has_peer;
  int8_t rssi; bool rssi_ok; uint16_t att;        /* link details of the connected central */
  uint64_t policy_epoch; uint8_t n_members; relay_ui_member members[RELAY_UI_MAX_MEMBERS];
  uint32_t log_used, log_cap;                     /* bytes of the append-only log in use / partition size */
  uint32_t last_stored_s;                         /* uptime (s) when an object was last stored; 0 = none since boot */
  uint16_t n_contract, n_evidence, n_coverage, n_invalidation, n_other;
  uint8_t n_contracts; relay_ui_contract contracts[RELAY_UI_MAX_CONTRACTS];
  uint16_t n_msg, n_alert, n_direct_other;      /* messages carried / alerts / direct messages addressed to other devices (carried, not shown) */
  uint8_t n_msgs; relay_ui_msg msgs[RELAY_UI_MAX_MSGS];   /* newest, alerts first */
  uint8_t n_sent; relay_ui_msg sent[RELAY_UI_MAX_SENT];   /* messages sent BY THIS BOARD, newest first (history survives reboot: they live in the log) */
} relay_status_t;
/* Builds a snapshot from the node (call from the protocol worker, or before it starts) and publishes it. */
void relay_status_publish(relay_node *n, uint8_t session_state, bool connected, bool advertising, uint32_t stored, uint32_t rejected);
void relay_status_set_link(bool has_peer, const uint8_t peer_id[32], bool rssi_ok, int rssi, uint16_t att);
void relay_status_get(relay_status_t *out);       /* thread-safe copy, with latest verdicts applied */
void relay_status_set_verdict(const uint8_t oid[32], uint8_t state);
void relay_display_start(void);
void relay_display_sleep(void);      /* screen off (radio keeps running); a touch or a new alert wakes it */
void relay_display_wake(void);
bool relay_display_sleeping(void);                   /* LCD + touch + LVGL task; returns immediately */
void relay_status_view_start(void);               /* alias kept for main.c */
#ifdef __cplusplus
}
#endif
#endif
