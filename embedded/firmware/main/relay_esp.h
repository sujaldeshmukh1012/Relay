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
/* UART provisioning console + identity print */
void relay_console_start(relay_node *n);
/* demo hook + status */
void demo_contract_evaluate_all(relay_node *n);
/* ---- UI-facing status snapshot (display is optional; protocol never depends on it) ---- */
#define RELAY_UI_MAX_CONTRACTS 8
typedef struct { uint8_t id4[4]; int8_t state; } relay_ui_contract;   /* state: -1 = not evaluated on this device, else RELAY_S_* */
typedef struct {
  uint8_t health, session_state; bool connected, advertising, provisioned;
  uint32_t stored, objects;                       /* stored = objects durably stored this session; objects = objects in the local store */
  uint8_t device_id8[8];
  uint8_t n_contracts; relay_ui_contract contracts[RELAY_UI_MAX_CONTRACTS];
} relay_status_t;
/* Builds a snapshot from the node (call from the protocol worker, or before it starts) and publishes it. */
void relay_status_publish(relay_node *n, uint8_t session_state, bool connected, bool advertising, uint32_t stored);
void relay_status_get(relay_status_t *out);       /* thread-safe copy, with latest verdicts applied */
void relay_status_set_verdict(const uint8_t oid[32], uint8_t state);
void relay_display_start(void);                   /* LCD + touch + LVGL task; returns immediately */
void relay_status_view_start(void);               /* alias kept for main.c */
#ifdef __cplusplus
}
#endif
#endif
