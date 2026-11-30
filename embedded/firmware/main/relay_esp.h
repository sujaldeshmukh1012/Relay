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
typedef struct { uint8_t health; uint8_t session_state; bool connected; uint32_t stored; uint32_t objects; uint8_t last_verdict; bool verdict_valid; } relay_status_t;
void relay_status_update(const relay_status_t *s);
void relay_status_view_start(void);
#ifdef __cplusplus
}
#endif
#endif
