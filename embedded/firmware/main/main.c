/* RELAY MIP-1 ESP32 peripheral. STATUS: UNBUILT / UNTESTED (no ESP-IDF, no hardware).
 * Automatic initialisation order (no user action):
 *   1. NVS init (required by the BT controller PHY data only; RELAY state is NOT in NVS)
 *   2. NimBLE controller/host port init  -> RF is up, so esp_fill_random() is backed by the hardware TRNG (entropy ready)
 *   3. open `relaylog` partition, recover (discard uncommitted tail, rebuild indexes; no ACKs are produced)
 *   4. load identity key, or generate with the CSPRNG and persist atomically as one checksummed record
 *   5. load pinned workspace trust + capability manifest
 *   6. start the GATT server and advertise (relay_gatt_start -> on_sync -> advertise)
 * Internet is never used. A device without provisioning still advertises and can be provisioned over the UART console. */
#include "relay_esp.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "nimble/nimble_port.h"
#include "esp_random.h"

static const char *TAG = "relay_main";
static relay_node s_node;      /* ~9 KB BSS */

void app_main(void) {
  esp_err_t e = nvs_flash_init();
  if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) { nvs_flash_erase(); e = nvs_flash_init(); }
  ESP_ERROR_CHECK(e);
  if (nimble_port_init() != ESP_OK) { ESP_LOGE(TAG, "nimble_port_init failed: FAULTED"); return; }   /* entropy source now active */
  relay_logdev dev;
  if (relay_logdev_esp_open(&dev) != 0) { ESP_LOGE(TAG, "storage unavailable: FAULTED"); return; }
  int rc = relay_node_init(&s_node, &dev, /*entropy_ready=*/true, /*manifest_epoch=*/1);
  if (rc != 0) { ESP_LOGE(TAG, "node init failed rc=%d (%s): FAULTED, not advertising", rc, relay_err_name(rc)); return; }   /* crypto failure is FAULTED, never downgraded */
  ESP_LOGI(TAG, "READY: %u stored objects, discarded %u uncommitted bytes at recovery, provisioned=%d",
           (unsigned)s_node.store.nidx, (unsigned)s_node.store.recovered_discarded, (int)s_node.trust.provisioned);
  relay_status_publish(&s_node, 0, false, false, 0, 0);   /* initial snapshot before the display starts */
  relay_console_start(&s_node);
  relay_status_view_start();
  if (relay_gatt_start(&s_node) != 0) ESP_LOGE(TAG, "GATT start failed");
  relay_wifi_start(&s_node);   /* does nothing until `relay-wifi` / `relay-station` have been set */
}
