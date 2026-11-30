/* NimBLE GATT server + advertising for the RELAY MIP-1 ESP32 peripheral.
 * STATUS: UNBUILT / UNTESTED -- no ESP-IDF toolchain or hardware was available. Written against the NimBLE host API of ESP-IDF 5.x.
 * Threading: NimBLE host task only enqueues; all protocol work (crypto, flash) runs in `relay_worker`. */
#include "relay_esp.h"
#include "relay/relay_ble.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include <string.h>

static const char *TAG = "relay_gatt";
/* NimBLE wants little-endian bytes: 7e1a000N-6d4b-4c52-8f21-52454c415931 */
#define RELAY_UUID128(n) BLE_UUID128_INIT(0x31, 0x59, 0x41, 0x4c, 0x45, 0x52, 0x21, 0x8f, 0x52, 0x4c, 0x4b, 0x6d, (n), 0x00, 0x1a, 0x7e)
static const ble_uuid128_t u_svc = RELAY_UUID128(0x01), u_ctl = RELAY_UUID128(0x02), u_rx = RELAY_UUID128(0x03), u_tx = RELAY_UUID128(0x04), u_st = RELAY_UUID128(0x05);

enum { IT_VALUE, IT_CONNECT, IT_DISCONNECT, IT_MTU, IT_TICK };
typedef struct { uint8_t type, ch; uint16_t len; uint8_t d[256]; } item_t;

static relay_node *s_node;
static relay_link s_link;                          /* ~27 KB BSS */
static QueueHandle_t s_q; static SemaphoreHandle_t s_ind_sem;
static uint16_t s_conn = BLE_HS_CONN_HANDLE_NONE, s_h_ctl, s_h_rx, s_h_tx, s_h_st; static uint8_t s_own_addr;
static bool s_sub_ctl_ind, s_sub_tx_notify, s_sub_st_notify; static size_t s_att = 20;
static uint32_t s_adv_window = UINT32_MAX; static uint32_t s_seen_stored;

static uint64_t mono_s(void) { return (uint64_t)(esp_timer_get_time() / 1000000); }
bool relay_gatt_connected(void) { return s_conn != BLE_HS_CONN_HANDLE_NONE; }

/* ---------- GATT ---------- */
static int access_cb(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg) {
  int ch = (int)(intptr_t)arg;
  if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
    uint16_t len = OS_MBUF_PKTLEN(ctxt->om), got = 0; item_t it; if (len > sizeof it.d) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    it.type = IT_VALUE; it.ch = (uint8_t)ch; it.len = len;
    if (ble_hs_mbuf_to_flat(ctxt->om, it.d, sizeof it.d, &got) != 0 || got != len) return BLE_ATT_ERR_UNLIKELY;
    return xQueueSend(s_q, &it, 0) == pdTRUE ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;     /* deferred processing; response is sent on return */
  }
  if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR && ch == RELAY_CH_STATUS) {
    /* current receive-credit status is only pushed by notification; a read returns an empty value until the first one */
    return 0;
  }
  return BLE_ATT_ERR_UNLIKELY;
}
static const struct ble_gatt_svc_def s_svcs[] = {
  { .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &u_svc.u,
    .characteristics = (struct ble_gatt_chr_def[]) {
      { .uuid = &u_ctl.u, .access_cb = access_cb, .arg = (void *)(intptr_t)RELAY_CH_CONTROL, .val_handle = &s_h_ctl, .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_INDICATE },
      { .uuid = &u_rx.u,  .access_cb = access_cb, .arg = (void *)(intptr_t)RELAY_CH_RX,      .val_handle = &s_h_rx,  .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP },
      { .uuid = &u_tx.u,  .access_cb = access_cb, .arg = (void *)(intptr_t)RELAY_CH_TX,      .val_handle = &s_h_tx,  .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_INDICATE },
      { .uuid = &u_st.u,  .access_cb = access_cb, .arg = (void *)(intptr_t)RELAY_CH_STATUS,  .val_handle = &s_h_st,  .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_NOTIFY },
      { 0 } } },
  { 0 } };

/* ---------- outbound (called from the worker task only) ---------- */
static int emit_cb(void *u, int ch, const uint8_t *v, size_t n) {
  if (s_conn == BLE_HS_CONN_HANDLE_NONE) return -1;
  uint16_t h; bool ind = false;
  switch (ch) {
    case RELAY_CH_CONTROL: h = s_h_ctl; ind = true; if (!s_sub_ctl_ind) return -2; break;        /* Control responses are INDICATED */
    case RELAY_CH_TX:      h = s_h_tx; if (!s_sub_tx_notify) return -2; break;                    /* Status/TX only after subscribe */
    case RELAY_CH_STATUS:  h = s_h_st; if (!s_sub_st_notify) return -2; break;
    default: return -3;
  }
  if (ind) xSemaphoreTake(s_ind_sem, 0);
  for (int tries = 0; tries < 100; tries++) {
    struct os_mbuf *om = ble_hs_mbuf_from_flat(v, (uint16_t)n);
    if (!om) { vTaskDelay(pdMS_TO_TICKS(10)); continue; }
    int rc = ind ? ble_gatts_indicate_custom(s_conn, h, om) : ble_gatts_notify_custom(s_conn, h, om);   /* consumes om */
    if (rc == 0) { if (ind && xSemaphoreTake(s_ind_sem, pdMS_TO_TICKS(3000)) != pdTRUE) return -4; return 0; }
    if (rc == BLE_HS_ENOMEM || rc == BLE_HS_EBUSY || rc == BLE_HS_EAGAIN) { vTaskDelay(pdMS_TO_TICKS(10)); continue; }
    return rc;
  }
  return -5;
}

static bool s_adv;                                  /* true after a successful advertise start, false while connected */
static void publish_status(void) {
  relay_status_publish(s_node, s_link.sess.state, relay_gatt_connected(), s_adv, s_link.sess.stored_count);
}
static void relay_worker(void *arg) {
  item_t it; relay_link_io lio = { emit_cb, NULL };
  for (;;) {
    if (xQueueReceive(s_q, &it, portMAX_DELAY) != pdTRUE) continue;
    switch (it.type) {
      case IT_CONNECT: relay_link_init(&s_link, s_node, true, false, s_att, &lio, mono_s()); relay_link_start(&s_link); break;
      case IT_MTU: relay_link_set_att(&s_link, it.len); break;
      case IT_TICK: relay_session_tick(&s_link.sess); break;
      case IT_DISCONNECT: relay_session_disconnect(&s_link.sess);                                 /* partial transfers stay in the log */
#if CONFIG_RELAY_DEMO_CONTRACT_HOOK
        demo_contract_evaluate_all(s_node);
#endif
        break;
      case IT_VALUE: {
        int rc = relay_link_on_value(&s_link, it.ch, it.d, it.len);
#if CONFIG_RELAY_LOG_PROTOCOL
        if (rc) ESP_LOGW(TAG, "protocol error %d (%s)", rc, relay_err_name(rc));
#endif
        if (s_link.sess.state == RELAY_SS_CLOSED && s_conn != BLE_HS_CONN_HANDLE_NONE) ble_gap_terminate(s_conn, BLE_ERR_REM_USER_CONN_TERM);
#if CONFIG_RELAY_DEMO_CONTRACT_HOOK
        if (relay_session_idle(&s_link.sess) && s_link.sess.stored_count != s_seen_stored) { s_seen_stored = s_link.sess.stored_count; demo_contract_evaluate_all(s_node); }
#endif
        break; }
    }
    publish_status();
  }
}

/* ---------- advertising ---------- */
static void adv_set_data(void) {
  uint8_t pdu[31], rsp[31]; size_t pn = relay_adv_build_pdu(pdu), rn = relay_adv_build_scan_rsp(&s_node->id, mono_s(), (uint32_t)relay_caps_hello_bits(&s_node->caps), rsp);
  int rc = ble_gap_adv_set_data(pdu, (int)pn); if (rc) ESP_LOGE(TAG, "adv_set_data %d", rc);
  rc = ble_gap_adv_rsp_set_data(rsp, (int)rn); if (rc) ESP_LOGE(TAG, "adv_rsp_set_data %d", rc);
  s_adv_window = (uint32_t)(mono_s() / 900);
}
static int gap_event(struct ble_gap_event *ev, void *arg);
static void advertise(void) {
  adv_set_data();
  struct ble_gap_adv_params p; memset(&p, 0, sizeof p); p.conn_mode = BLE_GAP_CONN_MODE_UND; p.disc_mode = BLE_GAP_DISC_MODE_GEN;
  int rc = ble_gap_adv_start(s_own_addr, NULL, BLE_HS_FOREVER, &p, gap_event, NULL);
  if (rc && rc != BLE_HS_EALREADY) ESP_LOGE(TAG, "adv_start %d", rc);
  s_adv = (rc == 0 || rc == BLE_HS_EALREADY);
}
static int gap_event(struct ble_gap_event *ev, void *arg) {
  item_t it; memset(&it, 0, 4);
  switch (ev->type) {
    case BLE_GAP_EVENT_CONNECT:
      if (ev->connect.status != 0) { advertise(); break; }
      if (s_conn != BLE_HS_CONN_HANDLE_NONE) { ble_gap_terminate(ev->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM); break; }   /* one connection */
      s_conn = ev->connect.conn_handle; s_adv = false; s_att = 20; s_sub_ctl_ind = s_sub_tx_notify = s_sub_st_notify = false; s_seen_stored = 0;
      it.type = IT_CONNECT; xQueueSend(s_q, &it, 0); break;
    case BLE_GAP_EVENT_DISCONNECT:
      s_conn = BLE_HS_CONN_HANDLE_NONE; s_sub_ctl_ind = s_sub_tx_notify = s_sub_st_notify = false; xSemaphoreGive(s_ind_sem);
      it.type = IT_DISCONNECT; xQueueSend(s_q, &it, 0); advertise(); break;
    case BLE_GAP_EVENT_SUBSCRIBE:
      if (ev->subscribe.attr_handle == s_h_ctl) s_sub_ctl_ind = ev->subscribe.cur_indicate;
      else if (ev->subscribe.attr_handle == s_h_tx) s_sub_tx_notify = ev->subscribe.cur_notify;
      else if (ev->subscribe.attr_handle == s_h_st) s_sub_st_notify = ev->subscribe.cur_notify;
      break;
    case BLE_GAP_EVENT_MTU: it.type = IT_MTU; it.len = ev->mtu.value > 3 ? (uint16_t)(ev->mtu.value - 3) : 20; xQueueSend(s_q, &it, 0); break;
    case BLE_GAP_EVENT_NOTIFY_TX: if (ev->notify_tx.indication) xSemaphoreGive(s_ind_sem); break;   /* confirmation (or failure) of an indication */
    case BLE_GAP_EVENT_ADV_COMPLETE: advertise(); break;
    default: break;
  }
  return 0;
}
static void on_sync(void) {
  int rc = ble_hs_util_ensure_addr(0); if (rc) { ESP_LOGE(TAG, "ensure_addr %d", rc); return; }
  rc = ble_hs_id_infer_auto(0, &s_own_addr); if (rc) { ESP_LOGE(TAG, "infer_auto %d", rc); return; }
  advertise(); { item_t t; memset(&t, 0, 4); t.type = IT_TICK; xQueueSend(s_q, &t, 0); }   /* publishes the first status snapshot */
  /* last step of automatic initialisation: node is READY, now become discoverable */
  ESP_LOGI(TAG, "advertising service 7e1a0001-6d4b-4c52-8f21-52454c415931");
}
static void on_reset(int reason) { ESP_LOGW(TAG, "host reset %d", reason); }
static void host_task(void *p) { nimble_port_run(); nimble_port_freertos_deinit(); }
static void tick_cb(void *arg) {
  item_t it; memset(&it, 0, 4); it.type = IT_TICK; xQueueSend(s_q, &it, 0);
  if ((uint32_t)(mono_s() / 900) != s_adv_window && ble_gap_adv_active()) adv_set_data();   /* rotate temporary_id on window boundary */
}

/* Entry point: node must already be initialised (entropy ready: the NimBLE controller is up, so esp_fill_random is a true RNG). */
int relay_gatt_start(relay_node *n) {
  s_node = n; s_q = xQueueCreate(12, sizeof(item_t)); s_ind_sem = xSemaphoreCreateBinary();
  if (!s_q || !s_ind_sem) return -1;
  xTaskCreate(relay_worker, "relay_worker", 12288, NULL, 5, NULL);
  ble_hs_cfg.sync_cb = on_sync; ble_hs_cfg.reset_cb = on_reset;
  ble_svc_gap_init(); ble_svc_gatt_init();
  int rc = ble_gatts_count_cfg(s_svcs); if (rc) return rc;
  if ((rc = ble_gatts_add_svcs(s_svcs)) != 0) return rc;
  ble_svc_gap_device_name_set("");                      /* no name: advertisements carry no identifying data */
  ble_att_set_preferred_mtu(247);                        /* optimisation only; protocol works at ATT value length 20 */
  esp_timer_handle_t t; const esp_timer_create_args_t a = { .callback = tick_cb, .name = "relay_tick" };
  esp_timer_create(&a, &t); esp_timer_start_periodic(t, 5 * 1000000ULL);
  nimble_port_freertos_init(host_task);
  return 0;
}
