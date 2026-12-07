/* Wi-Fi uplink to the RELAY Station (the Mac app). Optional and OFF until configured over the console:
 *   relay-wifi <ssid> [password]    relay-wifi off    relay-station http://<host>:8787    relay-wifi-status
 * It speaks the same signed HTTP API as the phones (station/API.md): the board uploads the messages it holds, downloads what the Station
 * holds for it (so a Station alert reaches the board with no phone nearby), and reports battery. Every downloaded record goes through the
 * normal acceptance pipeline (signature, workspace, role, replay): the network is just another untrusted transport.
 * Bluetooth always wins: the uplink does nothing while a phone is connected or the radio was active in the last 30 s. */
#include "relay_esp.h"
#include "relay/relay_crypto.h"
#include <stdarg.h>
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "nvs.h"
#include "mbedtls/sha256.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *TAG = "relay_wifi";
static relay_node *s_n;
static char s_ssid[33], s_pass[65], s_url[96];
static volatile bool s_ip, s_started;
static int64_t s_clock_off_s; static bool s_clock_ok;
static uint32_t s_cursor;
static uint8_t s_up[128][8]; static unsigned s_up_n;              /* oid prefixes already uploaded since boot (ring) */
static struct { uint32_t uploaded, pulled, accepted, dup, rejected, telemetry, errors; int last_http; char last[48]; } s_st;
#define PER_UPLOAD 4
#define PER_PULL 3
#define BUF_UP (PER_UPLOAD * 8300 + 256)
#define BUF_DOWN (PER_PULL * 8300 + 1024)

/* ---------- config in NVS ---------- */
static void nv_load(void) {
  nvs_handle_t h; if (nvs_open("relaywifi", NVS_READONLY, &h) != ESP_OK) return;
  size_t n = sizeof s_ssid; nvs_get_str(h, "ssid", s_ssid, &n); n = sizeof s_pass; nvs_get_str(h, "pass", s_pass, &n);
  n = sizeof s_url; nvs_get_str(h, "url", s_url, &n); nvs_get_u32(h, "cursor", &s_cursor); nvs_close(h);
}
static void nv_set_str(const char *k, const char *v) {
  nvs_handle_t h; if (nvs_open("relaywifi", NVS_READWRITE, &h) != ESP_OK) return;
  if (v) nvs_set_str(h, k, v); else nvs_erase_key(h, k); nvs_commit(h); nvs_close(h);
}
static void nv_set_cursor(uint32_t c) { nvs_handle_t h; if (nvs_open("relaywifi", NVS_READWRITE, &h) != ESP_OK) return; nvs_set_u32(h, "cursor", c); nvs_commit(h); nvs_close(h); }

/* ---------- small helpers ---------- */
static void hex(const uint8_t *b, size_t n, char *out) { static const char *d = "0123456789abcdef"; for (size_t i = 0; i < n; i++) { out[2 * i] = d[b[i] >> 4]; out[2 * i + 1] = d[b[i] & 15]; } out[2 * n] = 0; }
static int unhex(const char *s, size_t n, uint8_t *out, size_t cap) {
  if (n % 2 || n / 2 > cap) return -1;
  for (size_t i = 0; i < n / 2; i++) { int a = s[2 * i], b = s[2 * i + 1]; a = a <= '9' ? a - '0' : (a | 32) - 'a' + 10; b = b <= '9' ? b - '0' : (b | 32) - 'a' + 10; if (a < 0 || a > 15 || b < 0 || b > 15) return -1; out[i] = (uint8_t)(a << 4 | b); }
  return (int)(n / 2);
}
static int64_t now_s(void) { return esp_timer_get_time() / 1000000 + s_clock_off_s; }
static void sha256(const uint8_t *d, size_t n, uint8_t out[32]) { mbedtls_sha256(d, n, out, 0); }
static bool json_str(const char *j, const char *key, char *out, size_t cap) {
  char pat[40]; snprintf(pat, sizeof pat, "\"%s\":\"", key); const char *p = strstr(j, pat); if (!p) return false;
  p += strlen(pat); size_t i = 0; while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++; out[i] = 0; return true;
}
static bool json_num(const char *j, const char *key, int64_t *out) {
  char pat[40]; snprintf(pat, sizeof pat, "\"%s\":", key); const char *p = strstr(j, pat); if (!p) return false; *out = strtoll(p + strlen(pat), NULL, 10); return true;
}
static void setres(const char *fmt, ...) { va_list a; va_start(a, fmt); vsnprintf(s_st.last, sizeof s_st.last, fmt, a); va_end(a); }

/* ---------- HTTP with the Station's request signature ---------- */
typedef struct { char *buf; size_t len, cap; } body_t;
static esp_err_t http_ev(esp_http_client_event_t *e) {
  if (e->event_id == HTTP_EVENT_ON_DATA && e->user_data) { body_t *b = e->user_data; if (b->len + e->data_len < b->cap) { memcpy(b->buf + b->len, e->data, e->data_len); b->len += e->data_len; b->buf[b->len] = 0; } }
  return ESP_OK;
}
/* returns the HTTP status or -1; response body (NUL-terminated) in out */
static int http_do(const char *method, const char *target, bool sign, const char *body, size_t bn, char *out, size_t cap) {
  char url[160 + 64]; snprintf(url, sizeof url, "%s%s", s_url, target);
  body_t rb = { out, 0, cap }; if (cap) out[0] = 0;
  esp_http_client_config_t cfg = { .url = url, .timeout_ms = 10000, .event_handler = http_ev, .user_data = &rb, .buffer_size = 1024, .buffer_size_tx = 1024 };
  esp_http_client_handle_t c = esp_http_client_init(&cfg); if (!c) return -1;
  esp_http_client_set_method(c, !strcmp(method, "POST") ? HTTP_METHOD_POST : HTTP_METHOD_GET);
  char hdr[256];
  if (sign) {
    uint8_t bh[32], dg[32], sig[64]; char bhh[65], idh[65], sgh[129], ts[24];
    sha256((const uint8_t *)(body ? body : ""), bn, bh); hex(bh, 32, bhh); snprintf(ts, sizeof ts, "%lld", (long long)now_s());
    char msg[300]; int mn = snprintf(msg, sizeof msg, "RELAY-STATION-v1\n%s\n%s\n%s\n%s", method, target, ts, bhh);
    sha256((const uint8_t *)msg, (size_t)mn, dg);
    if (relay_ecdsa_sign_digest(s_n->id.priv, dg, sig) != 0) { esp_http_client_cleanup(c); return -1; }
    hex(s_n->id.id, 32, idh); hex(sig, 64, sgh); snprintf(hdr, sizeof hdr, "%s.%s.%s", idh, ts, sgh);
    esp_http_client_set_header(c, "X-Relay-Auth", hdr);
  }
  if (body) { esp_http_client_set_header(c, "Content-Type", "application/json"); esp_http_client_set_post_field(c, body, (int)bn); }
  esp_err_t rc = esp_http_client_perform(c); int st = rc == ESP_OK ? esp_http_client_get_status_code(c) : -1;
  esp_http_client_cleanup(c); s_st.last_http = st; return st;
}

/* ---------- one sync cycle ---------- */
static bool already_up(const uint8_t *oid) { for (unsigned i = 0; i < (s_up_n < 128 ? s_up_n : 128); i++) if (!memcmp(s_up[i], oid, 8)) return true; return false; }
static void mark_up(const uint8_t *oid) { memcpy(s_up[s_up_n++ % 128], oid, 8); }

static void sync_once(char *up, char *down, uint8_t *rec) {
  char info[600], wsh[65], hex32[65];
  int st = http_do("GET", "/v1/info", false, NULL, 0, info, sizeof info);
  if (st != 200) { s_st.errors++; setres("info http %d", st); return; }
  hex(s_n->trust.ws, 32, wsh);
  if (!json_str(info, "workspaceId", hex32, sizeof hex32) || strcmp(hex32, wsh)) { s_st.errors++; setres("station is another team"); return; }
  int64_t tms = 0, head = 0; if (json_num(info, "time", &tms)) { s_clock_off_s = tms / 1000 - esp_timer_get_time() / 1000000; s_clock_ok = true; }
  if (!s_clock_ok) { setres("no station clock"); return; }
  if (json_num(info, "feedHead", &head) && (uint32_t)head < s_cursor) { s_cursor = 0; nv_set_cursor(0); }   /* station data was reset */

  /* 1. upload up to PER_UPLOAD messages / team updates not yet sent */
  static uint8_t pending_oid[PER_UPLOAD][32]; int np = 0; size_t blen = 0;
  blen += (size_t)snprintf(up + blen, BUF_UP - blen, "{\"records\":[");
  relay_gatt_lock();
  const relay_obj_info *list[RELAY_STORE_MAX_OBJECTS]; size_t k = relay_store_list(&s_n->store, list, RELAY_STORE_MAX_OBJECTS);
  for (size_t i = 0; i < k && np < PER_UPLOAD; i++) {
    if ((list[i]->type != RELAY_MT_MESSAGE && list[i]->type != RELAY_MT_WORKSPACE_UPDATE) || already_up(list[i]->oid)) continue;
    size_t rn = 0; if (relay_store_read(&s_n->store, list[i]->oid, rec, 4096, &rn) != 0 || !rn) continue;
    if (blen + rn * 2 + 8 >= BUF_UP) break;
    blen += (size_t)snprintf(up + blen, BUF_UP - blen, "%s\"", np ? "," : ""); hex(rec, rn, up + blen); blen += rn * 2; up[blen++] = '"'; up[blen] = 0;
    memcpy(pending_oid[np++], list[i]->oid, 32);
  }
  relay_gatt_unlock();
  if (np) {
    blen += (size_t)snprintf(up + blen, BUF_UP - blen, "]}");
    st = http_do("POST", "/v1/records", true, up, blen, down, BUF_DOWN);
    if (st == 200) { for (int i = 0; i < np; i++) mark_up(pending_oid[i]); s_st.uploaded += (uint32_t)np; setres("uploaded %d", np); }
    else { s_st.errors++; setres("upload http %d", st); if (st == 401 || st == 403) return; }
  }
  if (relay_gatt_ble_busy()) return;

  /* 2. download what the station holds for this device and run it through the normal acceptance pipeline */
  char target[64]; snprintf(target, sizeof target, "/v1/records?after=%u&limit=%d", (unsigned)s_cursor, PER_PULL);
  st = http_do("GET", target, true, NULL, 0, down, BUF_DOWN);
  if (st != 200) { s_st.errors++; setres("pull http %d (%s)", st, st == 403 ? "not enrolled" : st == 401 ? "clock/sig" : "?"); return; }
  const char *p = down; int64_t next = s_cursor; json_num(down, "next", &next); bool changed = false;
  while ((p = strstr(p, "\"record\":\"")) != NULL) {
    p += 10; const char *e = strchr(p, '"'); if (!e) break;
    int n = unhex(p, (size_t)(e - p), rec, 4096); p = e;
    if (n <= 0) continue;
    s_st.pulled++;
    uint8_t oid[32]; bool dup = false;
    relay_gatt_lock(); int rc = relay_node_accept(s_n, rec, (size_t)n, NULL, oid, &dup); relay_gatt_unlock();
    if (rc == 0) { if (dup) s_st.dup++; else { s_st.accepted++; changed = true; } mark_up(oid); }
    else { s_st.rejected++; ESP_LOGW(TAG, "station record rejected rc=%d (%s)", rc, relay_err_name(rc)); }
    if (relay_gatt_ble_busy()) break;       /* a phone arrived: stop, resume next cycle */
  }
  if ((uint32_t)next != s_cursor) { s_cursor = (uint32_t)next; nv_set_cursor(s_cursor); }
  if (changed) relay_gatt_poke();
}

static void report_battery(char *down) {
  uint16_t mv = 0; uint8_t pct = 0; char body[200];
  int n = relay_battery_read(&mv, &pct) ? snprintf(body, sizeof body, "{\"v\":1,\"ts\":%lld,\"platform\":\"esp32-s3\",\"app\":\"RELAY Beacon\",\"battery\":%u,\"location\":null}", (long long)now_s() * 1000, (unsigned)pct)
                                         : snprintf(body, sizeof body, "{\"v\":1,\"ts\":%lld,\"platform\":\"esp32-s3\",\"app\":\"RELAY Beacon\",\"location\":null}", (long long)now_s() * 1000);
  if (http_do("POST", "/v1/telemetry", true, body, (size_t)n, down, 256) == 200) s_st.telemetry++;
}

static void uplink_task(void *arg) {
  char *up = heap_caps_malloc(BUF_UP, MALLOC_CAP_SPIRAM), *down = heap_caps_malloc(BUF_DOWN, MALLOC_CAP_SPIRAM); uint8_t *rec = heap_caps_malloc(4096, MALLOC_CAP_SPIRAM);
  if (!up || !down || !rec) { ESP_LOGE(TAG, "no memory for the uplink"); vTaskDelete(NULL); }
  int64_t last_tel = 0;
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(8000));
    if (!s_ip || !s_url[0] || !s_n->trust.provisioned) continue;
    if (relay_gatt_ble_busy()) continue;                          /* Bluetooth first */
    sync_once(up, down, rec);
    int64_t t = esp_timer_get_time() / 1000000;
    if (s_clock_ok && t - last_tel >= 30 && !relay_gatt_ble_busy()) { last_tel = t; report_battery(down); }
  }
}

/* ---------- Wi-Fi station ---------- */
static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) esp_wifi_connect();
  else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) { s_ip = false; vTaskDelay(pdMS_TO_TICKS(500)); esp_wifi_connect(); }
  else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) { s_ip = true; ESP_LOGI(TAG, "Wi-Fi up"); }
}
static bool s_driver_ready, s_task_started;
static void uplink_task(void *arg);
static void wifi_begin(void) {
  if (s_started || !s_ssid[0]) return;
  if (!s_driver_ready) {   /* one-time driver bring-up; a failure (not enough internal RAM) is reported and retried on the next command */
    static bool netif_done; if (!netif_done) { esp_netif_init(); esp_event_loop_create_default(); esp_netif_create_default_wifi_sta(); netif_done = true; }
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    if (esp_wifi_init(&cfg) != ESP_OK) { ESP_LOGE(TAG, "esp_wifi_init failed: internal RAM free %u B, largest block %u B", (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL)); setres("wifi init failed (RAM)"); return; }
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL); esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL);
    s_driver_ready = true;
  }
  if (!s_task_started && xTaskCreate(uplink_task, "relay_uplink", 14336, NULL, 2, NULL) == pdPASS) s_task_started = true;   /* stack is only reserved once Wi-Fi is used */
  wifi_config_t wc = { 0 }; strlcpy((char *)wc.sta.ssid, s_ssid, sizeof wc.sta.ssid); strlcpy((char *)wc.sta.password, s_pass, sizeof wc.sta.password);
  wc.sta.threshold.authmode = s_pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
  esp_wifi_set_mode(WIFI_MODE_STA); esp_wifi_set_config(WIFI_IF_STA, &wc); esp_wifi_set_ps(WIFI_PS_MIN_MODEM);   /* modem sleep keeps Bluetooth coexistence healthy */
  if (esp_wifi_start() == ESP_OK) { s_started = true; ESP_LOGI(TAG, "Wi-Fi starting for \"%s\"", s_ssid); }
}

void relay_wifi_start(relay_node *n) {
  s_n = n; nv_load();
  if (s_ssid[0]) wifi_begin(); else ESP_LOGI(TAG, "Wi-Fi uplink off (set with: relay-wifi <ssid> <password>, relay-station <url>)");
}
bool relay_wifi_set(const char *ssid, const char *pass) {
  if (!ssid || !ssid[0]) { nv_set_str("ssid", NULL); nv_set_str("pass", NULL); s_ssid[0] = s_pass[0] = 0; if (s_started) { esp_wifi_stop(); s_started = false; s_ip = false; } return true; }
  if (strlen(ssid) > 32 || (pass && strlen(pass) > 64)) return false;
  strlcpy(s_ssid, ssid, sizeof s_ssid); strlcpy(s_pass, pass ? pass : "", sizeof s_pass); nv_set_str("ssid", s_ssid); nv_set_str("pass", s_pass);
  if (s_started) { esp_wifi_stop(); s_started = false; s_ip = false; vTaskDelay(pdMS_TO_TICKS(200)); }
  wifi_begin(); return true;
}
bool relay_wifi_set_station(const char *url) {
  if (!url || strncmp(url, "http://", 7) || strlen(url) > 90) return false;
  strlcpy(s_url, url, sizeof s_url); size_t n = strlen(s_url); while (n && s_url[n - 1] == '/') s_url[--n] = 0; nv_set_str("url", s_url); s_cursor = 0; nv_set_cursor(0); return true;
}
void relay_wifi_print_status(void) {
  printf("relay-heap internal_free=%u largest=%u psram_free=%u\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL), (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
  printf("relay-wifi ssid=%s started=%u ip=%u station=%s clock=%u cursor=%u\n", s_ssid[0] ? s_ssid : "-", s_started ? 1U : 0U, s_ip ? 1U : 0U, s_url[0] ? s_url : "-", s_clock_ok ? 1U : 0U, (unsigned)s_cursor);
  printf("relay-wifi uploaded=%u pulled=%u accepted=%u duplicate=%u rejected=%u telemetry=%u errors=%u last_http=%d last=%s\n", (unsigned)s_st.uploaded, (unsigned)s_st.pulled,
         (unsigned)s_st.accepted, (unsigned)s_st.dup, (unsigned)s_st.rejected, (unsigned)s_st.telemetry, (unsigned)s_st.errors, s_st.last_http, s_st.last);
}
