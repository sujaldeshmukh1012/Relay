/* UART provisioning console. STATUS: UNBUILT / UNTESTED.
 * RELAY MIP-1 does not standardise the provisioning channel (core/spec/06 s2, KNOWN_LIMITATIONS). This tool-side format is
 * THIS implementation's choice and must be agreed with the other platforms' tooling:
 *   device -> host (at boot and on request):  `relay-identity <hex COSE_Key>`  and `relay-device-id <hex 32 bytes>`
 *   host -> device (one line):                `relay-provision <hex canonical CBOR {0:workspace_id bstr32,1:authority COSE_Key,
 *                                               2:membership_credential COSE_Sign1 bstr,3:policy_epoch uint,4:workspace_epoch uint}>`
 * The authority signs the credential for the device id printed above; the device validates it before persisting anything. */
#include "relay_esp.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_heap_caps.h"
#include "sdkconfig.h"
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
#include "driver/usb_serial_jtag.h"
#else
#include "driver/uart.h"
#endif
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static const char *TAG = "relay_console";
static relay_node *s_n;

static void print_identity(void) {
  uint8_t k[80]; size_t kn = relay_cose_key_encode(s_n->id.x, s_n->id.y, k, sizeof k);
  printf("relay-identity "); for (size_t i = 0; i < kn; i++) printf("%02x", k[i]); printf("\n");
  printf("relay-device-id "); for (int i = 0; i < 32; i++) printf("%02x", s_n->id.id[i]); printf("\n");
}
static int unhex(const char *h, uint8_t *o, size_t cap) {
  size_t n = strlen(h); while (n && (h[n - 1] == '\n' || h[n - 1] == '\r' || h[n - 1] == ' ')) n--;
  if (n % 2 || n / 2 > cap) return -1;
  for (size_t i = 0; i < n / 2; i++) { unsigned v; if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1; o[i] = (uint8_t)v; }
  return (int)(n / 2);
}
static void provision(const char *hex) {
  static uint8_t blob[1400]; int n = unhex(hex, blob, sizeof blob);
  if (n < 0 || relay_cbor_validate(blob, (size_t)n, 0) != 0) { printf("relay-provision ERR bad-encoding\n"); return; }
  relay_cur c = relay_cur_make(blob, (size_t)n), f; const uint8_t *ws, *ak, *cred; size_t wn, akn, cn; uint64_t pe = 0, we = 0;
  if (!rc_map_find(&c, 0, &f) || !rc_bstr(&f, &ws, &wn) || wn != 32 || !rc_map_find(&c, 1, &f) || !rc_span(&f, &ak, &akn) ||
      !rc_map_find(&c, 2, &f) || !rc_bstr(&f, &cred, &cn) || !rc_map_find(&c, 3, &f) || !rc_uint(&f, &pe) || !rc_map_find(&c, 4, &f) || !rc_uint(&f, &we)) { printf("relay-provision ERR schema\n"); return; }
  int rc = relay_node_provision(s_n, ws, ak, akn, cred, cn, pe, we);
  printf("relay-provision %s %d\n", rc == 0 ? "OK" : "ERR", rc);
}
static void audio_test(void) {
  if (!relay_audio_ready() && !relay_audio_init()) { printf("relay-audio-test ERR unavailable\n"); return; }
  int16_t *audio = heap_caps_malloc(8000 * sizeof *audio, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!audio) { printf("relay-audio-test ERR no-memory\n"); return; }
  printf("relay-audio-test RECORDING 1s\n");
  size_t captured = 0, played = 0;
  int rc = relay_audio_capture(audio, 8000, 1500, &captured);
  if (rc != 0 || captured != 8000) { printf("relay-audio-test ERR capture %d %u\n", rc, (unsigned)captured); free(audio); return; }
  uint32_t peak = 0; uint64_t sum_abs = 0;
  for (size_t i = 0; i < captured; i++) {
    int32_t v = audio[i]; uint32_t a = (uint32_t)(v < 0 ? -v : v);
    if (a > peak) peak = a;
    sum_abs += a;
  }
  printf("relay-audio-test CAPTURED peak=%u mean_abs=%u PLAYING\n", (unsigned)peak, (unsigned)(sum_abs / captured));
  rc = relay_audio_play(audio, captured, 1500, &played);
  printf("relay-audio-test %s %d captured=%u played=%u%s\n", rc == 0 ? "OK" : "ERR", rc,
         (unsigned)captured, (unsigned)played, peak >= 32760 ? " CLIPPING" : "");
  free(audio);
}
static void audio_status(void) {
  printf("relay-audio-status ready=%u mic=%u\n", relay_audio_ready() ? 1U : 0U,
         relay_audio_mic_active() ? 1U : 0U);
}
static void battery_status(void) {
  uint16_t millivolts = 0;
  uint8_t percent = 0;
  if (relay_battery_read(&millivolts, &percent))
    printf("relay-battery OK mv=%u percent=%u approximate=1\n", (unsigned)millivolts, (unsigned)percent);
  else
    printf("relay-battery NONE\n");
}
static void touch_status(void) {
  uint32_t reads = 0, errors = 0; int x = 0, y = 0;
  bool present = relay_display_touch_status(&reads, &errors, &x, &y);
  printf("relay-touch %s reads=%u errors=%u last=%d,%d\n", present ? "OK" : "ERR", (unsigned)reads, (unsigned)errors, x, y);
}
static void send_cmd(const char *a);
static void alarm_cmd(const char *a);
static void wifi_cmd(const char *a);
static void status_cmd(void);
static void console_task(void *a) {
  /* The default UART stdin path polls the 128-byte hardware FIFO and drops long lines (the provision blob is ~1 KB), so use the driver with a real RX buffer. */
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
  usb_serial_jtag_driver_config_t uc = { .tx_buffer_size = 1024, .rx_buffer_size = 4096 }; usb_serial_jtag_driver_install(&uc);
#else
  uart_driver_install(UART_NUM_0, 4096, 0, 0, NULL, 0);
#endif
  static char line[3000]; size_t n = 0; print_identity();
  for (;;) {
    uint8_t c;
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    int got = usb_serial_jtag_read_bytes(&c, 1, pdMS_TO_TICKS(200));
#else
    int got = uart_read_bytes(UART_NUM_0, &c, 1, pdMS_TO_TICKS(200));
#endif
    if (got != 1) continue;
    if (c == '\r' || c == '\n') {
      if (n) {
        line[n] = 0;
        if (!strncmp(line, "relay-provision ", 16)) provision(line + 16);
        else if (!strncmp(line, "relay-identity", 14)) print_identity();
        else if (!strcmp(line, "relay-audio-test")) audio_test();
        else if (!strcmp(line, "relay-audio-status")) audio_status();
        else if (!strcmp(line, "relay-battery")) battery_status();
        else if (!strcmp(line, "relay-touch")) touch_status();
        else if (!strncmp(line, "relay-send", 10)) send_cmd(line + 10);
        else if (!strcmp(line, "relay-status")) status_cmd();
        else if (!strncmp(line, "relay-alarm", 11)) alarm_cmd(line + 11);
        else if (!strcmp(line, "relay-wifi-status")) relay_wifi_print_status();
        else if (!strncmp(line, "relay-wifi ", 11)) wifi_cmd(line + 11);
        else if (!strncmp(line, "relay-station ", 14)) printf("relay-station %s\n", relay_wifi_set_station(line + 14) ? "OK" : "ERR use http://host:port");
      }
      n = 0;
    } else if (n < sizeof line - 1) line[n++] = (char)c;
    else n = 0;   /* overlong line: discard */
  }
}
/* relay-send alert | relay-send help | relay-send text <message>: queue a message from this board (same path as the touch buttons). */
static void send_cmd(const char *a) {
  while (*a == ' ') a++;
  if (!strcmp(a, "alert")) { relay_gatt_post_send(1); printf("relay-send QUEUED alert\n"); }
  else if (!strcmp(a, "help")) { relay_gatt_post_send(2); printf("relay-send QUEUED help\n"); }
  else if (!strncmp(a, "text ", 5)) { printf("relay-send %s text\n", relay_gatt_post_text(a + 5) ? "QUEUED" : "ERR queue-full"); }
  else printf("relay-send ERR usage: relay-send alert|help|text <message>\n");
}
/* relay-wifi off | relay-wifi <ssid> [password] | relay-wifi "<ssid with spaces>" [password] */
static void wifi_cmd(const char *a) {
  while (*a == ' ') a++;
  if (!strcmp(a, "off")) { relay_wifi_set(NULL, NULL); printf("relay-wifi OFF\n"); return; }
  char ssid[40] = { 0 }; const char *rest;
  if (*a == '"') { const char *e = strchr(a + 1, '"'); if (!e || e - a - 1 >= (int)sizeof ssid) { printf("relay-wifi ERR bad ssid\n"); return; } memcpy(ssid, a + 1, (size_t)(e - a - 1)); rest = e + 1; }
  else { const char *e = strchr(a, ' '); size_t n = e ? (size_t)(e - a) : strlen(a); if (n >= sizeof ssid) { printf("relay-wifi ERR ssid too long\n"); return; } memcpy(ssid, a, n); rest = a + n; }
  while (*rest == ' ') rest++;
  printf("relay-wifi %s\n", relay_wifi_set(ssid, rest) ? "SET (connecting; see relay-wifi-status)" : "ERR");
}
/* relay-alarm [seconds] | relay-alarm stop */
static void alarm_cmd(const char *a) {
  while (*a == ' ') a++;
  if (!strcmp(a, "stop")) { relay_alarm_stop(); printf("relay-alarm STOPPED\n"); return; }
  if (!relay_audio_ready() && !relay_audio_init()) { printf("relay-alarm ERR audio-unavailable\n"); return; }
  unsigned secs = a[0] ? (unsigned)atoi(a) : 5;
  printf("relay-alarm %s %us\n", relay_alarm_start(secs) ? "ON" : "ERR busy-or-mic", secs);
}
/* relay-status: what the board holds and what it has sent (state = store state of each sent object). */
static void status_cmd(void) {
  relay_status_t *st = heap_caps_malloc(sizeof *st, MALLOC_CAP_SPIRAM);   /* ~KB-sized: keep it off the small console stack and out of internal RAM */
  if (!st) { printf("relay-status ERR no-memory\n"); return; }
  relay_status_get(st);
  printf("relay-status objects=%u session=%u connected=%u advertising=%u provisioned=%u msgs=%u alerts=%u sent=%u\n", (unsigned)st->objects, (unsigned)st->session_state,
         st->connected ? 1U : 0U, st->advertising ? 1U : 0U, st->provisioned ? 1U : 0U, (unsigned)st->n_msg, (unsigned)st->n_alert, (unsigned)st->n_sent);
  for (int i = 0; i < st->n_sent; i++) printf("relay-status sent[%d] kind=%c state=%u text=%.60s\n", i, st->sent[i].kind, (unsigned)st->sent[i].state, st->sent[i].text);
  free(st);
}
void relay_console_start(relay_node *n) { s_n = n; xTaskCreate(console_task, "relay_console", 8192, NULL, 3, NULL); (void)TAG; }
