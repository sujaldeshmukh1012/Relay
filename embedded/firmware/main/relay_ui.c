/* RELAY Pocket UI (core/design.md s3, s4.2, s9, v3.1): midnight header, warm-paper canvas, white grouped surfaces, cobalt actions and the
 * SIGNAL TEAL secondary (live link / activity). Light tokens only. Every value comes from relay_status_get() or a live system reading
 * (uptime, heap, chip temperature, flash size); nothing is invented. Runs inside the LVGL task. Portrait 320x480, solid fills.
 * Screens: Home -> Missions / Link / Device / Workspace. */
#include "sdkconfig.h"
#include "relay_esp.h"
#if CONFIG_RELAY_ENABLE_LVGL
#include "lvgl.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_app_desc.h"
#include "esp_mac.h"
#include "driver/temperature_sensor.h"
#include <stdio.h>
#include <string.h>

#define C_BG 0xF5F4F0
#define C_SURFACE 0xFFFFFF
#define C_DIVIDER 0xDFE2E8
#define C_RAISED 0xEBEEF5
#define C_TEXT 0x142034
#define C_TEXT2 0x46536A
#define C_MUTED 0x58647A
#define C_ACCENT 0x244EDB
#define C_SIGNAL 0x0B8F8A
#define C_SIGNAL_SOFT 0xDDF3F1
#define C_HERO 0x14223B
#define C_HERO_TEXT 0xFFFFFF
#define C_HERO_MUTED 0xC0CDE4
#define C_HERO_SIGNAL 0x52D6CC
#define C_SUPPORTED 0x166B48
#define C_ATTENTION 0x865000
#define C_DANGER 0xB2263A
#define C_INFO 0x46536A

enum { SCR_HOME, SCR_MISSIONS, SCR_LINK, SCR_DEVICE, SCR_WORKSPACE, SCR_MESSAGES, SCR_MENU, SCR_SENT, SCR_VOICE, SCR_COMPOSE };
static int s_scr = SCR_HOME;
static relay_status_t s_prev; static bool s_have_prev; static int s_prev_scr = -1; static int64_t s_last_render_us;
static lv_obj_t *s_root;
static temperature_sensor_handle_t s_tsens;

/* ---------- plain-language names ---------- */
static const char *k_health[] = { "Starting", "Ready", "Discovering", "Connecting", "Authenticating", "Exchanging", "Disconnected", "Degraded", "Storage full", "Incompatible", "Fault" };
static const char *health_name(uint8_t h) { return h < 11 ? k_health[h] : "Unknown"; }
static const char *session_title(uint8_t s) {
  switch (s) {
    case RELAY_SS_CONNECTED: return "Connected";
    case RELAY_SS_HELLO_EXCHANGED: case RELAY_SS_VERSION_SELECTED: return "Saying hello";
    case RELAY_SS_AUTHENTICATING: return "Checking who is who";
    case RELAY_SS_AUTHENTICATED: case RELAY_SS_AUTHORIZED: return "Trusted device";
    case RELAY_SS_CAPABILITIES_EXCHANGED: case RELAY_SS_LIMITS_SELECTED: return "Getting ready";
    case RELAY_SS_INVENTORY_EXCHANGED: return "Checking what is new";
    case RELAY_SS_TRANSFERRING: return "Sharing updates";
    case RELAY_SS_CLOSING: case RELAY_SS_CLOSED: return "Connection closed";
    default: return "Not connected";
  }
}
static int session_stage(uint8_t s) {
  switch (s) {
    case RELAY_SS_CONNECTED: case RELAY_SS_HELLO_EXCHANGED: case RELAY_SS_VERSION_SELECTED: return 0;
    case RELAY_SS_AUTHENTICATING: return 1;
    case RELAY_SS_AUTHENTICATED: case RELAY_SS_AUTHORIZED: return 2;
    case RELAY_SS_CAPABILITIES_EXCHANGED: case RELAY_SS_LIMITS_SELECTED: return 3;
    case RELAY_SS_INVENTORY_EXCHANGED: return 4;
    case RELAY_SS_TRANSFERRING: return 5;
    default: return -1;
  }
}
static void verdict_view(int8_t st, const char **label, const char **sym, uint32_t *col, const char **meaning) {
  switch (st) {
    case RELAY_S_SUPPORTED:   *label = "Ready";       *sym = LV_SYMBOL_OK;      *col = C_SUPPORTED; *meaning = "Everything needed is confirmed."; break;
    case RELAY_S_INCOMPLETE:  *label = "Waiting for info"; *sym = "?";          *col = C_ATTENTION; *meaning = "Some information is still missing."; break;
    case RELAY_S_BLOCKED:     *label = "Not ready";    *sym = LV_SYMBOL_CLOSE;   *col = C_DANGER;    *meaning = "Something needed is not OK."; break;
    case RELAY_S_CONFLICTED:  *label = "Reports disagree"; *sym = LV_SYMBOL_SHUFFLE; *col = C_ATTENTION; *meaning = "Trusted people reported different things."; break;
    case RELAY_S_STALE:       *label = "Out of date";  *sym = LV_SYMBOL_REFRESH; *col = C_ATTENTION; *meaning = "The latest report is too old."; break;
    case RELAY_S_UNSUPPORTED: *label = "Can't check here"; *sym = "i";          *col = C_INFO;      *meaning = "This device cannot check part of this."; break;
    case RELAY_S_INVALID:     *label = "Problem with data"; *sym = LV_SYMBOL_CLOSE; *col = C_DANGER;    *meaning = "The data did not pass its safety checks."; break;
    default:                  *label = "Checking...";  *sym = "-";               *col = C_MUTED;     *meaning = "Not checked on this device yet."; break;
  }
}
static void fmt_dur(char *o, size_t n, uint32_t s) {
  if (s < 60) snprintf(o, n, "%u s", (unsigned)s); else if (s < 3600) snprintf(o, n, "%u min", (unsigned)(s / 60));
  else snprintf(o, n, "%u h %u min", (unsigned)(s / 3600), (unsigned)((s % 3600) / 60));
}
static void hex8(char *o, const uint8_t *b, int n) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02X", b[i]); }
static uint32_t uptime_s(void) { return (uint32_t)(esp_timer_get_time() / 1000000); }
static const char *battery_symbol(uint8_t pct) {
  return pct >= 85 ? LV_SYMBOL_BATTERY_FULL : pct >= 60 ? LV_SYMBOL_BATTERY_3 :
         pct >= 35 ? LV_SYMBOL_BATTERY_2 : pct >= 10 ? LV_SYMBOL_BATTERY_1 : LV_SYMBOL_BATTERY_EMPTY;
}

/* ---------- builders ---------- */
static void plain(lv_obj_t *o) {
  lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_style_bg_opa(o, LV_OPA_TRANSP, 0); lv_obj_set_style_border_width(o, 0, 0); lv_obj_set_style_pad_all(o, 0, 0); lv_obj_set_style_radius(o, 0, 0);
}
static lv_obj_t *label(lv_obj_t *p, const char *t, const lv_font_t *f, uint32_t col) {
  lv_obj_t *l = lv_label_create(p); lv_label_set_text(l, t); lv_obj_set_style_text_font(l, f, 0); lv_obj_set_style_text_color(l, lv_color_hex(col), 0);
  lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP); lv_obj_set_width(l, LV_PCT(100)); return l;
}
static void go_cb(lv_event_t *e) { s_scr = (int)(intptr_t)lv_event_get_user_data(e); s_have_prev = false; }

static lv_obj_t *group(lv_obj_t *body) {
  lv_obj_t *g = lv_obj_create(body); lv_obj_remove_flag(g, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_width(g, LV_PCT(100)); lv_obj_set_height(g, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_color(g, lv_color_hex(C_SURFACE), 0); lv_obj_set_style_bg_opa(g, LV_OPA_COVER, 0);
  lv_obj_set_style_radius(g, 14, 0); lv_obj_set_style_border_width(g, 1, 0); lv_obj_set_style_border_color(g, lv_color_hex(C_DIVIDER), 0);
  lv_obj_set_style_pad_all(g, 0, 0); lv_obj_set_flex_flow(g, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(g, 0, 0);
  return g;
}
/* Navigation row: title + subtitle + chevron. */
static void nav_row(lv_obj_t *g, const char *icon, uint32_t icon_col, const char *title, const char *sub, int target, bool last) {
  lv_obj_t *r = lv_obj_create(g); lv_obj_remove_flag(r, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_width(r, LV_PCT(100)); lv_obj_set_height(r, LV_SIZE_CONTENT); lv_obj_set_style_min_height(r, 60, 0);
  lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0); lv_obj_set_style_radius(r, 0, 0);
  lv_obj_set_style_border_width(r, last ? 0 : 1, 0); lv_obj_set_style_border_side(r, LV_BORDER_SIDE_BOTTOM, 0); lv_obj_set_style_border_color(r, lv_color_hex(C_DIVIDER), 0);
  lv_obj_set_style_pad_hor(r, 12, 0); lv_obj_set_style_pad_ver(r, 8, 0); lv_obj_set_style_pad_column(r, 10, 0);
  lv_obj_set_flex_flow(r, LV_FLEX_FLOW_ROW); lv_obj_set_flex_align(r, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_t *ic = lv_obj_create(r); plain(ic); lv_obj_set_size(ic, 34, 34); lv_obj_set_style_radius(ic, 9, 0);
  lv_obj_set_style_bg_color(ic, lv_color_hex(icon_col), 0); lv_obj_set_style_bg_opa(ic, LV_OPA_COVER, 0);
  lv_obj_t *il = lv_label_create(ic); lv_label_set_text(il, icon); lv_obj_set_style_text_color(il, lv_color_white(), 0); lv_obj_center(il);
  lv_obj_t *c = lv_obj_create(r); plain(c); lv_obj_set_height(c, LV_SIZE_CONTENT); lv_obj_set_flex_grow(c, 1);
  lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(c, 1, 0);
  label(c, title, &lv_font_montserrat_16, C_TEXT); if (sub) label(c, sub, &lv_font_montserrat_12, C_TEXT2);
  lv_obj_t *ch = lv_label_create(r); lv_label_set_text(ch, LV_SYMBOL_RIGHT); lv_obj_set_style_text_color(ch, lv_color_hex(C_ACCENT), 0);
  lv_obj_add_flag(r, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(r, go_cb, LV_EVENT_CLICKED, (void *)(intptr_t)target);
  lv_obj_set_style_bg_color(r, lv_color_hex(C_RAISED), LV_STATE_PRESSED); lv_obj_set_style_bg_opa(r, LV_OPA_COVER, LV_STATE_PRESSED);
}
/* Key / value row inside a group: key (muted, 12) left, value (14, right-aligned) right, optional note line. */
static int s_key_w = 112;   /* key column width; step rows widen it */
static void kv(lv_obj_t *g, const char *key, const char *val, uint32_t vcol, const char *note, bool last) {
  lv_obj_t *r = lv_obj_create(g); lv_obj_remove_flag(r, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_width(r, LV_PCT(100)); lv_obj_set_height(r, LV_SIZE_CONTENT); lv_obj_set_style_min_height(r, 38, 0);
  lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0); lv_obj_set_style_radius(r, 0, 0);
  lv_obj_set_style_border_width(r, last ? 0 : 1, 0); lv_obj_set_style_border_side(r, LV_BORDER_SIDE_BOTTOM, 0); lv_obj_set_style_border_color(r, lv_color_hex(C_DIVIDER), 0);
  lv_obj_set_style_pad_hor(r, 12, 0); lv_obj_set_style_pad_ver(r, 7, 0);
  lv_obj_set_flex_flow(r, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(r, 2, 0);
  lv_obj_t *top = lv_obj_create(r); plain(top); lv_obj_set_width(top, LV_PCT(100)); lv_obj_set_height(top, LV_SIZE_CONTENT);
  lv_obj_set_flex_flow(top, LV_FLEX_FLOW_ROW); lv_obj_set_flex_align(top, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START); lv_obj_set_style_pad_column(top, 8, 0);
  lv_obj_t *k = label(top, key, &lv_font_montserrat_14, C_MUTED); lv_obj_set_width(k, s_key_w);
  lv_obj_t *v = label(top, val, &lv_font_montserrat_14, vcol); lv_obj_set_flex_grow(v, 1); lv_obj_set_style_text_align(v, LV_TEXT_ALIGN_RIGHT, 0); lv_obj_set_width(v, LV_SIZE_CONTENT);
  if (note) label(r, note, &lv_font_montserrat_12, C_MUTED);
}
/* Screen root is a flex column: header (auto height) / teal stripe / body (grows) / optional footer. Nothing can overlap. */
static lv_obj_t *s_body;
static lv_obj_t *header(const char *eyebrow, const char *title, const char *sub, uint32_t sub_col, bool back) {
  lv_obj_t *hd = lv_obj_create(s_root); plain(hd); lv_obj_set_width(hd, 320); lv_obj_set_height(hd, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_color(hd, lv_color_hex(C_HERO), 0); lv_obj_set_style_bg_opa(hd, LV_OPA_COVER, 0);
  lv_obj_set_style_pad_hor(hd, 14, 0); lv_obj_set_style_pad_bottom(hd, 14, 0); lv_obj_set_style_pad_top(hd, back ? 0 : 16, 0);
  lv_obj_set_flex_flow(hd, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(hd, 4, 0);
  if (back) {
    lv_obj_t *b = lv_obj_create(hd); plain(b); lv_obj_set_size(b, 110, 48);
    lv_obj_add_flag(b, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(b, go_cb, LV_EVENT_CLICKED, (void *)(intptr_t)SCR_HOME);
    lv_obj_t *l = lv_label_create(b); lv_label_set_text(l, LV_SYMBOL_LEFT "  Home"); lv_obj_set_style_text_font(l, &lv_font_montserrat_16, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(0xDDE6FF), 0); lv_obj_align(l, LV_ALIGN_LEFT_MID, 0, 0);
  } else if (eyebrow) {
    lv_obj_t *e = label(hd, eyebrow, &lv_font_montserrat_12, C_HERO_SIGNAL); lv_obj_set_style_text_letter_space(e, 2, 0);
  }
  label(hd, title, &lv_font_montserrat_24, C_HERO_TEXT);
  if (sub) label(hd, sub, &lv_font_montserrat_14, sub_col);
  lv_obj_t *stripe = lv_obj_create(s_root); plain(stripe); lv_obj_set_size(stripe, 320, 3); lv_obj_set_style_bg_color(stripe, lv_color_hex(C_HERO_SIGNAL), 0); lv_obj_set_style_bg_opa(stripe, LV_OPA_COVER, 0);
  return hd;
}
static lv_obj_t *body(int top_unused, int bottom_unused) {
  lv_obj_t *b = lv_obj_create(s_root); lv_obj_set_width(b, 320); lv_obj_set_flex_grow(b, 1);
  lv_obj_set_style_bg_opa(b, LV_OPA_TRANSP, 0); lv_obj_set_style_border_width(b, 0, 0); lv_obj_set_style_radius(b, 0, 0);
  lv_obj_set_style_pad_hor(b, 12, 0); lv_obj_set_style_pad_top(b, 14, 0); lv_obj_set_style_pad_bottom(b, 18, 0);
  lv_obj_set_flex_flow(b, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(b, 14, 0); lv_obj_set_scroll_dir(b, LV_DIR_VER); s_body = b; return b;
}
static void section(lv_obj_t *b, const char *t) { lv_obj_t *l = label(b, t, &lv_font_montserrat_16, C_TEXT); lv_obj_set_style_pad_left(l, 2, 0); }
static void empty_state(lv_obj_t *b, const char *title, const char *text) {
  lv_obj_t *g = group(b); lv_obj_set_style_pad_all(g, 16, 0); lv_obj_set_style_pad_row(g, 6, 0);
  label(g, title, &lv_font_montserrat_16, C_TEXT); label(g, text, &lv_font_montserrat_14, C_TEXT2);
}
/* message row: caption (colored, 12) over the message text (14, wraps) */
static void msg_row(lv_obj_t *g, const char *cap, uint32_t ccol, const char *text, bool last) {
  lv_obj_t *r = lv_obj_create(g); lv_obj_remove_flag(r, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_width(r, LV_PCT(100)); lv_obj_set_height(r, LV_SIZE_CONTENT); lv_obj_set_style_min_height(r, 48, 0);
  lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0); lv_obj_set_style_radius(r, 0, 0);
  lv_obj_set_style_border_width(r, last ? 0 : 1, 0); lv_obj_set_style_border_side(r, LV_BORDER_SIDE_BOTTOM, 0); lv_obj_set_style_border_color(r, lv_color_hex(C_DIVIDER), 0);
  lv_obj_set_style_pad_hor(r, 12, 0); lv_obj_set_style_pad_ver(r, 9, 0); lv_obj_set_flex_flow(r, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(r, 3, 0);
  label(r, cap, &lv_font_montserrat_12, ccol); label(r, text, &lv_font_montserrat_14, C_TEXT);
}
static void msg_caption(char *o, size_t n, const relay_ui_msg *m) {
  char id[12]; snprintf(id, sizeof id, "%02X%02X%02X", m->origin4[0], m->origin4[1], m->origin4[2]);
  if (m->kind == 'A') snprintf(o, n, "%s - from %s", m->official ? "OFFICIAL ALERT" : "ALERT (sender not verified as admin)", m->mine ? "this device" : id);
  else if (m->direct) snprintf(o, n, "Direct message to this device - from %s", id);
  else snprintf(o, n, "Team message - from %s", m->mine ? "this device" : id);
}

/* ---------- screens ---------- */
/* ---- minimal emergency Home: FIXED layout (only text inside fixed boxes changes), hold-to-send buttons ---- */
static void hold_cb(lv_event_t *e) {
  int kind = (int)(intptr_t)lv_event_get_user_data(e); relay_gatt_post_send(kind);
  s_have_prev = false;
}
static void sleep_cb(lv_event_t *e) { relay_display_sleep(); }
static lv_obj_t *home_tile(lv_obj_t *row, int w, int h, uint32_t bg, const char *icon, const char *title,
                           const char *hint, lv_event_cb_t cb, lv_event_code_t event, int target) {
  lv_obj_t *b = lv_obj_create(row); lv_obj_remove_flag(b, LV_OBJ_FLAG_SCROLLABLE); lv_obj_set_size(b, w, h);
  lv_obj_set_style_radius(b, 12, 0); lv_obj_set_style_bg_color(b, lv_color_hex(bg), 0); lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(b, 0, 0); lv_obj_set_style_pad_all(b, 0, 0);
  if (icon && icon[0]) {
    lv_obj_t *ic = lv_label_create(b); lv_label_set_text(ic, icon); lv_obj_set_style_text_font(ic, &lv_font_montserrat_24, 0);
    lv_obj_set_style_text_color(ic, lv_color_white(), 0); lv_obj_align(ic, LV_ALIGN_CENTER, 0, hint ? -27 : -17);
  }
  lv_obj_t *t = lv_label_create(b); lv_label_set_text(t, title); lv_obj_set_style_text_font(t, &lv_font_montserrat_16, 0);
  lv_obj_set_style_text_color(t, lv_color_white(), 0); lv_obj_align(t, LV_ALIGN_CENTER, 0, hint ? 7 : 15);
  if (hint) { lv_obj_t *h2 = lv_label_create(b); lv_label_set_text(h2, hint); lv_obj_set_style_text_font(h2, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(h2, lv_color_hex(bg == 0x1D5A70 ? 0xA7E5F0 : 0xE6D7D9), 0); lv_obj_align(h2, LV_ALIGN_CENTER, 0, 30); }
  lv_obj_add_flag(b, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(b, cb, event, (void *)(intptr_t)target);
  lv_obj_set_style_bg_opa(b, LV_OPA_70, LV_STATE_PRESSED); return b;
}
static void scr_home(const relay_status_t *s) {
  const char *network = s->connected ? "NETWORK ACTIVE" : s->advertising ? "READY FOR PHONE" : "NETWORK OFFLINE";
  uint16_t battery_mv = 0; uint8_t battery_pct = 0; bool has_battery = relay_battery_read(&battery_mv, &battery_pct);
  bool mic_active = relay_audio_mic_active();
  lv_obj_set_style_bg_color(s_root, lv_color_hex(0x0D1219), 0);
  lv_obj_t *b = lv_obj_create(s_root); lv_obj_remove_flag(b, LV_OBJ_FLAG_SCROLLABLE); lv_obj_set_size(b, 320, 480);
  lv_obj_set_style_bg_color(b, lv_color_hex(0x0D1219), 0); lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(b, 3, 0); lv_obj_set_style_border_color(b, lv_color_hex(0x4C5563), 0); lv_obj_set_style_radius(b, 16, 0);
  lv_obj_set_style_pad_all(b, 10, 0); lv_obj_set_flex_flow(b, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(b, 8, 0);
  s_body = NULL;
  lv_obj_t *head = lv_obj_create(b); plain(head); lv_obj_set_size(head, LV_PCT(100), 55);
  lv_obj_t *brand = lv_label_create(head); lv_label_set_text(brand, "RELAY"); lv_obj_set_style_text_font(brand, &lv_font_montserrat_24, 0); lv_obj_set_style_text_color(brand, lv_color_white(), 0); lv_obj_align(brand, LV_ALIGN_TOP_LEFT, 0, 0);
  char indicators[56];
  if (has_battery) snprintf(indicators, sizeof indicators, "%s%s  %u%% %s  %s", mic_active ? LV_SYMBOL_AUDIO : "", mic_active ? " MIC" : "", (unsigned)battery_pct, battery_symbol(battery_pct), LV_SYMBOL_BLUETOOTH);
  else snprintf(indicators, sizeof indicators, "%s%s  -- %s  %s", mic_active ? LV_SYMBOL_AUDIO : "", mic_active ? " MIC" : "", LV_SYMBOL_BATTERY_EMPTY, LV_SYMBOL_BLUETOOTH);
  lv_obj_t *radio = lv_label_create(head); lv_label_set_text(radio, indicators); lv_obj_set_style_text_font(radio, &lv_font_montserrat_14, 0);
  lv_obj_set_style_text_color(radio, lv_color_hex(mic_active ? 0xFF9EAC : C_HERO_SIGNAL), 0); lv_obj_align(radio, LV_ALIGN_TOP_RIGHT, -2, 5);
  char subtitle[64]; snprintf(subtitle, sizeof subtitle, "BEACON 01  -  %s", network);
  lv_obj_t *sub = lv_label_create(head); lv_label_set_text(sub, subtitle); lv_obj_set_style_text_font(sub, &lv_font_montserrat_14, 0); lv_obj_set_style_text_color(sub, lv_color_hex(0xCDD1D7), 0); lv_obj_align(sub, LV_ALIGN_BOTTOM_LEFT, 0, 0);
  lv_obj_t *ac = lv_obj_create(b); lv_obj_remove_flag(ac, LV_OBJ_FLAG_SCROLLABLE); lv_obj_set_size(ac, LV_PCT(100), 112);
  lv_obj_set_style_bg_color(ac, lv_color_hex(0x432226), 0); lv_obj_set_style_bg_opa(ac, LV_OPA_COVER, 0); lv_obj_set_style_radius(ac, 10, 0); lv_obj_set_style_pad_all(ac, 10, 0); lv_obj_set_style_border_width(ac, 0, 0);
  bool has_alert = s->n_alert && s->n_msgs && s->msgs[0].kind == 'A';
  lv_obj_t *c1 = lv_label_create(ac); lv_label_set_text(c1, "LATEST EMERGENCY ALERT"); lv_obj_set_style_text_font(c1, &lv_font_montserrat_12, 0); lv_obj_set_style_text_color(c1, lv_color_hex(0xFFA4AA), 0); lv_obj_align(c1, LV_ALIGN_TOP_LEFT, 0, 0);
  lv_obj_t *c2 = lv_label_create(ac); lv_label_set_text(c2, has_alert ? s->msgs[0].text : "No active emergency alert"); lv_obj_set_style_text_font(c2, &lv_font_montserrat_16, 0); lv_obj_set_style_text_color(c2, lv_color_white(), 0); lv_label_set_long_mode(c2, LV_LABEL_LONG_DOT); lv_obj_set_size(c2, LV_PCT(100), 42); lv_obj_align(c2, LV_ALIGN_TOP_LEFT, 0, 25);
  lv_obj_t *verified = lv_label_create(ac); lv_label_set_text(verified, has_alert && s->msgs[0].official ? LV_SYMBOL_OK "  Verified authority" : "Waiting for verified broadcast"); lv_obj_set_style_text_font(verified, &lv_font_montserrat_12, 0); lv_obj_set_style_text_color(verified, lv_color_hex(has_alert && s->msgs[0].official ? 0x78EEA1 : 0xD9C1C4), 0); lv_obj_align(verified, LV_ALIGN_BOTTOM_LEFT, 0, 0);
  lv_obj_t *r1 = lv_obj_create(b); plain(r1); lv_obj_set_size(r1, LV_PCT(100), 108); lv_obj_set_flex_flow(r1, LV_FLEX_FLOW_ROW); lv_obj_set_flex_align(r1, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  home_tile(r1, 143, 108, 0xAD1E25, LV_SYMBOL_WARNING, "SOS", "Hold to send", hold_cb, LV_EVENT_LONG_PRESSED, 1);
  home_tile(r1, 143, 108, 0x1D5A70, LV_SYMBOL_AUDIO, "Voice", "Hold to record", go_cb, LV_EVENT_LONG_PRESSED, SCR_VOICE);
  lv_obj_t *r2 = lv_obj_create(b); plain(r2); lv_obj_set_size(r2, LV_PCT(100), 72); lv_obj_set_flex_flow(r2, LV_FLEX_FLOW_ROW); lv_obj_set_flex_align(r2, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  home_tile(r2, 143, 72, 0x272E38, LV_SYMBOL_ENVELOPE, "Messages", NULL, go_cb, LV_EVENT_CLICKED, SCR_MESSAGES);
  home_tile(r2, 143, 72, 0x272E38, LV_SYMBOL_UPLOAD, "Send message", NULL, go_cb, LV_EVENT_CLICKED, SCR_COMPOSE);
  lv_obj_t *foot = lv_obj_create(b); plain(foot); lv_obj_set_size(foot, LV_PCT(100), 64); lv_obj_set_style_border_width(foot, 1, 0); lv_obj_set_style_border_side(foot, LV_BORDER_SIDE_TOP, 0); lv_obj_set_style_border_color(foot, lv_color_hex(0x39414C), 0);
  char seen[40], pending[40]; snprintf(seen, sizeof seen, "%u devices seen", (unsigned)s->n_members); snprintf(pending, sizeof pending, "%u updates pending", (unsigned)(s->n_sent ? 1 : 0));
  lv_obj_t *sl = lv_label_create(foot); lv_label_set_text(sl, seen); lv_obj_set_style_text_font(sl, &lv_font_montserrat_12, 0); lv_obj_set_style_text_color(sl, lv_color_hex(0xCDD1D7), 0); lv_obj_align(sl, LV_ALIGN_TOP_LEFT, 0, 10);
  lv_obj_t *pr = lv_label_create(foot); lv_label_set_text(pr, pending); lv_obj_set_style_text_font(pr, &lv_font_montserrat_12, 0); lv_obj_set_style_text_color(pr, lv_color_hex(0xCDD1D7), 0); lv_obj_align(pr, LV_ALIGN_TOP_RIGHT, 0, 10);
  lv_obj_t *settings = lv_label_create(foot); lv_label_set_text(settings, LV_SYMBOL_SETTINGS); lv_obj_set_style_text_color(settings, lv_color_hex(0xAEB6C2), 0); lv_obj_align(settings, LV_ALIGN_BOTTOM_LEFT, 0, -2); lv_obj_add_flag(settings, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(settings, go_cb, LV_EVENT_CLICKED, (void *)(intptr_t)SCR_MENU);
  lv_obj_t *moon = lv_label_create(foot); lv_label_set_text(moon, LV_SYMBOL_EYE_CLOSE); lv_obj_set_style_text_color(moon, lv_color_hex(0xAEB6C2), 0); lv_obj_align(moon, LV_ALIGN_BOTTOM_RIGHT, 0, -2); lv_obj_add_flag(moon, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(moon, sleep_cb, LV_EVENT_CLICKED, NULL);
}
static void scr_menu(const relay_status_t *s) {
  header(NULL, "Details", "Everything else this beacon knows", C_HERO_MUTED, true); lv_obj_t *b = body(0, 0); char t[48];
  lv_obj_t *g = group(b);
  if (!s->n_msg) snprintf(t, sizeof t, "None yet"); else snprintf(t, sizeof t, "%u message%s, %u alert%s", (unsigned)s->n_msg, s->n_msg == 1 ? "" : "s", (unsigned)s->n_alert, s->n_alert == 1 ? "" : "s");
  nav_row(g, LV_SYMBOL_ENVELOPE, s->n_alert ? C_DANGER : C_ACCENT, "Messages", t, SCR_MESSAGES, false);
  nav_row(g, LV_SYMBOL_UPLOAD, C_ACCENT, "Sent history", s->n_sent ? "Alerts and help requests you sent" : "Nothing sent yet", SCR_SENT, false);
  nav_row(g, LV_SYMBOL_LIST, C_ACCENT, "Site checks", s->n_contract ? "Ready or waiting for info" : "None yet", SCR_MISSIONS, false);
  nav_row(g, LV_SYMBOL_BLUETOOTH, C_SIGNAL, "Connection", s->connected ? session_title(s->session_state) : s->advertising ? "Waiting for a phone" : "Not visible", SCR_LINK, false);
  nav_row(g, LV_SYMBOL_SETTINGS, C_INFO, "This device", "Memory, heat and storage", SCR_DEVICE, false);
  nav_row(g, LV_SYMBOL_OK, s->provisioned ? C_SUPPORTED : C_ATTENTION, "Team", s->provisioned ? "Who this device trusts" : "Not on a team yet", SCR_WORKSPACE, true);
}
static void scr_missions(const relay_status_t *s) {
  char sub[64]; int ok = 0, inc = 0, unk = 0;
  for (int i = 0; i < s->n_contracts; i++) { int8_t st = s->contracts[i].state; if (st == RELAY_S_SUPPORTED) ok++; else if (st == RELAY_S_INCOMPLETE) inc++; else if (st < 0) unk++; }
  snprintf(sub, sizeof sub, s->n_contract ? "%d ready, %d waiting, %d being checked" : "Site checks arrive from a phone.", ok, inc, unk);
  header(NULL, "Site checks", sub, C_HERO_MUTED, true); lv_obj_t *b = body(84, 0);
  if (!s->n_contract) { empty_state(b, "No site checks yet", "Connect a phone that has site checks. They are copied here over Bluetooth and checked on this device."); return; }
  lv_obj_t *g = group(b);
  for (int i = 0; i < s->n_contracts; i++) {
    const char *lab, *sym, *mean; uint32_t col; verdict_view(s->contracts[i].state, &lab, &sym, &col, &mean);
    char cap[32], pri[48]; const uint8_t *d = s->contracts[i].id4; snprintf(cap, sizeof cap, "Check %02X%02X%02X%02X", d[0], d[1], d[2], d[3]); snprintf(pri, sizeof pri, "%s  %s", sym, lab);
    kv(g, cap, pri, col, mean, i == s->n_contracts - 1);
  }
  if (s->n_contract > s->n_contracts) { char t[48]; snprintf(t, sizeof t, "Showing %u of %u site checks.", (unsigned)s->n_contracts, (unsigned)s->n_contract); label(b, t, &lv_font_montserrat_12, C_MUTED); }
}
static void scr_sent(const relay_status_t *s) {
  header(NULL, "Sent history", s->n_sent ? "Newest first. Kept after a restart." : "Nothing sent from this beacon yet.", C_HERO_MUTED, true); lv_obj_t *b = body(0, 0);
  if (!s->n_sent) { empty_state(b, "Nothing sent yet", "Hold ALERT or HELP on the Home screen for 1 second to send."); return; }
  lv_obj_t *g = group(b);
  for (int i = 0; i < s->n_sent; i++) {
    const relay_ui_msg *m = &s->sent[i]; bool handed = m->state >= RELAY_OS_RELAY_ACKED && m->state != RELAY_OS_INCOMPLETE; char cap[80];
    snprintf(cap, sizeof cap, "%s - %s", m->kind == 'A' ? "ALERT" : m->kind == 'H' ? "HELP REQUEST" : "MESSAGE", handed ? "handed to a phone" : "waiting for a phone");
    msg_row(g, cap, handed ? C_SUPPORTED : C_ATTENTION, m->text, i == s->n_sent - 1);
  }
  label(b, "Handed to a phone means a phone saved it and will carry it onward. It does not mean the person read it.", &lv_font_montserrat_12, C_MUTED);
}
static void scr_messages(const relay_status_t *s) {
  char sub[64]; snprintf(sub, sizeof sub, s->n_msg ? "%u carried, %u alert%s" : "Messages from team phones appear here.", (unsigned)s->n_msg, (unsigned)s->n_alert, s->n_alert == 1 ? "" : "s");
  header(NULL, "Messages", sub, C_HERO_MUTED, true); lv_obj_t *b = body(84, 0);
  if (!s->n_msgs) { empty_state(b, "No messages yet", "This beacon carries messages between team phones. They appear here when a phone shares them."); return; }
  lv_obj_t *g = group(b);
  for (int i = 0; i < s->n_msgs; i++) {
    char cap[72]; msg_caption(cap, sizeof cap, &s->msgs[i]);
    uint32_t col = s->msgs[i].kind == 'A' ? (s->msgs[i].official ? C_DANGER : C_ATTENTION) : s->msgs[i].direct ? C_ACCENT : C_SIGNAL;
    msg_row(g, cap, col, s->msgs[i].text, i == s->n_msgs - 1);
  }
  if (s->n_msg > s->n_msgs) { char t[64]; snprintf(t, sizeof t, "Showing the newest %u of %u messages.", (unsigned)s->n_msgs, (unsigned)s->n_msg); label(b, t, &lv_font_montserrat_12, C_MUTED); }
  if (s->n_direct_other) { char t[96]; snprintf(t, sizeof t, "%u direct message%s for other devices %s carried but not shown here.", (unsigned)s->n_direct_other, s->n_direct_other == 1 ? "" : "s", s->n_direct_other == 1 ? "is" : "are"); label(b, t, &lv_font_montserrat_12, C_MUTED); }
}
static void voice_init_cb(lv_event_t *e) {
  (void)e;
  relay_audio_init();
  s_have_prev = false;
}
static void scr_voice(const relay_status_t *s) {
  (void)s;
  bool ready = relay_audio_ready();
  header(NULL, "Voice", ready ? "Microphone and speaker are ready" : "Audio is off until you enable it", ready ? C_HERO_SIGNAL : C_HERO_MUTED, true);
  lv_obj_t *b = body(84, 0); lv_obj_t *g = group(b); lv_obj_set_style_pad_all(g, 16, 0); lv_obj_set_style_pad_row(g, 10, 0);
  label(g, ready ? "Audio ready" : "Enable audio", &lv_font_montserrat_20, ready ? C_SUPPORTED : C_TEXT);
  label(g, ready ? "The ES8311 is open at 8 kHz. Signed voice transport and review/send controls are not enabled yet."
                 : "This starts the microphone, speaker and amplifier after touch has initialized. Text emergency functions remain available if audio fails.",
        &lv_font_montserrat_14, C_TEXT2);
  if (!ready) {
    lv_obj_t *btn = lv_button_create(b); lv_obj_set_size(btn, LV_PCT(100), 52); lv_obj_set_style_bg_color(btn, lv_color_hex(C_ACCENT), 0);
    lv_obj_add_event_cb(btn, voice_init_cb, LV_EVENT_CLICKED, NULL); lv_obj_t *l = lv_label_create(btn); lv_label_set_text(l, "Enable microphone + speaker"); lv_obj_center(l);
  }
  label(b, "Voice clips are not marked sent until the signed clip container, chunking and receiver verification are complete.", &lv_font_montserrat_12, C_MUTED);
}
static lv_obj_t *s_compose_text;
static void compose_send_cb(lv_event_t *e) {
  (void)e;
  const char *t = s_compose_text ? lv_textarea_get_text(s_compose_text) : NULL;
  if (!t || !t[0] || !relay_gatt_post_text(t)) return;
  s_scr = SCR_SENT; s_have_prev = false;
}
static void compose_cancel_cb(lv_event_t *e) { (void)e; s_scr = SCR_HOME; s_have_prev = false; }
static void scr_compose(const relay_status_t *s) {
  (void)s;
  header(NULL, "Send message", "Signed and addressed to known responders", C_HERO_MUTED, true);
  lv_obj_t *b = body(84, 0); lv_obj_set_style_pad_top(b, 8, 0); lv_obj_set_style_pad_row(b, 8, 0);
  s_compose_text = lv_textarea_create(b); lv_obj_set_size(s_compose_text, LV_PCT(100), 72); lv_textarea_set_max_length(s_compose_text, 150);
  lv_textarea_set_placeholder_text(s_compose_text, "Describe what you need..."); lv_textarea_set_one_line(s_compose_text, false);
  lv_obj_t *send = lv_button_create(b); lv_obj_set_size(send, LV_PCT(100), 46); lv_obj_set_style_bg_color(send, lv_color_hex(C_ACCENT), 0);
  lv_obj_add_event_cb(send, compose_send_cb, LV_EVENT_CLICKED, NULL); lv_obj_t *sl = lv_label_create(send); lv_label_set_text(sl, LV_SYMBOL_UPLOAD "  Sign and queue"); lv_obj_center(sl);
  lv_obj_t *kb = lv_keyboard_create(b); lv_obj_set_size(kb, LV_PCT(100), 205); lv_keyboard_set_textarea(kb, s_compose_text);
  lv_obj_add_event_cb(kb, compose_send_cb, LV_EVENT_READY, NULL); lv_obj_add_event_cb(kb, compose_cancel_cb, LV_EVENT_CANCEL, NULL);
  lv_obj_scroll_to_view(s_compose_text, LV_ANIM_OFF);
}
static void scr_link(const relay_status_t *s) {
  char sub[64]; snprintf(sub, sizeof sub, "%s", s->connected ? session_title(s->session_state) : s->advertising ? "Ready. Waiting for a phone to connect." : "Not visible to phones");
  header(NULL, "Connection", sub, s->connected ? C_HERO_SIGNAL : C_HERO_MUTED, true); lv_obj_t *b = body(84, 0);
  static const char *steps[] = { "Connect", "Verify who is who", "Trust the device", "Get ready", "Check what is new", "Share updates" };
  int stage = s->connected ? session_stage(s->session_state) : -1;
  section(b, "Steps"); lv_obj_t *g = group(b); s_key_w = 200;
  for (int i = 0; i < 6; i++) {
    const char *sym = i < stage ? LV_SYMBOL_OK : i == stage ? LV_SYMBOL_PLAY : "-"; uint32_t col = i < stage ? C_SUPPORTED : i == stage ? C_SIGNAL : C_MUTED;
    char t[40]; snprintf(t, sizeof t, "%s  %s", sym, steps[i]); kv(g, t, i < stage ? "done" : i == stage ? "now" : "", col, NULL, i == 5);
  }
  s_key_w = 112;
  section(b, "Connection"); lv_obj_t *c = group(b); char t[48];
  kv(c, "Bluetooth", s->connected ? "Connected" : s->advertising ? "Ready" : "Off", s->connected ? C_SIGNAL : s->advertising ? C_TEXT : C_DANGER, "This device waits for phones to connect to it.", false);
  if (s->has_peer) { char a[20]; hex8(a, s->peer8, 8); kv(c, "Phone ID", a, C_TEXT, "Verified: on your team", false); } else kv(c, "Phone ID", s->connected ? "not verified yet" : "none", C_MUTED, NULL, false);
  if (s->rssi_ok) { const char *q = s->rssi >= -55 ? "Excellent" : s->rssi >= -67 ? "Good" : s->rssi >= -80 ? "Fair" : "Weak"; snprintf(t, sizeof t, "%s, %d dBm", q, (int)s->rssi); kv(c, "Signal", t, C_TEXT, "Strength, not distance.", false); }
  else kv(c, "Signal", "n/a", C_MUTED, NULL, false);
  snprintf(t, sizeof t, "%u bytes", (unsigned)s->att); kv(c, "Packet size", s->connected ? t : "n/a", C_TEXT, NULL, false);
  snprintf(t, sizeof t, "%u saved, %u refused", (unsigned)s->stored, (unsigned)s->rejected); kv(c, "This connection", s->connected ? t : "n/a", s->rejected ? C_ATTENTION : C_TEXT, "Items received from the phone.", true);
}
static void scr_device(const relay_status_t *s) {
  header(NULL, "This device", "Live readings from this beacon", C_HERO_MUTED, true); lv_obj_t *b = body(84, 0);
  char t[64], u[24], id[20], mac[24]; uint8_t m[6] = { 0 }; esp_read_mac(m, ESP_MAC_BT); snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]); hex8(id, s->device_id8, 8);
  esp_chip_info_t ci; esp_chip_info(&ci); uint32_t fl = 0; esp_flash_get_size(NULL, &fl);
  lv_obj_t *g = group(b);
  kv(g, "Device ID", id, C_TEXT, "This beacon's ID on the team.", false);
  kv(g, "Bluetooth address", mac, C_TEXT, NULL, false);
  snprintf(t, sizeof t, "ESP32-S3 rev %d.%d, %d cores", ci.revision / 100, ci.revision % 100, ci.cores); kv(g, "Chip", t, C_TEXT, NULL, false);
  snprintf(t, sizeof t, "%d MHz", CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ); kv(g, "CPU speed", t, C_TEXT, NULL, false);
  float tc = 0; if (!s_tsens) { temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80); if (temperature_sensor_install(&cfg, &s_tsens) == ESP_OK) temperature_sensor_enable(s_tsens); else s_tsens = NULL; }
  if (s_tsens && temperature_sensor_get_celsius(s_tsens, &tc) == ESP_OK) snprintf(t, sizeof t, "%.1f C", tc); else snprintf(t, sizeof t, "n/a");
  kv(g, "Chip temperature", t, tc > 70 ? C_DANGER : C_TEXT, "Internal sensor, approximate.", false);
  fmt_dur(u, sizeof u, uptime_s()); kv(g, "Running for", u, C_TEXT, NULL, false);
  snprintf(t, sizeof t, "%u KB free", (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024)); { char n2[48]; snprintf(n2, sizeof n2, "Lowest since boot: %u KB", (unsigned)(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL) / 1024)); kv(g, "Fast memory", t, C_TEXT, n2, false); }
  snprintf(t, sizeof t, "%.1f of %.0f MB free", heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1048576.0, heap_caps_get_total_size(MALLOC_CAP_SPIRAM) / 1048576.0); kv(g, "Extra memory", t, C_TEXT, NULL, false);
  snprintf(t, sizeof t, "%u MB", (unsigned)(fl / 1048576)); kv(g, "Flash", t, C_TEXT, NULL, false);
  uint16_t battery_mv = 0; uint8_t battery_pct = 0;
  if (relay_battery_read(&battery_mv, &battery_pct)) { snprintf(t, sizeof t, "%u%% (%.2f V)", (unsigned)battery_pct, battery_mv / 1000.0); kv(g, "Battery", t, battery_pct < 15 ? C_DANGER : C_TEXT, "Approximate Li-poly charge from calibrated voltage.", false); }
  else kv(g, "Battery", "Not detected", C_MUTED, "Connect a 3.7 V battery to show charge.", false);
  bool mic_active = relay_audio_mic_active();
  kv(g, "Audio", mic_active ? "MICROPHONE IN USE" : s->audio_ready ? "Microphone + speaker ready" : "Unavailable", mic_active ? C_DANGER : s->audio_ready ? C_SUPPORTED : C_ATTENTION,
     mic_active ? "Audio capture is active now." : s->audio_ready ? "ES8311 codec opened at 8 kHz." : "Text alerts and help still work.", false);
  unsigned pct = s->log_cap ? (unsigned)((uint64_t)s->log_used * 100 / s->log_cap) : 0;
  snprintf(t, sizeof t, "%u of %u items", (unsigned)s->objects, (unsigned)RELAY_STORE_MAX_OBJECTS); { char n3[112];
    if (s->compactions) snprintf(n3, sizeof n3, "%u%% full (%u/%u KB). Cleanup reclaimed %u KB this boot.", pct, (unsigned)(s->log_used / 1024), (unsigned)(s->log_cap / 1024), (unsigned)((s->compacted_from - s->compacted_to) / 1024));
    else snprintf(n3, sizeof n3, "%u%% full (%u/%u KB). Automatic crash-safe cleanup is enabled.", pct, (unsigned)(s->log_used / 1024), (unsigned)(s->log_cap / 1024));
    kv(g, "Storage", t, pct >= 80 ? C_ATTENTION : C_TEXT, n3, false); }
  const esp_app_desc_t *d = esp_app_get_description(); snprintf(t, sizeof t, "%.20s", d->version); { char n4[48]; snprintf(n4, sizeof n4, "Built %.11s", d->date); kv(g, "Firmware", t, C_TEXT, n4, false); }
  kv(g, "Status", health_name(s->health), s->health == RELAY_IS_READY ? C_SUPPORTED : C_DANGER, NULL, true);
}
static void scr_workspace(const relay_status_t *s) {
  header(NULL, "Team", s->provisioned ? "This device trusts one team" : "Not on a team yet", s->provisioned ? C_HERO_MUTED : 0xFFD28B, true); lv_obj_t *b = body(84, 0);
  if (!s->provisioned) { empty_state(b, "Not on a team yet", "Ask your team organiser to add this device. When it joins, this screen shows your team and its members."); return; }
  char t[40]; lv_obj_t *g = group(b);
  kv(g, "Status", "On the team", C_SUPPORTED, "Only devices invited by your organiser are trusted.", false);
  hex8(t, s->ws8, 8); kv(g, "Team ID", t, C_TEXT, NULL, false);
  hex8(t, s->auth8, 8); kv(g, "Organiser", t, C_TEXT, "The key that invites every device.", false);
  snprintf(t, sizeof t, "%u", (unsigned)s->policy_epoch); kv(g, "Team version", t, C_TEXT, "Goes up when the organiser updates the team.", false);
  snprintf(t, sizeof t, "%u", (unsigned)s->n_members); kv(g, "Known devices", t, C_TEXT, NULL, true);
  if (s->n_members) {
    section(b, "Team devices"); lv_obj_t *m = group(b);
    int shown = s->n_members < RELAY_UI_MAX_MEMBERS ? s->n_members : RELAY_UI_MAX_MEMBERS;
    for (int i = 0; i < shown; i++) {
      char k[24], r[48]; const uint8_t *id = s->members[i].id4; uint32_t ro = s->members[i].roles;
      snprintf(k, sizeof k, "%02X%02X%02X%02X", id[0], id[1], id[2], id[3]);
      snprintf(r, sizeof r, "%s%s%s%s", (ro & 0x01) ? "relay " : "", (ro & 0x02) ? "check " : "", (ro & 0x08) ? "approve " : "", (ro & 0x10) ? "reports" : "");
      kv(m, k, r[0] ? r : "member", C_TEXT, NULL, i == shown - 1);
    }
  }
}

/* ---------- render / refresh ---------- */
static void render(const relay_status_t *s) {
  int16_t keep = 0;
  if (s_body && s_prev_scr == s_scr) keep = (int16_t)lv_obj_get_scroll_y(s_body);
  s_body = NULL;
  lv_obj_clean(s_root);
  switch (s_scr) { case SCR_SENT: scr_sent(s); break; case SCR_MENU: scr_menu(s); break; case SCR_MESSAGES: scr_messages(s); break;
    case SCR_VOICE: scr_voice(s); break; case SCR_COMPOSE: scr_compose(s); break; case SCR_MISSIONS: scr_missions(s); break;
    case SCR_LINK: scr_link(s); break; case SCR_DEVICE: scr_device(s); break; case SCR_WORKSPACE: scr_workspace(s); break; default: scr_home(s); }
  if (keep > 0 && s_body) lv_obj_scroll_to_y(s_body, keep, LV_ANIM_OFF);
  s_prev_scr = s_scr; s_last_render_us = esp_timer_get_time();
}
/* ---- full-screen emergency alert: shown (with the siren) for every NEW alert from someone else; STOP silences it ---- */
static lv_obj_t *s_alert_ov, *s_alert_who, *s_alert_body;
static void alert_stop_cb(lv_event_t *e) { (void)e; relay_alarm_stop(); if (s_alert_ov) lv_obj_add_flag(s_alert_ov, LV_OBJ_FLAG_HIDDEN); s_have_prev = false; }
static void show_alert(const relay_ui_msg *m) {
  if (!s_alert_ov) {
    s_alert_ov = lv_obj_create(lv_layer_top()); lv_obj_remove_flag(s_alert_ov, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(s_alert_ov, LV_PCT(100), LV_PCT(100)); lv_obj_set_style_radius(s_alert_ov, 0, 0);
    lv_obj_set_style_bg_color(s_alert_ov, lv_color_hex(0xB3121B), 0); lv_obj_set_style_bg_opa(s_alert_ov, LV_OPA_COVER, 0);
    lv_obj_set_style_border_width(s_alert_ov, 0, 0); lv_obj_set_style_pad_all(s_alert_ov, 14, 0);
    lv_obj_t *t = lv_label_create(s_alert_ov); lv_label_set_text(t, LV_SYMBOL_WARNING "  ALERT"); lv_obj_set_style_text_font(t, &lv_font_montserrat_24, 0);
    lv_obj_set_style_text_color(t, lv_color_white(), 0); lv_obj_align(t, LV_ALIGN_TOP_MID, 0, 6);
    s_alert_who = lv_label_create(s_alert_ov); lv_obj_set_style_text_font(s_alert_who, &lv_font_montserrat_14, 0);
    lv_obj_set_style_text_color(s_alert_who, lv_color_hex(0xFFD9DB), 0); lv_obj_align(s_alert_who, LV_ALIGN_TOP_MID, 0, 46);
    s_alert_body = lv_label_create(s_alert_ov); lv_label_set_long_mode(s_alert_body, LV_LABEL_LONG_WRAP); lv_obj_set_width(s_alert_body, LV_PCT(100));
    lv_obj_set_style_text_font(s_alert_body, &lv_font_montserrat_20, 0); lv_obj_set_style_text_color(s_alert_body, lv_color_white(), 0); lv_obj_align(s_alert_body, LV_ALIGN_TOP_LEFT, 0, 86);
    lv_obj_t *b = lv_obj_create(s_alert_ov); lv_obj_remove_flag(b, LV_OBJ_FLAG_SCROLLABLE); lv_obj_set_size(b, 280, 76); lv_obj_align(b, LV_ALIGN_BOTTOM_MID, 0, -4);
    lv_obj_set_style_radius(b, 14, 0); lv_obj_set_style_bg_color(b, lv_color_white(), 0); lv_obj_set_style_bg_opa(b, LV_OPA_COVER, 0); lv_obj_set_style_border_width(b, 0, 0);
    lv_obj_t *bl = lv_label_create(b); lv_label_set_text(bl, "STOP ALARM"); lv_obj_set_style_text_font(bl, &lv_font_montserrat_24, 0);
    lv_obj_set_style_text_color(bl, lv_color_hex(0xB3121B), 0); lv_obj_center(bl);
    lv_obj_add_flag(b, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(b, alert_stop_cb, LV_EVENT_CLICKED, NULL);
  }
  char who[48]; snprintf(who, sizeof who, "%s from %02X%02X%02X%02X", m->official ? "Verified authority" : "Team member", m->origin4[0], m->origin4[1], m->origin4[2], m->origin4[3]);
  lv_label_set_text(s_alert_who, who); lv_label_set_text(s_alert_body, m->text);
  lv_obj_remove_flag(s_alert_ov, LV_OBJ_FLAG_HIDDEN); lv_obj_move_foreground(s_alert_ov);
}
static void check_new_alert(const relay_status_t *s) {
  static bool init; static uint8_t o[4]; static uint32_t seq;
  bool have = s->n_alert && s->n_msgs && s->msgs[0].kind == 'A';
  if (!init) { init = true; if (have) { memcpy(o, s->msgs[0].origin4, 4); seq = s->msgs[0].seq; } return; }   /* alerts already stored at boot do not ring */
  if (!have || (seq == s->msgs[0].seq && !memcmp(o, s->msgs[0].origin4, 4))) return;
  memcpy(o, s->msgs[0].origin4, 4); seq = s->msgs[0].seq;
  if (s->msgs[0].mine) return;                                       /* the board's own alert never rings the board */
  show_alert(&s->msgs[0]); relay_display_wake(); relay_alarm_start(25);
}
static void refresh_cb(lv_timer_t *t) {
  relay_status_t s; relay_status_get(&s);
  check_new_alert(&s);
  static bool mic_seen;
  bool mic_now = relay_audio_mic_active(), mic_changed = mic_now != mic_seen; mic_seen = mic_now;
  bool changed = !s_have_prev || memcmp(&s, &s_prev, sizeof s);
  bool live = (s_scr == SCR_HOME || s_scr == SCR_DEVICE || s_scr == SCR_LINK || s_scr == SCR_VOICE) &&
              (esp_timer_get_time() - s_last_render_us) >= 2000000;   /* battery, uptime, memory, temperature, ages */
  if (!changed && !live && !mic_changed) return;
  lv_indev_t *in = lv_indev_get_next(NULL); if (in && lv_indev_get_state(in) == LV_INDEV_STATE_PRESSED) return;   /* never rebuild under a finger (it would cancel a hold-to-send) */
  s_prev = s; s_have_prev = true; render(&s);
}
void relay_ui_start(void) {
  s_root = lv_screen_active(); plain(s_root); lv_obj_set_style_bg_color(s_root, lv_color_hex(C_BG), 0); lv_obj_set_style_bg_opa(s_root, LV_OPA_COVER, 0);
  lv_obj_remove_flag(s_root, LV_OBJ_FLAG_SCROLLABLE); lv_obj_set_flex_flow(s_root, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(s_root, 0, 0);
  lv_timer_create(refresh_cb, 250, NULL); refresh_cb(NULL);
}
#else
void relay_ui_start(void) {}
#endif
