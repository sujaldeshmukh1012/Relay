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

enum { SCR_HOME, SCR_MISSIONS, SCR_LINK, SCR_DEVICE, SCR_WORKSPACE };
static int s_scr = SCR_HOME;
static relay_status_t s_prev; static bool s_have_prev; static int s_prev_scr = -1; static int64_t s_last_render_us;
static lv_obj_t *s_root;
static temperature_sensor_handle_t s_tsens;

/* ---------- plain-language names ---------- */
static const char *k_health[] = { "Starting", "Ready", "Discovering", "Connecting", "Authenticating", "Exchanging", "Disconnected", "Degraded", "Storage full", "Incompatible", "Fault" };
static const char *health_name(uint8_t h) { return h < 11 ? k_health[h] : "Unknown"; }
static const char *session_title(uint8_t s) {
  switch (s) {
    case RELAY_SS_CONNECTED: return "Link open";
    case RELAY_SS_HELLO_EXCHANGED: case RELAY_SS_VERSION_SELECTED: return "Introducing devices";
    case RELAY_SS_AUTHENTICATING: return "Verifying identity";
    case RELAY_SS_AUTHENTICATED: case RELAY_SS_AUTHORIZED: return "Trusted";
    case RELAY_SS_CAPABILITIES_EXCHANGED: case RELAY_SS_LIMITS_SELECTED: return "Agreeing limits";
    case RELAY_SS_INVENTORY_EXCHANGED: return "Comparing contents";
    case RELAY_SS_TRANSFERRING: return "Exchanging objects";
    case RELAY_SS_CLOSING: case RELAY_SS_CLOSED: return "Session ended";
    default: return "Not linked";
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
    case RELAY_S_SUPPORTED:   *label = "Supported";   *sym = LV_SYMBOL_OK;      *col = C_SUPPORTED; *meaning = "All requirements met by accepted evidence."; break;
    case RELAY_S_INCOMPLETE:  *label = "Incomplete";  *sym = "?";               *col = C_ATTENTION; *meaning = "Some required evidence is still missing."; break;
    case RELAY_S_BLOCKED:     *label = "Blocked";     *sym = LV_SYMBOL_CLOSE;   *col = C_DANGER;    *meaning = "A requirement failed or a blocker applies."; break;
    case RELAY_S_CONFLICTED:  *label = "Conflicted";  *sym = LV_SYMBOL_SHUFFLE; *col = C_ATTENTION; *meaning = "Trusted sources contradict each other."; break;
    case RELAY_S_STALE:       *label = "Stale";       *sym = LV_SYMBOL_REFRESH; *col = C_ATTENTION; *meaning = "Evidence is too old to count."; break;
    case RELAY_S_UNSUPPORTED: *label = "Unsupported"; *sym = "i";               *col = C_INFO;      *meaning = "This device cannot evaluate part of it."; break;
    case RELAY_S_INVALID:     *label = "Invalid";     *sym = LV_SYMBOL_CLOSE;   *col = C_DANGER;    *meaning = "The contract failed validation."; break;
    default:                  *label = "Not checked"; *sym = "-";               *col = C_MUTED;     *meaning = "Not evaluated on this device yet."; break;
  }
}
static void fmt_dur(char *o, size_t n, uint32_t s) {
  if (s < 60) snprintf(o, n, "%u s", (unsigned)s); else if (s < 3600) snprintf(o, n, "%u min", (unsigned)(s / 60));
  else snprintf(o, n, "%u h %u min", (unsigned)(s / 3600), (unsigned)((s % 3600) / 60));
}
static void hex8(char *o, const uint8_t *b, int n) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02X", b[i]); }
static uint32_t uptime_s(void) { return (uint32_t)(esp_timer_get_time() / 1000000); }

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
static void footer(const char *text) {
  lv_obj_t *f = lv_obj_create(s_root); plain(f); lv_obj_set_size(f, 320, 32);
  lv_obj_set_style_bg_color(f, lv_color_hex(C_SURFACE), 0); lv_obj_set_style_bg_opa(f, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(f, 1, 0); lv_obj_set_style_border_side(f, LV_BORDER_SIDE_TOP, 0); lv_obj_set_style_border_color(f, lv_color_hex(C_DIVIDER), 0);
  lv_obj_t *l = lv_label_create(f); lv_label_set_text(l, text); lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0); lv_obj_set_style_text_color(l, lv_color_hex(C_MUTED), 0); lv_obj_align(l, LV_ALIGN_LEFT_MID, 14, 0);
}
static void section(lv_obj_t *b, const char *t) { lv_obj_t *l = label(b, t, &lv_font_montserrat_16, C_TEXT); lv_obj_set_style_pad_left(l, 2, 0); }
static void empty_state(lv_obj_t *b, const char *title, const char *text) {
  lv_obj_t *g = group(b); lv_obj_set_style_pad_all(g, 16, 0); lv_obj_set_style_pad_row(g, 6, 0);
  label(g, title, &lv_font_montserrat_16, C_TEXT); label(g, text, &lv_font_montserrat_14, C_TEXT2);
}
static void tile(lv_obj_t *row, const char *icon, uint32_t tint, const char *value, const char *lab) {
  lv_obj_t *t = lv_obj_create(row); lv_obj_remove_flag(t, LV_OBJ_FLAG_SCROLLABLE); lv_obj_set_size(t, 142, 92);
  lv_obj_set_style_bg_color(t, lv_color_hex(C_SURFACE), 0); lv_obj_set_style_bg_opa(t, LV_OPA_COVER, 0); lv_obj_set_style_radius(t, 14, 0);
  lv_obj_set_style_border_width(t, 1, 0); lv_obj_set_style_border_color(t, lv_color_hex(C_DIVIDER), 0); lv_obj_set_style_pad_all(t, 10, 0);
  lv_obj_t *ic = lv_obj_create(t); plain(ic); lv_obj_set_size(ic, 26, 26); lv_obj_set_style_radius(ic, 8, 0); lv_obj_align(ic, LV_ALIGN_TOP_LEFT, 0, 0);
  lv_obj_set_style_bg_color(ic, lv_color_hex(tint), 0); lv_obj_set_style_bg_opa(ic, LV_OPA_COVER, 0);
  lv_obj_t *il = lv_label_create(ic); lv_label_set_text(il, icon); lv_obj_set_style_text_color(il, lv_color_white(), 0); lv_obj_center(il);
  lv_obj_t *v = lv_label_create(t); lv_label_set_text(v, value); lv_obj_set_style_text_font(v, &lv_font_montserrat_20, 0); lv_obj_set_style_text_color(v, lv_color_hex(C_TEXT), 0); lv_obj_align(v, LV_ALIGN_TOP_RIGHT, 0, 0);
  lv_obj_t *l = lv_label_create(t); lv_label_set_text(l, lab); lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0); lv_obj_set_style_text_color(l, lv_color_hex(C_TEXT2), 0); lv_obj_align(l, LV_ALIGN_BOTTOM_LEFT, 0, 0);
}

/* ---------- screens ---------- */
static void scr_home(const relay_status_t *s) {
  char title[40], sub[72], ws[20], up[24], a[16], tmp[32];
  uint32_t subcol = C_HERO_MUTED; fmt_dur(up, sizeof up, uptime_s());
  if (s->health == RELAY_IS_FAULTED) { snprintf(title, sizeof title, "Fault"); snprintf(sub, sizeof sub, "Not advertising. Restart the device."); subcol = 0xFF9EAC; }
  else if (!s->provisioned) { snprintf(title, sizeof title, "Needs setup"); snprintf(sub, sizeof sub, "Send relay-provision over USB to join a workspace."); subcol = 0xFFD28B; }
  else if (s->connected) { snprintf(title, sizeof title, "%s", session_title(s->session_state)); hex8(a, s->peer8, 2); snprintf(sub, sizeof sub, s->has_peer ? "Linked to %s...  up %s" : "Phone linked, not verified yet.  up %s", a, up); }
  else if (s->advertising) { snprintf(title, sizeof title, "Visible to phones"); hex8(ws, s->ws8, 4); snprintf(sub, sizeof sub, "Workspace %s  up %s", ws, up); }
  else { snprintf(title, sizeof title, "Not visible"); snprintf(sub, sizeof sub, "Bluetooth advertising is off."); }
  header("RELAY POCKET", title, sub, subcol, false);
  lv_obj_t *b = body(124, 32);
  if (!s->provisioned || s->health != RELAY_IS_READY || (s->log_cap && s->log_used * 10 >= s->log_cap * 9)) {
    section(b, "Needs attention"); lv_obj_t *g = group(b);
    if (s->health != RELAY_IS_READY) nav_row(g, LV_SYMBOL_WARNING, C_DANGER, health_name(s->health), "Open Device for details", SCR_DEVICE, true);
    else if (!s->provisioned) nav_row(g, LV_SYMBOL_WARNING, C_ATTENTION, "Workspace not set up", "See Workspace for the steps", SCR_WORKSPACE, true);
    else nav_row(g, LV_SYMBOL_WARNING, C_ATTENTION, "Storage almost full", "Older data cannot be freed yet", SCR_DEVICE, true);
  }
  lv_obj_t *tiles = lv_obj_create(b); plain(tiles); lv_obj_set_width(tiles, LV_PCT(100)); lv_obj_set_height(tiles, LV_SIZE_CONTENT);
  lv_obj_set_flex_flow(tiles, LV_FLEX_FLOW_ROW_WRAP); lv_obj_set_style_pad_row(tiles, 12, 0); lv_obj_set_style_pad_column(tiles, 12, 0);
  snprintf(tmp, sizeof tmp, "%u", (unsigned)s->n_contract); tile(tiles, LV_SYMBOL_LIST, C_ACCENT, tmp, "missions");
  snprintf(tmp, sizeof tmp, "%u", (unsigned)s->n_evidence); tile(tiles, LV_SYMBOL_FILE, C_SIGNAL, tmp, "evidence records");
  snprintf(tmp, sizeof tmp, "%u/%u", (unsigned)s->objects, (unsigned)RELAY_STORE_MAX_OBJECTS); tile(tiles, LV_SYMBOL_DRIVE, C_INFO, tmp, "objects stored");
  if (s->last_stored_s) { char d[24]; uint32_t u = uptime_s(); fmt_dur(d, sizeof d, u > s->last_stored_s ? u - s->last_stored_s : 0); snprintf(tmp, sizeof tmp, "%s", d); } else snprintf(tmp, sizeof tmp, "none");
  tile(tiles, LV_SYMBOL_REFRESH, C_ATTENTION, tmp, s->last_stored_s ? "since last object" : "objects since boot");
  lv_obj_t *g = group(b);
  char sub1[48], sub2[48], sub3[48];
  int v_ok = 0, v_inc = 0; for (int i = 0; i < s->n_contracts; i++) { if (s->contracts[i].state == RELAY_S_SUPPORTED) v_ok++; else if (s->contracts[i].state == RELAY_S_INCOMPLETE) v_inc++; }
  int v_unk = 0; for (int i = 0; i < s->n_contracts; i++) if (s->contracts[i].state < 0) v_unk++;
  if (!s->n_contract) snprintf(sub1, sizeof sub1, "None received yet");
  else if (v_unk == s->n_contracts) snprintf(sub1, sizeof sub1, "Checking %u missions...", (unsigned)s->n_contract);
  else snprintf(sub1, sizeof sub1, "%d supported, %d incomplete%s", v_ok, v_inc, v_unk ? ", checking more" : "");
  snprintf(sub2, sizeof sub2, "%s", s->connected ? session_title(s->session_state) : s->advertising ? "Visible, waiting for a phone" : "Not advertising");
  snprintf(sub3, sizeof sub3, "Memory, temperature, storage");
  nav_row(g, LV_SYMBOL_LIST, C_ACCENT, "Missions", sub1, SCR_MISSIONS, false);
  nav_row(g, LV_SYMBOL_BLUETOOTH, C_SIGNAL, "Link", sub2, SCR_LINK, false);
  nav_row(g, LV_SYMBOL_SETTINGS, C_INFO, "Device", sub3, SCR_DEVICE, false);
  nav_row(g, LV_SYMBOL_OK, s->provisioned ? C_SUPPORTED : C_ATTENTION, "Workspace", s->provisioned ? "Trusted members and keys" : "Not set up", SCR_WORKSPACE, true);
  footer("Bluetooth LE only. Internet is never used.");
}
static void scr_missions(const relay_status_t *s) {
  char sub[64]; int ok = 0, inc = 0, unk = 0;
  for (int i = 0; i < s->n_contracts; i++) { int8_t st = s->contracts[i].state; if (st == RELAY_S_SUPPORTED) ok++; else if (st == RELAY_S_INCOMPLETE) inc++; else if (st < 0) unk++; }
  snprintf(sub, sizeof sub, s->n_contract ? "%d supported, %d incomplete, %d not checked" : "Missions arrive from a phone.", ok, inc, unk);
  header(NULL, "Missions", sub, C_HERO_MUTED, true); lv_obj_t *b = body(84, 0);
  if (!s->n_contract) { empty_state(b, "No missions yet", "Connect a phone that holds missions. They are copied here over Bluetooth and checked on this device."); return; }
  lv_obj_t *g = group(b);
  for (int i = 0; i < s->n_contracts; i++) {
    const char *lab, *sym, *mean; uint32_t col; verdict_view(s->contracts[i].state, &lab, &sym, &col, &mean);
    char cap[32], pri[48]; const uint8_t *d = s->contracts[i].id4; snprintf(cap, sizeof cap, "Mission %02X%02X%02X%02X", d[0], d[1], d[2], d[3]); snprintf(pri, sizeof pri, "%s  %s", sym, lab);
    kv(g, cap, pri, col, mean, i == s->n_contracts - 1);
  }
  if (s->n_contract > s->n_contracts) { char t[48]; snprintf(t, sizeof t, "Showing %u of %u missions.", (unsigned)s->n_contracts, (unsigned)s->n_contract); label(b, t, &lv_font_montserrat_12, C_MUTED); }
}
static void scr_link(const relay_status_t *s) {
  char sub[64]; snprintf(sub, sizeof sub, "%s", s->connected ? session_title(s->session_state) : s->advertising ? "Visible. Waiting for a phone to connect." : "Not advertising");
  header(NULL, "Link", sub, s->connected ? C_HERO_SIGNAL : C_HERO_MUTED, true); lv_obj_t *b = body(84, 0);
  static const char *steps[] = { "Link open", "Verify identity", "Check trust", "Agree limits", "Compare contents", "Exchange objects" };
  int stage = s->connected ? session_stage(s->session_state) : -1;
  section(b, "Session steps"); lv_obj_t *g = group(b); s_key_w = 200;
  for (int i = 0; i < 6; i++) {
    const char *sym = i < stage ? LV_SYMBOL_OK : i == stage ? LV_SYMBOL_PLAY : "-"; uint32_t col = i < stage ? C_SUPPORTED : i == stage ? C_SIGNAL : C_MUTED;
    char t[40]; snprintf(t, sizeof t, "%s  %s", sym, steps[i]); kv(g, t, i < stage ? "done" : i == stage ? "now" : "", col, NULL, i == 5);
  }
  s_key_w = 112;
  section(b, "Connection"); lv_obj_t *c = group(b); char t[48];
  kv(c, "Bluetooth", s->connected ? "Connected" : s->advertising ? "Advertising" : "Off", s->connected ? C_SIGNAL : s->advertising ? C_TEXT : C_DANGER, "This device waits for phones. It never scans.", false);
  if (s->has_peer) { char a[20]; hex8(a, s->peer8, 8); kv(c, "Phone ID", a, C_TEXT, "Verified workspace member", false); } else kv(c, "Phone ID", s->connected ? "not verified yet" : "none", C_MUTED, NULL, false);
  if (s->rssi_ok) { const char *q = s->rssi >= -55 ? "Excellent" : s->rssi >= -67 ? "Good" : s->rssi >= -80 ? "Fair" : "Weak"; snprintf(t, sizeof t, "%s, %d dBm", q, (int)s->rssi); kv(c, "Signal", t, C_TEXT, "Strength, not distance.", false); }
  else kv(c, "Signal", "n/a", C_MUTED, NULL, false);
  snprintf(t, sizeof t, "%u bytes", (unsigned)s->att); kv(c, "Packet size", s->connected ? t : "n/a", C_TEXT, NULL, false);
  snprintf(t, sizeof t, "%u saved, %u refused", (unsigned)s->stored, (unsigned)s->rejected); kv(c, "This session", s->connected ? t : "n/a", s->rejected ? C_ATTENTION : C_TEXT, "Objects received from the phone.", true);
}
static void scr_device(const relay_status_t *s) {
  header(NULL, "Device", "Live readings from this board", C_HERO_MUTED, true); lv_obj_t *b = body(84, 0);
  char t[64], u[24], id[20], mac[24]; uint8_t m[6] = { 0 }; esp_read_mac(m, ESP_MAC_BT); snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]); hex8(id, s->device_id8, 8);
  esp_chip_info_t ci; esp_chip_info(&ci); uint32_t fl = 0; esp_flash_get_size(NULL, &fl);
  lv_obj_t *g = group(b);
  kv(g, "Device ID", id, C_TEXT, "Identity key fingerprint.", false);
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
  unsigned pct = s->log_cap ? (unsigned)((uint64_t)s->log_used * 100 / s->log_cap) : 0;
  snprintf(t, sizeof t, "%u of %u objects", (unsigned)s->objects, (unsigned)RELAY_STORE_MAX_OBJECTS); { char n3[96]; snprintf(n3, sizeof n3, "Log is %u%% full (%u of %u KB). No compaction yet.", pct, (unsigned)(s->log_used / 1024), (unsigned)(s->log_cap / 1024)); kv(g, "Storage", t, pct >= 90 ? C_ATTENTION : C_TEXT, n3, false); }
  const esp_app_desc_t *d = esp_app_get_description(); snprintf(t, sizeof t, "%.20s", d->version); { char n4[48]; snprintf(n4, sizeof n4, "Built %.11s", d->date); kv(g, "Firmware", t, C_TEXT, n4, false); }
  kv(g, "Node state", health_name(s->health), s->health == RELAY_IS_READY ? C_SUPPORTED : C_DANGER, NULL, true);
}
static void scr_workspace(const relay_status_t *s) {
  header(NULL, "Workspace", s->provisioned ? "This device trusts one workspace" : "No workspace yet", s->provisioned ? C_HERO_MUTED : 0xFFD28B, true); lv_obj_t *b = body(84, 0);
  if (!s->provisioned) { empty_state(b, "Not set up", "1. Make a credential with relay-tool provision-blob.\n2. Send it with provision_esp32.py over USB.\nThen this screen shows the workspace and its members."); return; }
  char t[40]; lv_obj_t *g = group(b);
  kv(g, "Status", "Trusted", C_SUPPORTED, "Only devices with a credential signed by the authority are accepted.", false);
  hex8(t, s->ws8, 8); kv(g, "Workspace ID", t, C_TEXT, NULL, false);
  hex8(t, s->auth8, 8); kv(g, "Authority", t, C_TEXT, "Key that signs every credential.", false);
  snprintf(t, sizeof t, "%u", (unsigned)s->policy_epoch); kv(g, "Policy epoch", t, C_TEXT, "Raised by signed workspace updates.", false);
  snprintf(t, sizeof t, "%u", (unsigned)s->n_members); kv(g, "Known members", t, C_TEXT, NULL, true);
  if (s->n_members) {
    section(b, "Members"); lv_obj_t *m = group(b);
    int shown = s->n_members < RELAY_UI_MAX_MEMBERS ? s->n_members : RELAY_UI_MAX_MEMBERS;
    for (int i = 0; i < shown; i++) {
      char k[24], r[48]; const uint8_t *id = s->members[i].id4; uint32_t ro = s->members[i].roles;
      snprintf(k, sizeof k, "%02X%02X%02X%02X", id[0], id[1], id[2], id[3]);
      snprintf(r, sizeof r, "%s%s%s%s", (ro & 0x01) ? "carry " : "", (ro & 0x02) ? "verify " : "", (ro & 0x08) ? "approve " : "", (ro & 0x10) ? "evidence" : "");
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
  switch (s_scr) { case SCR_MISSIONS: scr_missions(s); break; case SCR_LINK: scr_link(s); break; case SCR_DEVICE: scr_device(s); break; case SCR_WORKSPACE: scr_workspace(s); break; default: scr_home(s); }
  if (keep > 0 && s_body) lv_obj_scroll_to_y(s_body, keep, LV_ANIM_OFF);
  s_prev_scr = s_scr; s_last_render_us = esp_timer_get_time();
}
static void refresh_cb(lv_timer_t *t) {
  relay_status_t s; relay_status_get(&s);
  bool changed = !s_have_prev || memcmp(&s, &s_prev, sizeof s);
  bool live = (s_scr == SCR_DEVICE || s_scr == SCR_LINK || s_scr == SCR_HOME) && (esp_timer_get_time() - s_last_render_us) >= 2000000;   /* uptime, memory, temperature, ages */
  if (!changed && !live) return;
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
