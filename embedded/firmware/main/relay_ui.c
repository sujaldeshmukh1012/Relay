/* RELAY Pocket UI (design.md v3.0 s3, s4.2, s9): midnight header, warm-paper canvas, white grouped surfaces, cobalt action.
 * Light-mode tokens only. Every value shown comes from relay_status_get(); nothing is invented. Runs inside the LVGL task.
 * Screens: Home (launcher) -> Missions / Network / Messages / System. Portrait 320x480, solid fills, no animation. */
#include "sdkconfig.h"
#include "relay_esp.h"
#if CONFIG_RELAY_ENABLE_LVGL
#include "lvgl.h"
#include <stdio.h>
#include <string.h>

/* semantic tokens (light) */
#define C_BG 0xF5F4F0
#define C_SURFACE 0xFFFFFF
#define C_DIVIDER 0xDFE2E8
#define C_TEXT 0x142034
#define C_TEXT2 0x46536A
#define C_MUTED 0x58647A
#define C_ACCENT 0x244EDB
#define C_HERO 0x14223B
#define C_HERO_TEXT 0xFFFFFF
#define C_HERO_MUTED 0xC0CDE4
#define C_HERO_ACTION 0xDDE6FF
#define C_SUPPORTED 0x166B48
#define C_ATTENTION 0x865000
#define C_DANGER 0xB2263A
#define C_INFO 0x46536A

enum { SCR_HOME, SCR_MISSIONS, SCR_NETWORK, SCR_MESSAGES, SCR_SYSTEM };
static int s_scr = SCR_HOME;
static relay_status_t s_prev; static bool s_have_prev; static int s_prev_scr = -1;
static lv_obj_t *s_root;

static const char *k_health[] = { "Starting", "Ready", "Discovering", "Connecting", "Authenticating", "Exchanging", "Disconnected", "Degraded",
                                  "Storage constrained", "Incompatible", "Faulted" };
static const char *k_session[] = { "Disconnected", "Connected", "Hello exchanged", "Version selected", "Authenticating", "Authenticated", "Authorized",
                                   "Capabilities exchanged", "Limits selected", "Inventory exchanged", "Transferring", "Closing", "Closed" };
static const char *health_name(uint8_t h) { return h < 11 ? k_health[h] : "Unknown"; }
static const char *session_name(uint8_t s) { return s < 13 ? k_session[s] : "Unknown"; }

/* verification presentation (design.md s7): label + symbol + colour; colour is never the only signal */
static void verdict_view(int8_t st, const char **label, const char **sym, uint32_t *col) {
  switch (st) {
    case RELAY_S_SUPPORTED:   *label = "Supported";   *sym = LV_SYMBOL_OK;      *col = C_SUPPORTED; break;
    case RELAY_S_INCOMPLETE:  *label = "Incomplete";  *sym = "?";               *col = C_ATTENTION; break;
    case RELAY_S_BLOCKED:     *label = "Blocked";     *sym = LV_SYMBOL_CLOSE;   *col = C_DANGER;    break;
    case RELAY_S_CONFLICTED:  *label = "Conflicted";  *sym = LV_SYMBOL_SHUFFLE; *col = C_ATTENTION; break;
    case RELAY_S_STALE:       *label = "Stale";       *sym = LV_SYMBOL_REFRESH; *col = C_ATTENTION; break;
    case RELAY_S_UNSUPPORTED: *label = "Unsupported"; *sym = "i";               *col = C_INFO;      break;
    case RELAY_S_INVALID:     *label = "Invalid";     *sym = LV_SYMBOL_CLOSE;   *col = C_DANGER;    break;
    default:                  *label = "Not evaluated on this device"; *sym = "-"; *col = C_MUTED;  break;
  }
}

/* ---------- small builders ---------- */
static void plain(lv_obj_t *o) {
  lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_style_bg_opa(o, LV_OPA_TRANSP, 0); lv_obj_set_style_border_width(o, 0, 0); lv_obj_set_style_pad_all(o, 0, 0); lv_obj_set_style_radius(o, 0, 0);
}
static lv_obj_t *label(lv_obj_t *p, const char *t, const lv_font_t *f, uint32_t col) {
  lv_obj_t *l = lv_label_create(p); lv_label_set_text(l, t); lv_obj_set_style_text_font(l, f, 0); lv_obj_set_style_text_color(l, lv_color_hex(col), 0);
  lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP); lv_obj_set_width(l, LV_PCT(100)); return l;
}
static void go_cb(lv_event_t *e) { s_scr = (int)(intptr_t)lv_event_get_user_data(e); s_have_prev = false; }   /* re-rendered by the refresh timer */

static lv_obj_t *group(lv_obj_t *body) {
  lv_obj_t *g = lv_obj_create(body); lv_obj_remove_flag(g, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_width(g, LV_PCT(100)); lv_obj_set_height(g, LV_SIZE_CONTENT);
  lv_obj_set_style_bg_color(g, lv_color_hex(C_SURFACE), 0); lv_obj_set_style_bg_opa(g, LV_OPA_COVER, 0);
  lv_obj_set_style_radius(g, 12, 0); lv_obj_set_style_border_width(g, 1, 0); lv_obj_set_style_border_color(g, lv_color_hex(C_DIVIDER), 0);
  lv_obj_set_style_pad_all(g, 0, 0); lv_obj_set_flex_flow(g, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(g, 0, 0);
  return g;
}
/* One row: small caption (muted) over a primary line, optional note, optional chevron + target. */
static lv_obj_t *row(lv_obj_t *g, const char *caption, const char *primary, uint32_t pcol, const char *note, int target, bool last) {
  lv_obj_t *r = lv_obj_create(g); lv_obj_remove_flag(r, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_width(r, LV_PCT(100)); lv_obj_set_height(r, LV_SIZE_CONTENT); lv_obj_set_style_min_height(r, 56, 0);
  lv_obj_set_style_bg_opa(r, LV_OPA_TRANSP, 0); lv_obj_set_style_radius(r, 0, 0);
  lv_obj_set_style_border_width(r, last ? 0 : 1, 0); lv_obj_set_style_border_side(r, LV_BORDER_SIDE_BOTTOM, 0); lv_obj_set_style_border_color(r, lv_color_hex(C_DIVIDER), 0);
  lv_obj_set_style_pad_hor(r, 14, 0); lv_obj_set_style_pad_ver(r, 10, 0);
  lv_obj_set_flex_flow(r, LV_FLEX_FLOW_ROW); lv_obj_set_flex_align(r, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_t *c = lv_obj_create(r); plain(c); lv_obj_set_height(c, LV_SIZE_CONTENT); lv_obj_set_flex_grow(c, 1);
  lv_obj_set_flex_flow(c, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(c, 2, 0);
  if (caption) label(c, caption, &lv_font_montserrat_14, C_MUTED);
  label(c, primary, &lv_font_montserrat_16, pcol);
  if (note) label(c, note, &lv_font_montserrat_14, C_TEXT2);
  if (target >= 0) {
    lv_obj_t *ch = lv_label_create(r); lv_label_set_text(ch, LV_SYMBOL_RIGHT); lv_obj_set_style_text_color(ch, lv_color_hex(C_ACCENT), 0);
    lv_obj_add_flag(r, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(r, go_cb, LV_EVENT_CLICKED, (void *)(intptr_t)target);
    lv_obj_set_style_bg_color(r, lv_color_hex(0xEBEEF5), LV_STATE_PRESSED); lv_obj_set_style_bg_opa(r, LV_OPA_COVER, LV_STATE_PRESSED);
  }
  return r;
}
static lv_obj_t *header(const char *title, const char *status, uint32_t status_col, bool back) {
  int h = back ? 88 : 92;
  lv_obj_t *hd = lv_obj_create(s_root); plain(hd); lv_obj_set_size(hd, 320, h); lv_obj_align(hd, LV_ALIGN_TOP_LEFT, 0, 0);
  lv_obj_set_style_bg_color(hd, lv_color_hex(C_HERO), 0); lv_obj_set_style_bg_opa(hd, LV_OPA_COVER, 0);
  if (back) {
    lv_obj_t *b = lv_obj_create(hd); plain(b); lv_obj_set_size(b, 120, 44); lv_obj_align(b, LV_ALIGN_TOP_LEFT, 0, 0);
    lv_obj_add_flag(b, LV_OBJ_FLAG_CLICKABLE); lv_obj_add_event_cb(b, go_cb, LV_EVENT_CLICKED, (void *)(intptr_t)SCR_HOME);
    lv_obj_t *l = lv_label_create(b); lv_label_set_text(l, LV_SYMBOL_LEFT "  Back"); lv_obj_set_style_text_font(l, &lv_font_montserrat_16, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(C_HERO_ACTION), 0); lv_obj_align(l, LV_ALIGN_LEFT_MID, 14, 0);
  }
  lv_obj_t *t = lv_label_create(hd); lv_label_set_text(t, title); lv_obj_set_style_text_font(t, &lv_font_montserrat_24, 0);
  lv_obj_set_style_text_color(t, lv_color_hex(C_HERO_TEXT), 0); lv_obj_align(t, LV_ALIGN_TOP_LEFT, 14, back ? 46 : 14);
  if (status) {
    lv_obj_t *s = lv_label_create(hd); lv_label_set_text(s, status); lv_obj_set_style_text_font(s, &lv_font_montserrat_14, 0);
    lv_obj_set_style_text_color(s, lv_color_hex(status_col), 0); lv_obj_align(s, LV_ALIGN_TOP_LEFT, 14, 56);
  }
  return hd;
}
static lv_obj_t *body(int top, int bottom_reserved) {
  lv_obj_t *b = lv_obj_create(s_root); lv_obj_set_size(b, 320, 480 - top - bottom_reserved); lv_obj_align(b, LV_ALIGN_TOP_LEFT, 0, top);
  lv_obj_set_style_bg_opa(b, LV_OPA_TRANSP, 0); lv_obj_set_style_border_width(b, 0, 0); lv_obj_set_style_radius(b, 0, 0);
  lv_obj_set_style_pad_all(b, 12, 0); lv_obj_set_flex_flow(b, LV_FLEX_FLOW_COLUMN); lv_obj_set_style_pad_row(b, 12, 0);
  lv_obj_set_scroll_dir(b, LV_DIR_VER); return b;
}
static void footer(const char *text) {
  lv_obj_t *f = lv_obj_create(s_root); plain(f); lv_obj_set_size(f, 320, 36); lv_obj_align(f, LV_ALIGN_BOTTOM_LEFT, 0, 0);
  lv_obj_set_style_bg_color(f, lv_color_hex(C_SURFACE), 0); lv_obj_set_style_bg_opa(f, LV_OPA_COVER, 0);
  lv_obj_set_style_border_width(f, 1, 0); lv_obj_set_style_border_side(f, LV_BORDER_SIDE_TOP, 0); lv_obj_set_style_border_color(f, lv_color_hex(C_DIVIDER), 0);
  lv_obj_t *l = lv_label_create(f); lv_label_set_text(l, text); lv_obj_set_style_text_font(l, &lv_font_montserrat_14, 0);
  lv_obj_set_style_text_color(l, lv_color_hex(C_MUTED), 0); lv_obj_align(l, LV_ALIGN_LEFT_MID, 14, 0);
}
static void section(lv_obj_t *b, const char *t) { lv_obj_t *l = label(b, t, &lv_font_montserrat_16, C_TEXT); lv_obj_set_style_pad_left(l, 2, 0); }
static void empty_state(lv_obj_t *b, const char *title, const char *text) {
  lv_obj_t *g = group(b); lv_obj_set_style_pad_all(g, 16, 0); lv_obj_set_style_pad_row(g, 6, 0);
  label(g, title, &lv_font_montserrat_16, C_TEXT); label(g, text, &lv_font_montserrat_14, C_TEXT2);
}

/* ---------- screens ---------- */
static void status_line(const relay_status_t *s, char *out, size_t n, uint32_t *col) {
  *col = C_HERO_MUTED;
  if (s->health == RELAY_IS_FAULTED) { snprintf(out, n, "Fault. Open System for details"); *col = 0xFF9EAC; }
  else if (s->health == RELAY_IS_INITIALIZING) snprintf(out, n, "Starting");
  else if (s->connected) snprintf(out, n, "Linked " "\xC2\xB7" " %s", session_name(s->session_state));
  else if (s->advertising) snprintf(out, n, "Advertising " "\xC2\xB7" " Internet not used");
  else snprintf(out, n, "Not advertising " "\xC2\xB7" " Internet not used");
}
static void scr_home(const relay_status_t *s) {
  char line[64], sub[64]; uint32_t col; status_line(s, line, sizeof line, &col);
  header("Home", line, col, false);
  lv_obj_t *b = body(92, 36);
  if (!s->provisioned) {
    section(b, "Needs attention");
    lv_obj_t *g = group(b); row(g, NULL, "Workspace not provisioned", C_ATTENTION, "Send relay-provision over UART", SCR_SYSTEM, true);
  }
  lv_obj_t *g = group(b);
  int need = 0; for (int i = 0; i < s->n_contracts; i++) if (s->contracts[i].state == RELAY_S_INCOMPLETE) need++;
  if (!s->n_contracts) snprintf(sub, sizeof sub, "None received");
  else if (need) snprintf(sub, sizeof sub, "%u received " "\xC2\xB7" " %d need evidence", (unsigned)s->n_contracts, need);
  else snprintf(sub, sizeof sub, "%u received", (unsigned)s->n_contracts);
  row(g, NULL, "Missions", C_TEXT, sub, SCR_MISSIONS, false);
  if (s->connected) snprintf(sub, sizeof sub, "Linked " "\xC2\xB7" " %s", session_name(s->session_state));
  else snprintf(sub, sizeof sub, "%s", s->advertising ? "Advertising" : "Not advertising");
  row(g, NULL, "Network", C_TEXT, sub, SCR_NETWORK, false);
  row(g, NULL, "Messages", C_TEXT, "Not available yet", SCR_MESSAGES, false);
  if (s->health != RELAY_IS_READY) snprintf(sub, sizeof sub, "%s", health_name(s->health)); else snprintf(sub, sizeof sub, "Health and identity");
  row(g, NULL, "System", C_TEXT, sub, SCR_SYSTEM, true);
  snprintf(sub, sizeof sub, "%u object%s stored locally", (unsigned)s->objects, s->objects == 1 ? "" : "s"); footer(sub);
}
static void scr_missions(const relay_status_t *s) {
  header("Missions", NULL, 0, true); lv_obj_t *b = body(88, 0);
  if (!s->n_contracts) { empty_state(b, "No missions yet", "Missions arrive from a phone over Bluetooth."); return; }
  lv_obj_t *g = group(b);
  for (int i = 0; i < s->n_contracts; i++) {
    const char *lab, *sym; uint32_t col; verdict_view(s->contracts[i].state, &lab, &sym, &col);
    char cap[32], pri[64]; const uint8_t *d = s->contracts[i].id4;
    snprintf(cap, sizeof cap, "Contract %02x%02x%02x%02x", d[0], d[1], d[2], d[3]); snprintf(pri, sizeof pri, "%s  %s", sym, lab);
    row(g, cap, pri, col, NULL, -1, i == s->n_contracts - 1);
  }
  if (s->n_contracts == RELAY_UI_MAX_CONTRACTS) label(b, "Showing the first 8 contracts.", &lv_font_montserrat_14, C_MUTED);
}
static void scr_network(const relay_status_t *s) {
  header("Network", NULL, 0, true); lv_obj_t *b = body(88, 0); char t[64];
  lv_obj_t *g = group(b);
  row(g, "Bluetooth", s->connected ? "Connected to a central" : s->advertising ? "Advertising" : "Not advertising", s->advertising || s->connected ? C_TEXT : C_ATTENTION,
      s->advertising || s->connected ? NULL : "Restart the device. Advertising stopped.", -1, false);
  row(g, "Role", "Peripheral", C_TEXT, "Phones connect to this device. It does not scan.", -1, false);
  row(g, "Session", session_name(s->session_state), C_TEXT, NULL, -1, false);
  snprintf(t, sizeof t, "%u", (unsigned)s->stored);
  row(g, "Objects stored this session", t, C_TEXT, "Stored by this device. Not a delivery receipt.", -1, true);
}
static void scr_messages(const relay_status_t *s) {
  header("Messages", NULL, 0, true); lv_obj_t *b = body(88, 0);
  empty_state(b, "Messages aren't available yet", "This device does not store or send messages in this build.");
}
static void scr_system(const relay_status_t *s) {
  header("System", NULL, 0, true); lv_obj_t *b = body(88, 0); char t[64];
  lv_obj_t *g = group(b);
  row(g, "Protocol", "MIP-1 " "\xC2\xB7" " core v1.0.1", C_TEXT, NULL, -1, false);
  row(g, "Node", health_name(s->health), s->health == RELAY_IS_READY ? C_SUPPORTED : s->health == RELAY_IS_FAULTED ? C_DANGER : C_ATTENTION,
      s->health == RELAY_IS_FAULTED ? "Not advertising. Restart the device." : NULL, -1, false);
  const uint8_t *d = s->device_id8;
  snprintf(t, sizeof t, "%02x%02x%02x%02x%02x%02x%02x%02x", d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
  row(g, "Identity", "Initialized", C_TEXT, t, -1, false);
  row(g, "Workspace", s->provisioned ? "Trusted" : "Enrollment needed", s->provisioned ? C_TEXT : C_ATTENTION,
      s->provisioned ? NULL : "Send relay-provision over UART to join a workspace.", -1, false);
  row(g, "Bluetooth", s->connected ? "Connected" : s->advertising ? "Advertising" : "Not advertising", C_TEXT, NULL, -1, false);
  snprintf(t, sizeof t, "%u of %u objects", (unsigned)s->objects, (unsigned)RELAY_STORE_MAX_OBJECTS);
  row(g, "Storage", t, C_TEXT, NULL, -1, false);
  row(g, "Verification", "Bounded MIP-1 evaluator", C_TEXT, NULL, -1, false);
  row(g, "Internet", "Not used by this device", C_TEXT, NULL, -1, false);
  row(g, "AI", "Not available", C_TEXT, NULL, -1, true);
}

/* ---------- render / refresh ---------- */
static void render(const relay_status_t *s) {
  int16_t keep = 0; lv_obj_t *old = lv_obj_get_child_count(s_root) > 1 ? lv_obj_get_child(s_root, 1) : NULL;
  if (old && s_prev_scr == s_scr) keep = (int16_t)lv_obj_get_scroll_y(old);
  lv_obj_clean(s_root);
  switch (s_scr) { case SCR_MISSIONS: scr_missions(s); break; case SCR_NETWORK: scr_network(s); break; case SCR_MESSAGES: scr_messages(s); break;
                   case SCR_SYSTEM: scr_system(s); break; default: scr_home(s); }
  if (keep > 0 && lv_obj_get_child_count(s_root) > 1) lv_obj_scroll_to_y(lv_obj_get_child(s_root, 1), keep, LV_ANIM_OFF);
  s_prev_scr = s_scr;
}
static void refresh_cb(lv_timer_t *t) {
  relay_status_t s; relay_status_get(&s);
  if (s_have_prev && !memcmp(&s, &s_prev, sizeof s)) return;     /* redraw only on real change */
  s_prev = s; s_have_prev = true; render(&s);
}
void relay_ui_start(void) {
  s_root = lv_screen_active(); plain(s_root); lv_obj_set_style_bg_color(s_root, lv_color_hex(C_BG), 0); lv_obj_set_style_bg_opa(s_root, LV_OPA_COVER, 0);
  lv_obj_remove_flag(s_root, LV_OBJ_FLAG_SCROLLABLE);
  lv_timer_create(refresh_cb, 250, NULL); refresh_cb(NULL);
}
#else
void relay_ui_start(void) {}
#endif
