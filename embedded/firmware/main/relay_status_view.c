/* Optional LVGL status view -- LOWEST PRIORITY STUB. STATUS: UNBUILT / UNTESTED.
 * Compiled only with CONFIG_RELAY_ENABLE_LVGL; the board port must provide the LVGL component and display driver. Without the
 * flag this file only keeps the last status snapshot, so protocol operation never depends on a display (spec/08 s2: display optional). */
#include "relay_esp.h"
#include <string.h>

static relay_status_t s_last;
void relay_status_update(const relay_status_t *s) { s_last = *s; }

#if CONFIG_RELAY_ENABLE_LVGL
#include "lvgl.h"
#include "esp_timer.h"
static lv_obj_t *s_label;
static void refresh_cb(lv_timer_t *t) {
  static const char *hn[] = { "INITIALIZING", "READY", "DISCOVERING", "CONNECTING", "AUTHENTICATING", "EXCHANGING", "DISCONNECTED", "DEGRADED", "STORAGE_CONSTRAINED", "INCOMPATIBLE", "FAULTED" };
  lv_label_set_text_fmt(s_label, "RELAY MIP-1\n%s\nsession:%d %s\nobjects:%u stored:%u", s_last.health < 11 ? hn[s_last.health] : "?", s_last.session_state,
                        s_last.connected ? "linked" : "idle", (unsigned)s_last.objects, (unsigned)s_last.stored);
}
void relay_status_view_start(void) {
  s_label = lv_label_create(lv_scr_act()); lv_label_set_text(s_label, "RELAY"); lv_obj_align(s_label, LV_ALIGN_TOP_LEFT, 4, 4);
  lv_timer_create(refresh_cb, 500, NULL);   /* requires lv_init + display registration done by the board port before app_main reaches here */
}
#else
void relay_status_view_start(void) {}
#endif
