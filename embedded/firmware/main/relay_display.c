/* Display + touch + LVGL task for the LCDwiki 4.0inch ESP32-S3 Display (ES3C40P).
 * ST7796S 320x480 over 4-wire SPI; FT6336U capacitive touch over I2C. Pins from the vendor wiki:
 *   LCD  CS=10 D/C=46 SCK=12 MOSI=11 (MISO 13 unused) BL=45; LCD reset is tied to the chip EN line (no GPIO).
 *   Touch SDA=16 SCL=15 RST=18 INT=17 (INT not used: polled).
 * STATUS: compiled only. Orientation (MADCTL) and touch axis mapping are UNVERIFIED on hardware; adjust the macros below if the
 * image is mirrored or taps land in the wrong place. Init sequence follows the vendor ST7796_Init.txt. */
#include "sdkconfig.h"
#include "relay_esp.h"
#if CONFIG_RELAY_ENABLE_LVGL
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "driver/gpio.h"
#include "driver/ledc.h"
#include "driver/spi_master.h"
#include "driver/i2c_master.h"
#include "esp_lcd_panel_io.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdlib.h>
#include "lvgl.h"
#include "draw/sw/lv_draw_sw.h"

#define PIN_CS 10
#define PIN_DC 46
#define PIN_SCK 12
#define PIN_MOSI 11
#define PIN_BL 45
#define PIN_TP_RST 18
#define LCD_W 320
#define LCD_H 480
#define MADCTL_PORTRAIT 0x48          /* MX | BGR, vendor init default */
#define TOUCH_SWAP_XY 0
#define TOUCH_FLIP_X 0
#define TOUCH_FLIP_Y 0
#define BUF_LINES 10

static const char *TAG = "relay_display";
static esp_lcd_panel_io_handle_t s_io;
static i2c_master_dev_handle_t s_tp;
static lv_display_t *s_disp;
static volatile uint32_t s_touch_reads, s_touch_errors;
static volatile int s_touch_x, s_touch_y;

void relay_ui_start(void);   /* relay_ui.c, called from the LVGL task */

/* ---- power: backlight PWM, dim, panel sleep, wake ---- */
#define DIM_AFTER_MS 20000
#define SLEEP_AFTER_MS 45000
static bool s_sleeping, s_dimmed, s_swallow;
static uint16_t s_alert_seen;
static void bl_set(int pct) {
  static bool init; if (!init) {
    ledc_timer_config_t t = { .speed_mode = LEDC_LOW_SPEED_MODE, .duty_resolution = LEDC_TIMER_8_BIT, .timer_num = LEDC_TIMER_0, .freq_hz = 2000, .clk_cfg = LEDC_AUTO_CLK }; ledc_timer_config(&t);
    ledc_channel_config_t c = { .gpio_num = PIN_BL, .speed_mode = LEDC_LOW_SPEED_MODE, .channel = LEDC_CHANNEL_0, .timer_sel = LEDC_TIMER_0, .duty = 0, .hpoint = 0 }; ledc_channel_config(&c); init = true;
  }
  ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0, (uint32_t)(pct * 255 / 100)); ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0);
}
static void cmd(uint8_t c, const uint8_t *d, size_t n) { esp_lcd_panel_io_tx_param(s_io, c, d, n); }
#define CMD(c, ...) do { const uint8_t _d[] = { __VA_ARGS__ }; cmd(c, _d, sizeof _d); } while (0)
#define CMD0(c) cmd(c, NULL, 0)

static void st7796_init(void) {
  CMD(0xF0, 0xC3); CMD(0xF0, 0x96); CMD(0x36, MADCTL_PORTRAIT); CMD(0x3A, 0x05);
  CMD(0xB0, 0x80); CMD(0xB6, 0x00, 0x02); CMD(0xB5, 0x02, 0x03, 0x00, 0x04); CMD(0xB1, 0x80, 0x10); CMD(0xB4, 0x00);
  CMD(0xB7, 0xC6); CMD(0xC5, 0x1C); CMD(0xE4, 0x31); CMD(0xE8, 0x40, 0x8A, 0x00, 0x00, 0x29, 0x19, 0xA5, 0x33); CMD(0xC2, 0xA7);
  CMD(0xE0, 0xF0, 0x09, 0x13, 0x12, 0x12, 0x2B, 0x3C, 0x44, 0x4B, 0x1B, 0x18, 0x17, 0x1D, 0x21);
  CMD(0xE1, 0xF0, 0x09, 0x13, 0x0C, 0x0D, 0x27, 0x3B, 0x44, 0x4D, 0x0B, 0x17, 0x17, 0x1D, 0x21);
  CMD0(0x21);                                   /* display inversion on (IPS panel) */
  CMD(0xF0, 0x3C); CMD(0xF0, 0x69);
  CMD0(0x13); CMD0(0x11); vTaskDelay(pdMS_TO_TICKS(120)); CMD0(0x29); vTaskDelay(pdMS_TO_TICKS(20));
}

static bool color_done(esp_lcd_panel_io_handle_t io, esp_lcd_panel_io_event_data_t *e, void *ctx) {
  lv_display_flush_ready((lv_display_t *)ctx); return false;
}
static void flush_cb(lv_display_t *d, const lv_area_t *a, uint8_t *px) {
  uint32_t w = a->x2 - a->x1 + 1, h = a->y2 - a->y1 + 1;
  lv_draw_sw_rgb565_swap(px, w * h);           /* SPI is big-endian RGB565 */
  CMD(0x2A, (uint8_t)(a->x1 >> 8), (uint8_t)a->x1, (uint8_t)(a->x2 >> 8), (uint8_t)a->x2);
  CMD(0x2B, (uint8_t)(a->y1 >> 8), (uint8_t)a->y1, (uint8_t)(a->y2 >> 8), (uint8_t)a->y2);
  esp_lcd_panel_io_tx_color(s_io, 0x2C, px, w * h * 2);   /* color_done -> flush_ready */
}

/* Touch debounce: the FT6336 reports short noise spikes (and 2-finger glitches). A press counts only after TOUCH_CONFIRM consecutive
 * samples that stay within TOUCH_JITTER_PX (just enough to drop one-sample spikes); release is immediate. */
#define TOUCH_CONFIRM 2            /* a lone 1-sample spike is rejected; anything longer counts */
#define TOUCH_RELEASE_CONFIRM 1    /* release is immediate */
#define TOUCH_JITTER_PX 20
static void touch_read_cb(lv_indev_t *i, lv_indev_data_t *data) {
  static int down_n, up_n, fx, fy, lx, ly; static bool pressed;
  uint8_t reg = 0x02, b[5]; bool raw = false; int x = 0, y = 0;
  esp_err_t touch_rc = s_tp ? i2c_master_transmit_receive(s_tp, &reg, 1, b, sizeof b, 20) : ESP_ERR_INVALID_STATE;
  s_touch_reads++; if (touch_rc != ESP_OK) s_touch_errors++;
  if (touch_rc == ESP_OK && ((b[0] & 0x0F) == 1 || (b[0] & 0x0F) == 2)) {   /* first point is used; a large finger can report 2 */
    x = ((b[1] & 0x0F) << 8) | b[2]; y = ((b[3] & 0x0F) << 8) | b[4]; raw = true;
#if TOUCH_SWAP_XY
    { int t = x; x = y; y = t; }
#endif
#if TOUCH_FLIP_X
    x = LCD_W - 1 - x;
#endif
#if TOUCH_FLIP_Y
    y = LCD_H - 1 - y;
#endif
    if (x < 0) { x = 0; }
    if (x >= LCD_W) { x = LCD_W - 1; }
    if (y < 0) { y = 0; }
    if (y >= LCD_H) { y = LCD_H - 1; }
    s_touch_x = x; s_touch_y = y;
  }
  if (raw) {
    up_n = 0;
    if (!pressed) {
      if (down_n == 0 || abs(x - fx) > TOUCH_JITTER_PX || abs(y - fy) > TOUCH_JITTER_PX) { down_n = 1; fx = x; fy = y; } else down_n++;
      if (down_n >= TOUCH_CONFIRM) { pressed = true; lx = fx; ly = fy; }
    } else { lx = x; ly = y; }
  } else {
    down_n = 0;
    if (pressed && ++up_n >= TOUCH_RELEASE_CONFIRM) { pressed = false; up_n = 0; }
  }
  if (s_swallow) { if (!pressed && !raw) s_swallow = false; data->state = LV_INDEV_STATE_RELEASED; data->point.x = lx; data->point.y = ly; return; }   /* the touch that woke the screen is not a button press */
  data->point.x = lx; data->point.y = ly; data->state = pressed ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
}
static uint32_t tick_cb(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

static bool touch_down_raw(void) { uint8_t reg = 0x02, b[5]; return s_tp && i2c_master_transmit_receive(s_tp, &reg, 1, b, sizeof b, 10) == ESP_OK && (b[0] & 0x0F) > 0; }
void relay_display_sleep(void) { if (s_sleeping) return; s_sleeping = true; bl_set(0); CMD0(0x28); CMD0(0x10); }
static void display_wake(void) {
  if (!s_sleeping && !s_dimmed) return;
  if (s_sleeping) { CMD0(0x11); vTaskDelay(pdMS_TO_TICKS(120)); CMD0(0x29); s_swallow = true; lv_obj_invalidate(lv_screen_active()); }
  s_sleeping = false; s_dimmed = false; bl_set(100); lv_display_trigger_activity(s_disp);
}
void relay_display_wake(void) { display_wake(); }
bool relay_display_sleeping(void) { return s_sleeping; }
bool relay_display_touch_status(uint32_t *reads, uint32_t *errors, int *x, int *y) {
  if (reads) *reads = s_touch_reads;
  if (errors) *errors = s_touch_errors;
  if (x) *x = s_touch_x;
  if (y) *y = s_touch_y;
  return s_tp != NULL;
}

static void display_task(void *arg) {
  /* backlight on */
  /* SPI + panel IO */
  spi_bus_config_t bus = { .mosi_io_num = PIN_MOSI, .miso_io_num = -1, .sclk_io_num = PIN_SCK, .quadwp_io_num = -1, .quadhd_io_num = -1,
                           .max_transfer_sz = LCD_W * BUF_LINES * 2 + 8 };
  if (spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_CH_AUTO) != ESP_OK) { ESP_LOGE(TAG, "spi init failed"); vTaskDelete(NULL); }
  esp_lcd_panel_io_spi_config_t io = { .cs_gpio_num = PIN_CS, .dc_gpio_num = PIN_DC, .spi_mode = 0, .pclk_hz = 40 * 1000 * 1000,
                                       .trans_queue_depth = 4, .lcd_cmd_bits = 8, .lcd_param_bits = 8 };
  if (esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)SPI2_HOST, &io, &s_io) != ESP_OK) { ESP_LOGE(TAG, "panel io failed"); vTaskDelete(NULL); }
  st7796_init();
  bl_set(100);
  /* touch (optional: UI still draws if it is absent) */
  i2c_master_bus_handle_t bus_i2c;
  gpio_config_t rst = { .pin_bit_mask = 1ULL << PIN_TP_RST, .mode = GPIO_MODE_OUTPUT }; gpio_config(&rst);
  gpio_set_level(PIN_TP_RST, 0); vTaskDelay(pdMS_TO_TICKS(10)); gpio_set_level(PIN_TP_RST, 1); vTaskDelay(pdMS_TO_TICKS(120));
  if (relay_board_i2c_get(&bus_i2c) == ESP_OK) {
    i2c_device_config_t dc = { .dev_addr_length = I2C_ADDR_BIT_LEN_7, .device_address = 0x38, .scl_speed_hz = 400000 };
    if (i2c_master_bus_add_device(bus_i2c, &dc, &s_tp) != ESP_OK) { s_tp = NULL; ESP_LOGW(TAG, "touch device add failed"); }
    else {
      uint8_t reg = 0xA8, vendor = 0;
      esp_err_t trc = i2c_master_transmit_receive(s_tp, &reg, 1, &vendor, 1, 50);
      if (trc == ESP_OK) ESP_LOGI(TAG, "touch controller responded (vendor=0x%02x)", vendor);
      else { ESP_LOGE(TAG, "touch controller did not respond: %s", esp_err_to_name(trc)); i2c_master_bus_rm_device(s_tp); s_tp = NULL; }
    }
  } else ESP_LOGW(TAG, "touch bus init failed");
  /* LVGL */
  lv_init(); lv_tick_set_cb(tick_cb);
  s_disp = lv_display_create(LCD_W, LCD_H);
  size_t bsz = LCD_W * BUF_LINES * 2;
  void *b1 = heap_caps_malloc(bsz, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
  if (!b1) { ESP_LOGE(TAG, "draw buffer alloc failed (need=%u largest=%u)", (unsigned)bsz,
                      (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL)); vTaskDelete(NULL); }
  lv_display_set_buffers(s_disp, b1, NULL, bsz, LV_DISPLAY_RENDER_MODE_PARTIAL);
  lv_display_set_color_format(s_disp, LV_COLOR_FORMAT_RGB565);
  lv_display_set_flush_cb(s_disp, flush_cb);
  const esp_lcd_panel_io_callbacks_t cbs = { .on_color_trans_done = color_done };
  esp_lcd_panel_io_register_event_callbacks(s_io, &cbs, s_disp);
  lv_indev_t *ind = lv_indev_create(); lv_indev_set_type(ind, LV_INDEV_TYPE_POINTER); lv_indev_set_display(ind, s_disp);
  lv_indev_set_read_cb(ind, touch_read_cb); lv_indev_set_scroll_limit(ind, 12);
  lv_indev_set_mode(ind, LV_INDEV_MODE_EVENT); /* this port polls explicitly in the display loop */
  relay_ui_start();
  ESP_LOGI(TAG, "display up (touch %s)", s_tp ? "present" : "absent");
  for (;;) {
    relay_status_t st; relay_status_get(&st);
    if (s_sleeping) {                                   /* asleep: no drawing, poll for a touch or a new alert */
      if (touch_down_raw() || st.n_alert > s_alert_seen) { s_alert_seen = st.n_alert; display_wake(); }
      vTaskDelay(pdMS_TO_TICKS(150)); continue;
    }
    if (st.n_alert > s_alert_seen) { s_alert_seen = st.n_alert; display_wake(); }   /* a new alert lights the screen */
    s_alert_seen = st.n_alert;
    lv_indev_read(ind);
    uint32_t idle = lv_display_get_inactive_time(s_disp);
    if (idle > SLEEP_AFTER_MS) { relay_display_sleep(); continue; }
    if (idle > DIM_AFTER_MS && !s_dimmed) { s_dimmed = true; bl_set(15); }
    else if (idle <= DIM_AFTER_MS && s_dimmed) { s_dimmed = false; bl_set(100); }
    uint32_t ms = lv_timer_handler(); vTaskDelay(pdMS_TO_TICKS(ms < 5 ? 5 : ms > 30 ? 30 : ms));
  }
}
void relay_display_start(void) { xTaskCreate(display_task, "relay_display", 8192, NULL, 2, NULL); }
#else
void relay_display_start(void) {}
bool relay_display_touch_status(uint32_t *reads, uint32_t *errors, int *x, int *y) {
  if (reads) *reads = 0;
  if (errors) *errors = 0;
  if (x) *x = 0;
  if (y) *y = 0;
  return false;
}
#endif
