/* Calibrated ES3C40P battery measurement.
 * The board schematic connects BAT+ to GPIO9/ADC1_CH8 through a 100K/100K divider,
 * therefore cell millivolts are twice the calibrated ADC pin voltage. */
#include "relay_esp.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_adc/adc_cali.h"
#include "esp_adc/adc_cali_scheme.h"
#include "esp_log.h"

#define BAT_CHANNEL ADC_CHANNEL_8
#define BAT_DIVIDER_NUM 2
#define BAT_SAMPLES 16

static const char *TAG = "relay_battery";
static adc_oneshot_unit_handle_t s_adc;
static adc_cali_handle_t s_cali;
static bool s_init_attempted;

static bool battery_init(void) {
  if (s_adc && s_cali) return true;
  if (s_init_attempted) return false;
  s_init_attempted = true;
  adc_oneshot_unit_init_cfg_t unit = { .unit_id = ADC_UNIT_1 };
  if (adc_oneshot_new_unit(&unit, &s_adc) != ESP_OK) return false;
  adc_oneshot_chan_cfg_t channel = { .atten = ADC_ATTEN_DB_12, .bitwidth = ADC_BITWIDTH_DEFAULT };
  if (adc_oneshot_config_channel(s_adc, BAT_CHANNEL, &channel) != ESP_OK) return false;
  adc_cali_curve_fitting_config_t cal = { .unit_id = ADC_UNIT_1, .chan = BAT_CHANNEL,
    .atten = ADC_ATTEN_DB_12, .bitwidth = ADC_BITWIDTH_DEFAULT };
  if (adc_cali_create_scheme_curve_fitting(&cal, &s_cali) != ESP_OK) {
    ESP_LOGW(TAG, "ADC calibration unavailable; battery percentage hidden"); return false;
  }
  return true;
}

static uint8_t percent_from_mv(uint16_t mv) {
  static const struct { uint16_t mv; uint8_t pct; } curve[] = {
    { 3200, 0 }, { 3300, 5 }, { 3500, 15 }, { 3600, 25 }, { 3700, 50 },
    { 3800, 65 }, { 3900, 80 }, { 4000, 90 }, { 4100, 96 }, { 4200, 100 }
  };
  if (mv <= curve[0].mv) return 0;
  for (size_t i = 1; i < sizeof curve / sizeof curve[0]; i++) if (mv <= curve[i].mv) {
    uint32_t span = curve[i].mv - curve[i - 1].mv, pos = mv - curve[i - 1].mv;
    return (uint8_t)(curve[i - 1].pct + pos * (curve[i].pct - curve[i - 1].pct) / span);
  }
  return 100;
}

bool relay_battery_read(uint16_t *millivolts, uint8_t *approx_percent) {
  if (!millivolts || !approx_percent || !battery_init()) return false;
  int sum = 0, good = 0;
  for (int i = 0; i < BAT_SAMPLES; i++) {
    int raw = 0, pin_mv = 0;
    if (adc_oneshot_read(s_adc, BAT_CHANNEL, &raw) == ESP_OK &&
        adc_cali_raw_to_voltage(s_cali, raw, &pin_mv) == ESP_OK) { sum += pin_mv; good++; }
  }
  if (!good) return false;
  uint32_t cell_mv = (uint32_t)(sum / good) * BAT_DIVIDER_NUM;
  if (cell_mv < 2500 || cell_mv > 4500) return false; /* no cell or implausible measurement */
  *millivolts = (uint16_t)cell_mv; *approx_percent = percent_from_mv((uint16_t)cell_mv); return true;
}
