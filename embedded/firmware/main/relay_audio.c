/* ES8311 audio service for the ES3C40P board.
 * Pins: MCLK4, BCLK5, codec-to-ESP DIN6, LRCK7, ESP-to-codec DOUT8, PA enable1;
 * codec and touch share I2C0 SDA16/SCL15.
 * The wire interface is stereo 16-bit Philips I2S for codec compatibility; public APIs expose 8 kHz mono. */
#include "relay_esp.h"
#include "driver/i2s_std.h"
#include "esp_codec_dev.h"
#include "esp_codec_dev_defaults.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include <string.h>

#define AUDIO_RATE 8000
#define PIN_MCLK 4
#define PIN_BCLK 5
#define PIN_DIN 6
#define PIN_LRCK 7
#define PIN_DOUT 8
#define PIN_PA 1
#define BLOCK_SAMPLES 256

static const char *TAG = "relay_audio";
static i2s_chan_handle_t s_tx, s_rx;
static esp_codec_dev_handle_t s_codec;
static bool s_ready;
static volatile bool s_mic_active;
static int16_t s_stereo[BLOCK_SAMPLES * 2];

bool relay_audio_ready(void) { return s_ready; }
bool relay_audio_mic_active(void) { return s_mic_active; }

bool relay_audio_init(void) {
  if (s_ready) return true;
  i2s_chan_config_t cc = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
  /* The defaults reserve roughly 12 KiB of scarce internal DMA memory for two
   * stereo channels.  Small 8 kHz voice blocks need far less and must coexist
   * with the LCD transfer buffer. */
  cc.auto_clear = true;
  cc.dma_desc_num = 3;
  cc.dma_frame_num = 64;
  if (i2s_new_channel(&cc, &s_tx, &s_rx) != ESP_OK) { ESP_LOGW(TAG, "I2S channel unavailable"); return false; }
  i2s_std_config_t sc = {
    .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(AUDIO_RATE),
    .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_STEREO),
    .gpio_cfg = { .mclk = PIN_MCLK, .bclk = PIN_BCLK, .ws = PIN_LRCK, .dout = PIN_DOUT, .din = PIN_DIN },
  };
  sc.clk_cfg.mclk_multiple = I2S_MCLK_MULTIPLE_256;
  if (i2s_channel_init_std_mode(s_tx, &sc) != ESP_OK || i2s_channel_init_std_mode(s_rx, &sc) != ESP_OK ||
      i2s_channel_enable(s_tx) != ESP_OK || i2s_channel_enable(s_rx) != ESP_OK) {
    ESP_LOGW(TAG, "I2S 8 kHz setup failed"); return false;
  }

  i2c_master_bus_handle_t bus = NULL;
  if (relay_board_i2c_get(&bus) != ESP_OK) return false;
  audio_codec_i2c_cfg_t ic = { .port = I2C_NUM_0, .addr = ES8311_CODEC_DEFAULT_ADDR, .bus_handle = bus };
  const audio_codec_ctrl_if_t *ctrl = audio_codec_new_i2c_ctrl(&ic);
  audio_codec_i2s_cfg_t dc = { .port = I2S_NUM_0, .rx_handle = s_rx, .tx_handle = s_tx };
  const audio_codec_data_if_t *data = audio_codec_new_i2s_data(&dc);
  const audio_codec_gpio_if_t *gpio = audio_codec_new_gpio();
  if (!ctrl || !data || !gpio) { ESP_LOGW(TAG, "codec interfaces unavailable"); return false; }
  es8311_codec_cfg_t ec = {
    .ctrl_if = ctrl, .gpio_if = gpio, .codec_mode = ESP_CODEC_DEV_WORK_MODE_BOTH,
    .master_mode = false, .use_mclk = true, .pa_pin = PIN_PA, .pa_reverted = false,
    .hw_gain = { .pa_voltage = 5.0f, .codec_dac_voltage = 3.3f }, .mclk_div = I2S_MCLK_MULTIPLE_256,
  };
  const audio_codec_if_t *codec_if = es8311_codec_new(&ec);
  esp_codec_dev_cfg_t cfg = { .dev_type = ESP_CODEC_DEV_TYPE_IN_OUT, .codec_if = codec_if, .data_if = data };
  if (!codec_if || !(s_codec = esp_codec_dev_new(&cfg))) { ESP_LOGW(TAG, "ES8311 not created"); return false; }
  esp_codec_dev_sample_info_t sample = { .bits_per_sample = 16, .channel = 2, .channel_mask = 0x03, .sample_rate = AUDIO_RATE };
  if (esp_codec_dev_open(s_codec, &sample) != ESP_CODEC_DEV_OK) { ESP_LOGW(TAG, "ES8311 not detected/opened"); return false; }
  if (esp_codec_dev_set_in_gain(s_codec, 24.0f) != ESP_CODEC_DEV_OK) ESP_LOGW(TAG, "microphone gain not applied");
  if (esp_codec_dev_set_out_vol(s_codec, 65) != ESP_CODEC_DEV_OK) ESP_LOGW(TAG, "speaker volume not applied");
  if (esp_codec_dev_set_out_mute(s_codec, true) != ESP_CODEC_DEV_OK) ESP_LOGW(TAG, "speaker mute not applied");
  s_ready = true; ESP_LOGI(TAG, "ES8311 ready: 8 kHz mono API, 16-bit stereo I2S wire format"); return true;
}

int relay_audio_capture(int16_t *mono, size_t samples, uint32_t timeout_ms, size_t *captured) {
  if (captured) *captured = 0;
  if (!s_ready || !mono || !captured) return RELAY_L_STATE;
  size_t done = 0; int result = 0; s_mic_active = true;
  while (done < samples) {
    size_t want = samples - done; if (want > BLOCK_SAMPLES) want = BLOCK_SAMPLES; size_t bytes = 0;
    esp_err_t rc = i2s_channel_read(s_rx, s_stereo, want * 2 * sizeof(int16_t), &bytes, pdMS_TO_TICKS(timeout_ms));
    if (rc != ESP_OK) { result = rc == ESP_ERR_TIMEOUT ? RELAY_L_STATE : RELAY_L_FAULT; break; }
    size_t frames = bytes / (2 * sizeof(int16_t)); for (size_t i = 0; i < frames; i++) mono[done + i] = s_stereo[i * 2]; done += frames;
    if (!frames) break;
  }
  s_mic_active = false;
  *captured = done; return result ? result : (done == samples ? 0 : RELAY_L_FAULT);
}

int relay_audio_play(const int16_t *mono, size_t samples, uint32_t timeout_ms, size_t *played) {
  if (played) *played = 0;
  if (!s_ready || !mono || !played) return RELAY_L_STATE;
  if (esp_codec_dev_set_out_mute(s_codec, false) != ESP_CODEC_DEV_OK) return RELAY_L_FAULT;
  size_t done = 0; int result = 0;
  while (done < samples) {
    size_t count = samples - done; if (count > BLOCK_SAMPLES) count = BLOCK_SAMPLES;
    for (size_t i = 0; i < count; i++) s_stereo[i * 2] = s_stereo[i * 2 + 1] = mono[done + i];
    size_t bytes = 0; esp_err_t rc = i2s_channel_write(s_tx, s_stereo, count * 2 * sizeof(int16_t), &bytes, pdMS_TO_TICKS(timeout_ms));
    if (rc != ESP_OK) { result = rc == ESP_ERR_TIMEOUT ? RELAY_L_STATE : RELAY_L_FAULT; break; }
    size_t frames = bytes / (2 * sizeof(int16_t)); done += frames; if (!frames) break;
  }
  if (esp_codec_dev_set_out_mute(s_codec, true) != ESP_CODEC_DEV_OK && result == 0) result = RELAY_L_FAULT;
  *played = done; return result ? result : (done == samples ? 0 : RELAY_L_FAULT);
}

/* ---------- emergency alarm: loud two-tone siren on the speaker ----------
 * Square waves at full scale (louder than a sine at the same peak), 1 kHz / 1.33 kHz alternating every 0.4 s, speaker volume 100 while it
 * sounds (restored afterwards). One task; stop at any time; self-limited. Skipped while the microphone is in use (shared I2S). */
#include "freertos/task.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#define ALARM_CHUNK 1600   /* 0.2 s at 8 kHz */
static int16_t *s_alarm_buf;   /* PSRAM, allocated when an alarm starts */
static volatile bool s_alarm_run;
bool relay_alarm_active(void) { return s_alarm_run; }
void relay_alarm_stop(void) { s_alarm_run = false; }
static void alarm_task(void *arg) {
  uint32_t secs = (uint32_t)(uintptr_t)arg;
  if (!s_alarm_buf) s_alarm_buf = heap_caps_malloc(ALARM_CHUNK * sizeof(int16_t), MALLOC_CAP_SPIRAM);
  if (!s_alarm_buf) { s_alarm_run = false; vTaskDelete(NULL); }
  int64_t end = esp_timer_get_time() + (int64_t)secs * 1000000; unsigned chunk = 0;
  esp_codec_dev_set_out_vol(s_codec, 100);
  if (esp_codec_dev_set_out_mute(s_codec, false) == ESP_CODEC_DEV_OK) {
    while (s_alarm_run && esp_timer_get_time() < end) {
      const int half = ((chunk / 2) % 2) ? 3 : 4;   /* samples per half period: 4 -> 1000 Hz, 3 -> 1333 Hz */
      for (int i = 0; i < ALARM_CHUNK; i++) s_alarm_buf[i] = (((i / half) & 1) ? -30000 : 30000);
      for (size_t done = 0; done < ALARM_CHUNK && s_alarm_run;) {
        size_t count = ALARM_CHUNK - done; if (count > BLOCK_SAMPLES) count = BLOCK_SAMPLES;
        for (size_t i = 0; i < count; i++) s_stereo[i * 2] = s_stereo[i * 2 + 1] = s_alarm_buf[done + i];
        size_t bytes = 0; if (i2s_channel_write(s_tx, s_stereo, count * 2 * sizeof(int16_t), &bytes, pdMS_TO_TICKS(500)) != ESP_OK || !bytes) { s_alarm_run = false; break; }
        done += bytes / (2 * sizeof(int16_t));
      }
      chunk++;
    }
    esp_codec_dev_set_out_mute(s_codec, true);
  }
  esp_codec_dev_set_out_vol(s_codec, 65);
  s_alarm_run = false; ESP_LOGI("relay_audio", "alarm stopped"); vTaskDelete(NULL);
}
/* Returns false if audio is unavailable, busy with the microphone, or an alarm already sounds. */
bool relay_alarm_start(uint32_t seconds) {
  if (s_alarm_run || s_mic_active) return false;
  if (!s_ready && !relay_audio_init()) return false;   /* lazy init: the codec is only powered when first needed */
  if (seconds < 1) seconds = 1;
  if (seconds > 60) seconds = 60;
  s_alarm_run = true;
  if (xTaskCreate(alarm_task, "relay_alarm", 4096, (void *)(uintptr_t)seconds, 4, NULL) != pdPASS) { s_alarm_run = false; return false; }
  ESP_LOGW("relay_audio", "ALARM on for up to %u s", (unsigned)seconds); return true;
}
