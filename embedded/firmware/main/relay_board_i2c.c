#include "relay_esp.h"
#include "esp_log.h"

#define BOARD_I2C_PORT I2C_NUM_0
#define BOARD_I2C_SDA 16
#define BOARD_I2C_SCL 15
static const char *TAG = "relay_i2c";
static i2c_master_bus_handle_t s_bus;

esp_err_t relay_board_i2c_get(i2c_master_bus_handle_t *out) {
  if (!out) return ESP_ERR_INVALID_ARG;
  if (!s_bus) {
    if (i2c_master_get_bus_handle(BOARD_I2C_PORT, &s_bus) != ESP_OK) {
      i2c_master_bus_config_t cfg = {
        .i2c_port = BOARD_I2C_PORT, .sda_io_num = BOARD_I2C_SDA, .scl_io_num = BOARD_I2C_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7, .flags.enable_internal_pullup = true,
      };
      esp_err_t rc = i2c_new_master_bus(&cfg, &s_bus);
      if (rc != ESP_OK) { ESP_LOGE(TAG, "I2C0 init failed: %s", esp_err_to_name(rc)); return rc; }
    }
  }
  *out = s_bus; return ESP_OK;
}
