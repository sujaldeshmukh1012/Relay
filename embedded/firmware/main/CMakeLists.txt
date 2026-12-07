idf_component_register(
  SRCS main.c relay_gatt.c relay_logdev_esp.c relay_console.c demo_contract.c relay_status_view.c relay_display.c relay_ui.c relay_board_i2c.c relay_battery.c relay_audio.c relay_wifi.c
  INCLUDE_DIRS .
  REQUIRES relay_core bt nvs_flash esp_timer esp_partition driver esp_lcd esp_adc esp_driver_i2c esp_driver_i2s esp_driver_gpio esp_driver_uart esp_driver_usb_serial_jtag esp_driver_tsens esp_app_format esp_hw_support spi_flash lvgl__lvgl esp_codec_dev esp_wifi esp_event esp_netif esp_http_client mbedtls)
