idf_component_register(
  SRCS main.c relay_gatt.c relay_logdev_esp.c relay_console.c demo_contract.c relay_status_view.c relay_display.c relay_ui.c
  INCLUDE_DIRS .
  REQUIRES relay_core bt nvs_flash esp_timer esp_partition driver esp_lcd lvgl__lvgl)
