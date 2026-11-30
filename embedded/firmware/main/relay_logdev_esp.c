/* relay_logdev over a raw flash partition. STATUS: UNBUILT / UNTESTED. */
#include "relay_esp.h"
#include "esp_partition.h"
#include "esp_log.h"
#include <string.h>

static const char *TAG = "relay_logdev";
static const esp_partition_t *s_part;
#define SECTOR 4096u

static int d_read(void *u, uint32_t off, void *buf, size_t n) { return esp_partition_read(s_part, off, buf, n) == ESP_OK ? 0 : RELAY_L_FAULT; }
static int d_write(void *u, uint32_t off, const void *buf, size_t n) { return esp_partition_write(s_part, off, buf, n) == ESP_OK ? 0 : RELAY_L_FAULT; }
static bool sector_blank(uint32_t a) {
  uint8_t b[128];
  for (uint32_t o = 0; o < SECTOR; o += sizeof b) { if (esp_partition_read(s_part, a + o, b, sizeof b) != ESP_OK) return false; for (size_t i = 0; i < sizeof b; i++) if (b[i] != 0xFF) return false; }
  return true;
}
/* Clean everything from the next sector boundary at/after `off`; torn bytes before it cannot be reprogrammed and are skipped by recovery. */
static uint32_t d_trim(void *u, uint32_t off) {
  uint32_t start = (off + SECTOR - 1) & ~(SECTOR - 1);
  for (uint32_t a = start; a < s_part->size; a += SECTOR) if (!sector_blank(a)) esp_partition_erase_range(s_part, a, SECTOR);
  return start;
}
int relay_logdev_esp_open(relay_logdev *d) {
  s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x40, "relaylog");
  if (!s_part) { ESP_LOGE(TAG, "partition 'relaylog' missing"); return -1; }
  d->read = d_read; d->write = d_write; d->trim = d_trim; d->capacity = s_part->size; d->u = NULL; d->sector = SECTOR;
  return 0;
}
