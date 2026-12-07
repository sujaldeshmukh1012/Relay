/* Crash-safe dual-bank relay_log device over two raw flash partitions.
 *
 * A compacted inactive bank is populated while the old bank remains untouched. A commit word is programmed
 * only after the complete new log is durable. Boot chooses the highest committed generation, so power loss
 * before that word preserves the old bank. First compaction migrates legacy data found at offset zero. */
#include "relay_esp.h"
#include "esp_partition.h"
#include "esp_log.h"
#include <string.h>

static const char *TAG = "relay_logdev";
#define SECTOR 4096u
#define BANK_MAGIC 0x524C4232u
#define BANK_VERSION 1u
#define BANK_COMMIT 0xC04D17EDu

typedef struct {
  const esp_partition_t *part;
  uint32_t generation, base;
  int bank;
  bool committed, legacy;
} bank_ctx;
static bank_ctx s_bank[2];

static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static int d_read(void *u, uint32_t off, void *buf, size_t n) {
  bank_ctx *b = u; if (!b || !b->part || off + n > b->part->size - b->base) return RELAY_L_FAULT;
  return esp_partition_read(b->part, b->base + off, buf, n) == ESP_OK ? 0 : RELAY_L_FAULT;
}
static int d_write(void *u, uint32_t off, const void *buf, size_t n) {
  bank_ctx *b = u; if (!b || !b->part || off + n > b->part->size - b->base) return RELAY_L_FAULT;
  return esp_partition_write(b->part, b->base + off, buf, n) == ESP_OK ? 0 : RELAY_L_FAULT;
}
static bool sector_blank(bank_ctx *b, uint32_t a) {
  uint8_t x[128];
  for (uint32_t o = 0; o < SECTOR; o += sizeof x) {
    if (esp_partition_read(b->part, a + o, x, sizeof x) != ESP_OK) return false;
    for (size_t i = 0; i < sizeof x; i++) if (x[i] != 0xFF) return false;
  }
  return true;
}
static uint32_t d_trim(void *u, uint32_t off) {
  bank_ctx *b = u; uint32_t logical = (off + SECTOR - 1) & ~(SECTOR - 1); uint32_t start = b->base + logical;
  for (uint32_t a = start; a < b->part->size; a += SECTOR)
    if (!sector_blank(b, a) && esp_partition_erase_range(b->part, a, SECTOR) != ESP_OK) return logical;
  return logical;
}

static bool read_header(bank_ctx *b) {
  uint8_t h[20]; if (esp_partition_read(b->part, 0, h, sizeof h) != ESP_OK) return false;
  if (get32(h) != BANK_MAGIC || get32(h + 8) != ~get32(h + 4) || get32(h + 12) != BANK_VERSION || get32(h + 16) != BANK_COMMIT) return false;
  b->generation = get32(h + 4); b->base = SECTOR; b->committed = true; b->legacy = false; return true;
}
static int prepare_bank(bank_ctx *b, uint32_t generation) {
  if (esp_partition_erase_range(b->part, 0, b->part->size) != ESP_OK) return RELAY_L_FAULT;
  uint8_t h[16]; put32(h, BANK_MAGIC); put32(h + 4, generation); put32(h + 8, ~generation); put32(h + 12, BANK_VERSION);
  if (esp_partition_write(b->part, 0, h, sizeof h) != ESP_OK) return RELAY_L_FAULT;
  b->generation = generation; b->base = SECTOR; b->committed = false; b->legacy = false; return 0;
}
static int commit_bank(bank_ctx *b) {
  uint8_t c[4], verify[4]; put32(c, BANK_COMMIT);
  if (esp_partition_write(b->part, 16, c, sizeof c) != ESP_OK || esp_partition_read(b->part, 16, verify, sizeof verify) != ESP_OK || get32(verify) != BANK_COMMIT) return RELAY_L_FAULT;
  b->committed = true; return 0;
}

static void fill_dev(bank_ctx *b, relay_logdev *d);
static int compact_begin(void *u, relay_logdev *dst) {
  bank_ctx *active = u, *next = &s_bank[1 - active->bank];
  int rc = prepare_bank(next, active->generation + 1); if (rc) return rc;
  fill_dev(next, dst); return 0;
}
static int compact_commit(void *u, relay_logdev *dst) {
  (void)u; bank_ctx *next = dst ? dst->u : NULL; return next ? commit_bank(next) : RELAY_L_FAULT;
}
static void compact_abort(void *u, relay_logdev *dst) { (void)u; (void)dst; }
static void fill_dev(bank_ctx *b, relay_logdev *d) {
  memset(d, 0, sizeof *d); d->read = d_read; d->write = d_write; d->trim = d_trim; d->capacity = b->part->size - b->base; d->u = b; d->sector = SECTOR;
  d->compact_begin = compact_begin; d->compact_commit = compact_commit; d->compact_abort = compact_abort;
}

int relay_logdev_esp_open(relay_logdev *d) {
  memset(s_bank, 0, sizeof s_bank);
  s_bank[0].part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x40, "relaylog_a"); s_bank[0].bank = 0;
  s_bank[1].part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x41, "relaylog_b"); s_bank[1].bank = 1;
  if (!s_bank[0].part || !s_bank[1].part) { ESP_LOGE(TAG, "dual relaylog partitions missing"); return -1; }
  bool a = read_header(&s_bank[0]), b = read_header(&s_bank[1]); bank_ctx *active = NULL;
  if (a && b) active = s_bank[1].generation > s_bank[0].generation ? &s_bank[1] : &s_bank[0];
  else if (a) active = &s_bank[0]; else if (b) active = &s_bank[1];
  else {
    uint8_t first[4];
    if (esp_partition_read(s_bank[0].part, 0, first, sizeof first) == ESP_OK && !memcmp(first, "RSL1", 4)) {
      s_bank[0].generation = 0; s_bank[0].base = 0; s_bank[0].committed = true; s_bank[0].legacy = true; active = &s_bank[0];
      ESP_LOGW(TAG, "legacy log selected; next compaction migrates it");
    } else {
      if (prepare_bank(&s_bank[0], 1) != 0 || commit_bank(&s_bank[0]) != 0) return -1;
      active = &s_bank[0];
    }
  }
  fill_dev(active, d);
  ESP_LOGI(TAG, "bank %c generation %u%s capacity=%u", active->bank ? 'B' : 'A', (unsigned)active->generation, active->legacy ? " legacy" : "", (unsigned)d->capacity);
  return 0;
}
