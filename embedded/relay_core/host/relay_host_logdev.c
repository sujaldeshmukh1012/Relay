#include "relay/relay_host_logdev.h"
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

static int h_read(void *u, uint32_t off, void *buf, size_t n) {
  relay_host_logdev *h = u; if (h->dead) return RELAY_L_FAULT;
  ssize_t r = pread(h->fd, buf, n, off); if (r < 0) return RELAY_L_FAULT;
  if ((size_t)r < n) memset((uint8_t *)buf + r, 0xFF, n - (size_t)r);   /* like erased flash */
  return 0;
}
static int h_write(void *u, uint32_t off, const void *buf, size_t n) {
  relay_host_logdev *h = u; if (h->dead) return RELAY_L_FAULT;
  if (off + n > h->cap) return RELAY_L_BUFFER;
  if (h->fail_at >= 0 && h->nwrites == h->fail_at) {
    size_t w = h->tear_mode == 0 ? 0 : h->tear_mode == 1 ? n / 2 : n;
    if (w) { if (pwrite(h->fd, buf, w, off) < 0) { /* ignore */ } }
    h->dead = true; h->nwrites++; return RELAY_L_FAULT;
  }
  h->nwrites++;
  return pwrite(h->fd, buf, n, off) == (ssize_t)n ? 0 : RELAY_L_FAULT;
}
static uint32_t h_trim(void *u, uint32_t off) {
  relay_host_logdev *h = u;
  if (h->flash_like) { uint32_t b = (off + 4095u) & ~4095u; if (ftruncate(h->fd, b) != 0) { /* ignore */ } return b; }  /* torn bytes before b stay; sectors >= b erased */
  if (ftruncate(h->fd, off) != 0) { /* ignore */ } return off;
}
int relay_host_logdev_open(relay_host_logdev *h, const char *path, uint32_t cap, bool trunc) {
  memset(h, 0, sizeof *h); snprintf(h->path, sizeof h->path, "%s", path); h->cap = cap; h->fail_at = -1;
  h->fd = open(path, O_RDWR | O_CREAT | (trunc ? O_TRUNC : 0), 0600); return h->fd < 0 ? -1 : 0;
}
void relay_host_logdev_close(relay_host_logdev *h) { if (h->fd >= 0) close(h->fd); h->fd = -1; }
void relay_host_logdev_reopen(relay_host_logdev *h) { h->dead = false; h->fail_at = -1; h->nwrites = 0; }
relay_logdev relay_host_logdev_dev(relay_host_logdev *h) { relay_logdev d = { h_read, h_write, h_trim, h->cap, h, h->flash_like ? 4096u : 0u }; return d; }
