/* Host file-backed log device with fault injection (tests only). */
#ifndef RELAY_HOST_LOGDEV_H
#define RELAY_HOST_LOGDEV_H
#include "relay_storage.h"
typedef struct {
  char path[256]; int fd; uint32_t cap;
  int fail_at;           /* write-call index at which to inject power loss (-1 none) */
  int tear_mode;         /* 0: nothing written, 1: half of the bytes written, 2: all bytes written but error reported */
  int nwrites; bool dead;
  bool flash_like;       /* emulate NOR flash: sector=4096, trim returns next sector boundary and leaves torn bytes in place */
} relay_host_logdev;
int  relay_host_logdev_open(relay_host_logdev *h, const char *path, uint32_t capacity, bool truncate);
void relay_host_logdev_close(relay_host_logdev *h);
void relay_host_logdev_reopen(relay_host_logdev *h);   /* power cycle: clear fault state, keep file contents */
relay_logdev relay_host_logdev_dev(relay_host_logdev *h);
#endif
