/* Transactional store over an append-only log device.
 * Object commit = [OBJ_DATA][OBJ_INDEX][COMMIT] records, each with CRC-32C; an object is visible only
 * after its COMMIT record validates. Recovery scans the log, discards the uncommitted tail, rebuilds the
 * RAM index from committed records and NEVER emits an ACK. Identity/trust live in the same log as KV records
 * (latest committed value wins), written atomically as one self-checking record. */
#ifndef RELAY_STORAGE_H
#define RELAY_STORAGE_H
#include "relay_types.h"

#define RELAY_STORE_MAX_OBJECTS 96
#define RELAY_STORE_MAX_KV 12
#define RELAY_STORE_MAX_CHUNKS 64
#define RELAY_KV_KEYLEN 12
#define RELAY_KV_VALMAX 1024

typedef struct relay_logdev {
  int (*read)(void *u, uint32_t off, void *buf, size_t n);          /* 0 ok; bytes beyond written data read as 0xFF */
  int (*write)(void *u, uint32_t off, const void *buf, size_t n);   /* program n bytes at off (==write pointer); may tear on power loss */
  uint32_t (*trim)(void *u, uint32_t off);                          /* make everything from returned ptr (>=off) clean/erased; returns it */
  uint32_t capacity; void *u;
  uint32_t sector;   /* 0: byte-granular device (host file). >0: NOR-flash-like; torn bytes can't be reprogrammed, so recovery resyncs at
                        sector boundaries and trim() returns the next sector boundary after erasing everything beyond it */
  /* Optional atomic replacement support. begin returns an erased inactive device while the current device remains readable.
   * commit atomically selects dst only after its complete compacted log is durable. A reset before commit keeps the old device. */
  int (*compact_begin)(void *u, struct relay_logdev *dst);
  int (*compact_commit)(void *u, struct relay_logdev *dst);
  void (*compact_abort)(void *u, struct relay_logdev *dst);
} relay_logdev;

enum { RELAY_OS_INCOMPLETE = 11 /* local: retained, origin key/dependency unknown, never forwarded or evaluated */, RELAY_OS_STORED = 0, RELAY_OS_QUEUED = 2, RELAY_OS_RELAY_ACKED = 5, RELAY_OS_DEST_ACKED = 7, RELAY_OS_EXPIRED = 8, RELAY_OS_QUARANTINED = 10 };
typedef struct {
  uint8_t oid[32], origin[32]; uint16_t type; uint32_t size; uint8_t priority, state; uint64_t seq; uint32_t off; /* log offset of OBJ_DATA record */
  bool protected_;                                                  /* trust state, contracts, sole-copy evidence: never auto-evicted */
} relay_obj_info;
typedef struct { uint32_t xoff, loff; uint16_t len; } relay_chunk;
typedef struct { char key[RELAY_KV_KEYLEN]; uint32_t off; uint16_t len; bool used; } relay_kvent;
typedef struct {
  relay_logdev dev; uint32_t wp, txn;
  relay_obj_info idx[RELAY_STORE_MAX_OBJECTS]; uint16_t nidx;
  relay_kvent kv[RELAY_STORE_MAX_KV];
  struct { bool active; uint8_t tid[16], oid[32]; uint32_t total; relay_chunk ch[RELAY_STORE_MAX_CHUNKS]; uint8_t nch; } part;
  bool faulted; uint32_t recovered_discarded;                                     /* bytes of uncommitted tail dropped at open */
  uint32_t compactions, last_compacted_from, last_compacted_to;
} relay_store;

typedef struct { uint8_t oid[32], origin[32]; uint16_t type; uint8_t priority; uint64_t seq; bool protected_; const uint8_t *deps; uint8_t ndeps; } relay_obj_meta;

int  relay_store_open(relay_store *s, const relay_logdev *dev);                 /* recovery; no ACK side effects */
/* 0 stored; RELAY_L_DUPLICATE already durable (same id); 1105 same (origin,seq) other id; 1204 full; 1205 too large; RELAY_L_FAULT device error */
int  relay_store_commit_object(relay_store *s, const relay_obj_meta *m, const uint8_t *rec, size_t n);
const relay_obj_info *relay_store_find(const relay_store *s, const uint8_t oid[32]);
int  relay_store_read(relay_store *s, const uint8_t oid[32], uint8_t *buf, size_t cap, size_t *n);
int  relay_store_seq_check(const relay_store *s, const uint8_t origin[32], uint64_t seq, const uint8_t oid[32]);
size_t relay_store_list(const relay_store *s, const relay_obj_info **out, size_t cap);   /* ascending oid (inventory order) */
int  relay_store_set_state(relay_store *s, const uint8_t oid[32], uint8_t state);
int  relay_store_evict_one(relay_store *s, uint8_t evicted[32]);                 /* only unprotected, expired/dest-acked/general messages */
/* Copy only current KV values, live objects/states and the recoverable partial transfer to an inactive log, then atomically select it.
 * Power loss before compact_commit leaves the old log active. Returns RELAY_L_STATE when the device has no replacement support. */
int  relay_store_compact(relay_store *s);
/* partial transfers (checkpoint each validated fragment before it counts as durable) */
int  relay_store_partial_put(relay_store *s, const uint8_t tid[16], const uint8_t oid[32], uint32_t total, uint32_t off, const uint8_t *d, size_t n);
uint32_t relay_store_partial_offset(const relay_store *s, const uint8_t oid[32]);     /* contiguous durable offset, 0 if none */
int  relay_store_partial_load(relay_store *s, const uint8_t oid[32], uint8_t *buf, uint32_t cap, uint32_t *n, uint32_t *total, uint8_t tid[16]);
int  relay_store_partial_clear(relay_store *s, const uint8_t oid[32]);
/* key/value */
int  relay_kv_set(relay_store *s, const char *key, const uint8_t *v, size_t n);
int  relay_kv_get(relay_store *s, const char *key, uint8_t *v, size_t cap, size_t *n);
#endif
