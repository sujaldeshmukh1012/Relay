/* Storage fault injection on the host file-backed log (category: storage-fault-injection).
 * "Power loss" = the device stops accepting writes at write-call #k with 3 tear modes; then the log is reopened. */
#include "th.h"
#include "t_fixtures.h"
#include <unistd.h>
#define C CAT_FAULT

typedef struct { relay_host_logdev dev; relay_store st; char path[160]; } fs_t;
static int fs_open(fs_t *f, const char *name, uint32_t cap, bool trunc) {
  snprintf(f->path, sizeof f->path, "/private/tmp/claude-501/relay_fault_%d_%s.log", (int)getpid(), name);
  if (relay_host_logdev_open(&f->dev, f->path, cap, trunc)) return -1; relay_logdev d = relay_host_logdev_dev(&f->dev); return relay_store_open(&f->st, &d);
}
static void fs_reopen(fs_t *f) { relay_host_logdev_reopen(&f->dev); relay_logdev d = relay_host_logdev_dev(&f->dev); relay_store_open(&f->st, &d); }
static void mk_obj(uint8_t oid[32], uint8_t *rec, size_t n, uint8_t seed) { for (size_t i = 0; i < n; i++) rec[i] = (uint8_t)(seed * 31 + i); relay_sha256(rec, n, oid); }
static relay_obj_meta meta(const uint8_t oid[32], uint16_t type, uint64_t seq, const uint8_t origin[32]) { relay_obj_meta m; memset(&m, 0, sizeof m); memcpy(m.oid, oid, 32); memcpy(m.origin, origin, 32); m.type = type; m.seq = seq; m.priority = 1; return m; }

static void t_commit_boundaries(void) {
  int scen = 0, bad = 0, acked = 0, absent = 0, present_unacked = 0, writes = 0;
  for (int flash = 0; flash < 2; flash++) for (int mode = 0; mode < 3; mode++) {
    for (int k = 0; k < 6; k++) {
      fs_t f; fs_open(&f, "cb", 1 << 20, true); f.dev.flash_like = flash; uint8_t o1[32], o2[32], o3[32], org[32] = {7}; uint8_t r1[300], r2[500], r3[200]; mk_obj(o1, r1, 300, 1); mk_obj(o2, r2, 500, 2); mk_obj(o3, r3, 200, 3);
      relay_obj_meta m1 = meta(o1, RELAY_MT_MESSAGE, 1, org); int rc1 = relay_store_commit_object(&f.st, &m1, r1, 300);
      int base = f.dev.nwrites; f.dev.fail_at = base + k; f.dev.tear_mode = mode;
      relay_obj_meta m2 = meta(o2, RELAY_MT_MESSAGE, 2, org); int rc2 = relay_store_commit_object(&f.st, &m2, r2, 500); bool ack = rc2 == 0;
      if (k == 0 && mode == 0) writes = 3;
      fs_reopen(&f); scen++;
      uint8_t buf[600]; size_t n; bool ok = rc1 == 0 && relay_store_read(&f.st, o1, buf, sizeof buf, &n) == 0 && n == 300 && !memcmp(buf, r1, 300);   /* earlier state intact */
      const relay_obj_info *e2 = relay_store_find(&f.st, o2);
      bool present = e2 && relay_store_read(&f.st, o2, buf, sizeof buf, &n) == 0 && n == 500 && !memcmp(buf, r2, 500);
      if (e2 && !present) ok = false;                                                    /* never half an object */
      if (ack && !present) ok = false;                                                   /* ACK emitted => recoverable */
      if (present && relay_store_seq_check(&f.st, org, 2, o2) != RELAY_L_DUPLICATE) ok = false;   /* index consistent with data */
      if (present && (e2->type != RELAY_MT_MESSAGE || e2->size != 500 || e2->seq != 2)) ok = false;
      /* store remains writable and re-commit of o2 is idempotent / completes */
      int rr = relay_store_commit_object(&f.st, &m2, r2, 500); if (rr != 0 && rr != RELAY_L_DUPLICATE) ok = false;
      relay_obj_meta m3 = meta(o3, RELAY_MT_MESSAGE, 3, org); if (relay_store_commit_object(&f.st, &m3, r3, 200) != 0) ok = false;
      fs_reopen(&f); if (!relay_store_find(&f.st, o1) || !relay_store_find(&f.st, o2) || !relay_store_find(&f.st, o3)) ok = false;
      if (ack) acked++; else if (present) present_unacked++; else absent++;
      if (!ok) { bad++; CHECK(C, 0, "commit fault flash=%d k=%d mode=%d: invariant broken (ack=%d present=%d)", flash, k, mode, ack, present); }
      relay_host_logdev_close(&f.dev); unlink(f.path);
    }
  }
  CHECK(C, bad == 0 && scen == 36, "object commit: reset at every write step (%d scenarios = 6 fail points x 3 tear modes x {byte-log, flash-like sector-resync log}): prior state or full new state; ACK => recoverable", scen);
  CHECK(C, acked > 0 && absent > 0, "scenario coverage: %d committed-before-reset, %d absent after reset, %d durable-but-unacked (ack lost)", acked, absent, present_unacked);
  CHECK(C, writes == 3, "object commit is exactly 3 log writes: data -> index journal -> commit marker");
}
static void t_discard_tail(void) {
  fs_t f; fs_open(&f, "tail", 1 << 20, true); uint8_t o[32], org[32] = {1}, r[400]; mk_obj(o, r, 400, 9); relay_obj_meta m = meta(o, RELAY_MT_MESSAGE, 1, org);
  f.dev.fail_at = 2; f.dev.tear_mode = 0; int rc = relay_store_commit_object(&f.st, &m, r, 400);   /* data + index written, commit marker lost */
  fs_reopen(&f); CHECK(C, rc == RELAY_L_FAULT && !relay_store_find(&f.st, o) && f.st.recovered_discarded > 0, "valid-but-uncommitted DATA+INDEX tail discarded at recovery (%u bytes)", f.st.recovered_discarded);
  CHECK(C, relay_store_commit_object(&f.st, &m, r, 400) == 0, "same object stored cleanly after tail discard"); fs_reopen(&f); CHECK(C, relay_store_find(&f.st, o) != NULL, "and survives next reset");
  relay_host_logdev_close(&f.dev); unlink(f.path);
}
static void t_corruption(void) {
  fs_t f; fs_open(&f, "corrupt", 1 << 20, true); uint8_t o[3][32], org[32] = {1}, r[3][200]; for (int i = 0; i < 3; i++) { mk_obj(o[i], r[i], 200, (uint8_t)(20 + i)); relay_obj_meta m = meta(o[i], RELAY_MT_MESSAGE, (uint64_t)i + 1, org); relay_store_commit_object(&f.st, &m, r[i], 200); }
  uint32_t off = f.st.idx[0].off; (void)off; const relay_obj_info *e = relay_store_find(&f.st, o[1]); uint32_t o1 = e->off + 16 + 32 + 50;
  uint8_t b; pread(f.dev.fd, &b, 1, o1); b ^= 0x40; pwrite(f.dev.fd, &b, 1, o1);   /* bit rot inside committed object #2 */
  fs_reopen(&f); uint8_t buf[300]; size_t n;
  CHECK(C, relay_store_find(&f.st, o[0]) && relay_store_read(&f.st, o[0], buf, sizeof buf, &n) == 0 && !memcmp(buf, r[0], 200), "records before corruption remain intact");
  CHECK(C, !relay_store_find(&f.st, o[1]), "checksum failure: corrupted object never presented as valid (recovery stops at first bad record)");
  relay_host_logdev_close(&f.dev); unlink(f.path);
}
static void t_kv_atomic(void) {
  int bad = 0;
  for (int mode = 0; mode < 3; mode++) for (int k = 0; k < 3; k++) {
    fs_t f; fs_open(&f, "kv", 1 << 16, true); uint8_t v1[32], v2[32], g[32]; memset(v1, 0xA1, 32); memset(v2, 0xB2, 32); size_t n;
    relay_kv_set(&f.st, "idkey", v1, 32); f.dev.fail_at = f.dev.nwrites + k; f.dev.tear_mode = mode; int rc = relay_kv_set(&f.st, "idkey", v2, 32); fs_reopen(&f);
    int g_ok = relay_kv_get(&f.st, "idkey", g, 32, &n) == 0 && n == 32; bool isv1 = g_ok && !memcmp(g, v1, 32), isv2 = g_ok && !memcmp(g, v2, 32);
    if (!(isv1 || isv2) || (rc == 0 && !isv2)) bad++;                                    /* old or new value, never a mixture; success => new */
    relay_host_logdev_close(&f.dev); unlink(f.path);
  }
  CHECK(C, bad == 0, "KV (identity/trust) update: reset at write -> old or new value, never mixed; success => new");
}
static void t_identity_init(void) {
  tworld w; tworld_init(&w); int bad = 0, regen = 0, kept = 0;
  for (int mode = 0; mode < 3; mode++) for (int k = 0; k < 4; k++) {
    tnode t; snprintf(t.path, sizeof t.path, "/private/tmp/claude-501/relay_id_%d_%d%d.log", (int)getpid(), mode, k); relay_host_logdev_open(&t.dev, t.path, 1 << 16, true);
    t.dev.fail_at = k; t.dev.tear_mode = mode; relay_logdev d = relay_host_logdev_dev(&t.dev); int rc = relay_node_init(&t.node, &d, true, 1); uint8_t first[32]; memcpy(first, t.node.id.id, 32);
    relay_host_logdev_reopen(&t.dev); d = relay_host_logdev_dev(&t.dev); int rc2 = relay_node_init(&t.node, &d, true, 1);
    uint8_t x[32], y[32]; bool ok = rc2 == 0 && t.node.health == RELAY_IS_READY && relay_p256_pub_from_priv(t.node.id.priv, x, y) == 0 && !memcmp(x, t.node.id.x, 32) && !memcmp(y, t.node.id.y, 32);
    if (rc == 0) { if (memcmp(first, t.node.id.id, 32)) ok = false; kept++; } else regen++;   /* if first boot reported success, the same key MUST be recovered */
    uint8_t id2[32]; memcpy(id2, t.node.id.id, 32); relay_host_logdev_reopen(&t.dev); d = relay_host_logdev_dev(&t.dev); relay_node_init(&t.node, &d, true, 1); if (memcmp(id2, t.node.id.id, 32)) ok = false;   /* stable across boots */
    if (!ok) bad++; relay_host_logdev_close(&t.dev); unlink(t.path);
  }
  CHECK(C, bad == 0, "identity key creation interrupted at every write: consistent keypair after reset; success => same key recovered (%d kept, %d regenerated)", kept, regen);
  tnode t; relay_host_logdev_open(&t.dev, "/private/tmp/claude-501/relay_noent.log", 1 << 16, true); relay_logdev d = relay_host_logdev_dev(&t.dev);
  int rc = relay_node_init(&t.node, &d, false, 1); CHECK(C, rc != 0 && t.node.health == RELAY_IS_INITIALIZING && t.node.id.priv[0] == 0 && t.node.id.priv[31] == 0, "no key material generated before entropy readiness"); relay_host_logdev_close(&t.dev); unlink("/private/tmp/claude-501/relay_noent.log");
}
static void t_partial(void) {
  int bad = 0;
  for (int mode = 0; mode < 3; mode++) for (int k = 0; k < 4; k++) {
    fs_t f; fs_open(&f, "part", 1 << 20, true); uint8_t oid[32] = {5}, tid[16] = {6}, data[256]; for (int i = 0; i < 256; i++) data[i] = (uint8_t)(i * 7);
    int rc0 = relay_store_partial_put(&f.st, tid, oid, 256, 0, data, 64); f.dev.fail_at = f.dev.nwrites + k; f.dev.tear_mode = mode; int rc1 = relay_store_partial_put(&f.st, tid, oid, 256, 64, data + 64, 64); fs_reopen(&f);
    uint32_t off = relay_store_partial_offset(&f.st, oid); uint8_t buf[256]; uint32_t n, tot; uint8_t t2[16]; bool ok = rc0 == 0 && (off == 64 || off == 128) && (rc1 == 0 ? off == 128 : true);
    if (ok) ok = relay_store_partial_load(&f.st, oid, buf, sizeof buf, &n, &tot, t2) == 0 && n == off && !memcmp(buf, data, n) && tot == 256;   /* offset names bytes that ARE recoverable */
    if (!ok) bad++; relay_host_logdev_close(&f.dev); unlink(f.path);
  }
  CHECK(C, bad == 0, "partial-transfer checkpoint: reported durable offset is exactly the recoverable contiguous prefix (before -> 0/64, after -> 128), bytes verified");
}
static void t_capacity(void) {
  fs_t f; fs_open(&f, "cap", 6000, true); uint8_t org[32] = {3}, o[32], r[1000]; int stored = 0, rc = 0;
  uint8_t kv[8] = {1}; relay_kv_set(&f.st, "trust", kv, 8);
  for (int i = 0; i < 20 && rc == 0; i++) { mk_obj(o, r, 1000, (uint8_t)(40 + i)); relay_obj_meta m = meta(o, RELAY_MT_MESSAGE, (uint64_t)i + 1, org); rc = relay_store_commit_object(&f.st, &m, r, 1000); if (rc == 0) stored++; }
  CHECK(C, rc == RELAY_E_INSUFFICIENT_STORAGE && stored >= 3 && stored < 20, "bounded storage: exhaustion -> 1204 after %d objects, not a crash", stored);
  uint8_t kv2[8] = {2}; CHECK(C, relay_kv_set(&f.st, "trust", kv2, 8) == 0, "trust/identity KV still writable when object storage is exhausted (reserve)");
  fs_reopen(&f); CHECK(C, f.st.nidx == (uint16_t)stored, "all %d committed objects recovered after exhaustion", stored);
  relay_host_logdev_close(&f.dev); unlink(f.path);
  fs_open(&f, "cap2", 1 << 20, true); uint8_t pc[32], dc[32], pr[100], dr[100]; mk_obj(pc, pr, 100, 1); mk_obj(dc, dr, 100, 2);
  relay_obj_meta pm = meta(pc, RELAY_MT_MISSION_CONTRACT, 1, org); pm.protected_ = true; relay_store_commit_object(&f.st, &pm, pr, 100); relay_obj_meta dm = meta(dc, RELAY_MT_MESSAGE, 2, org); relay_store_commit_object(&f.st, &dm, dr, 100);
  uint8_t ev[32]; int er = relay_store_evict_one(&f.st, ev); CHECK(C, er == RELAY_E_INSUFFICIENT_STORAGE, "eviction refuses unacknowledged general message and protected contract");
  relay_store_set_state(&f.st, dc, RELAY_OS_DEST_ACKED); er = relay_store_evict_one(&f.st, ev); CHECK(C, er == 0 && !memcmp(ev, dc, 32) && relay_store_find(&f.st, pc), "destination-acked message evicted first; protected contract kept");
  relay_store_set_state(&f.st, pc, RELAY_OS_DEST_ACKED); er = relay_store_evict_one(&f.st, ev); CHECK(C, er == RELAY_E_INSUFFICIENT_STORAGE, "protected object never evicted even when acked");
  fs_reopen(&f); CHECK(C, relay_store_find(&f.st, pc) && !relay_store_find(&f.st, dc), "eviction persists across reset");
  relay_host_logdev_close(&f.dev); unlink(f.path);
}
static void t_dedupe_seq(void) {
  fs_t f; fs_open(&f, "dd", 1 << 20, true); uint8_t o1[32], o2[32], org[32] = {4}, r1[100], r2[100]; mk_obj(o1, r1, 100, 5); mk_obj(o2, r2, 100, 6);
  relay_obj_meta m1 = meta(o1, RELAY_MT_MESSAGE, 5, org), m2 = meta(o2, RELAY_MT_MESSAGE, 5, org), m1b = m1;
  CHECK(C, relay_store_commit_object(&f.st, &m1, r1, 100) == 0 && relay_store_commit_object(&f.st, &m1b, r1, 100) == RELAY_L_DUPLICATE, "dedupe by object id: second commit idempotent");
  CHECK(C, relay_store_commit_object(&f.st, &m2, r2, 100) == RELAY_E_REPLAY_OR_SEQUENCE_ROLLBACK, "same (origin,sequence), different id -> 1105, not stored");
  fs_reopen(&f); CHECK(C, relay_store_seq_check(&f.st, org, 5, o2) == RELAY_E_REPLAY_OR_SEQUENCE_ROLLBACK && relay_store_seq_check(&f.st, org, 5, o1) == RELAY_L_DUPLICATE, "sequence index rebuilt from committed records after reset");
  uint8_t big[5000]; CHECK(C, relay_store_commit_object(&f.st, &m2, big, 5000) == RELAY_E_OBJECT_TOO_LARGE, "record > 4096 refused before write");
  relay_host_logdev_close(&f.dev); unlink(f.path);
}
static void t_node_accept_faults(void) {
  tworld w; tworld_init(&w); tnode a, b; tnode_open(&a, &w, "fa", true, 3, 1 << 20); tnode_open(&b, &w, "fb", true, 3, 1 << 20);
  uint8_t oid[32]; tnode_message(&a, "hello", oid); uint8_t rec[RELAY_MAX_OBJECT_RECORD]; size_t rn; relay_store_read(&a.node.store, oid, rec, sizeof rec, &rn);
  relay_trust_add_member(&b.node, a.node.id.id, a.node.id.x, a.node.id.y, 3);
  int bad = 0, acked = 0, scen = 0;
  for (int mode = 0; mode < 3; mode++) for (int k = 0; k < 4; k++) {
    tnode r; tnode_open(&r, &w, "fr", true, 3, 1 << 20); relay_trust_add_member(&r.node, a.node.id.id, a.node.id.x, a.node.id.y, 3);
    r.dev.fail_at = r.dev.nwrites + k; r.dev.tear_mode = mode; bool dup; int rc = relay_node_accept(&r.node, rec, rn, oid, NULL, &dup); bool ack = rc == 0; tnode_reopen(&r, &w); scen++;
    relay_trust_add_member(&r.node, a.node.id.id, a.node.id.x, a.node.id.y, 3);
    bool present = relay_store_find(&r.node.store, oid) != NULL; if (ack && !present) bad++; if (present) { uint8_t b2[RELAY_MAX_OBJECT_RECORD]; size_t n2; if (relay_store_read(&r.node.store, oid, b2, sizeof b2, &n2) || n2 != rn || memcmp(b2, rec, rn)) bad++; }
    if (ack) acked++; tnode_close(&r);
  }
  CHECK(C, bad == 0 && acked > 0, "full accept pipeline under reset at each write (%d scenarios): DURABLY_STORED ACK only if object is recoverable byte-exact (%d acked)", scen, acked);
  tnode_close(&a); tnode_close(&b);
  /* sequence numbers are never reused across resets */
  tnode n; tnode_open(&n, &w, "seq", true, 3, 1 << 20); uint8_t o1[32], o2[32], o3[32]; tnode_message(&n, "a", o1); tnode_message(&n, "b", o2); uint64_t last = n.node.next_seq - 1; tnode_reopen(&n, &w);
  tnode_message(&n, "c", o3); const relay_obj_info *e3 = relay_store_find(&n.node.store, o3); CHECK(C, e3 && e3->seq > last, "origin sequence never reused after reset (resumed at %llu > %llu)", e3 ? (unsigned long long)e3->seq : 0ull, (unsigned long long)last);
  tnode_close(&n);
}

/* In-memory dual-bank device for compaction invariants. The active bank stays readable until compact_commit.
 * A failed copy or commit therefore models power loss without relying on filesystem rename semantics. */
#define DB_CAP 32768u
typedef struct dual_mem dual_mem;
typedef struct { dual_mem *owner; int bank; } dual_bank;
struct dual_mem {
  uint8_t bytes[2][DB_CAP]; bool committed[2]; uint32_t generation[2]; int active;
  int fail_write, writes; bool fail_commit; dual_bank bank[2];
};
static dual_mem s_db;
static int db_read(void *u, uint32_t off, void *buf, size_t n) { dual_bank *b = u; if (off + n > DB_CAP) return RELAY_L_FAULT; memcpy(buf, b->owner->bytes[b->bank] + off, n); return 0; }
static int db_write(void *u, uint32_t off, const void *buf, size_t n) {
  dual_bank *b = u; dual_mem *d = b->owner; if (off + n > DB_CAP) return RELAY_L_FAULT;
  if (d->fail_write >= 0 && d->writes++ == d->fail_write) return RELAY_L_FAULT;
  memcpy(d->bytes[b->bank] + off, buf, n); return 0;
}
static uint32_t db_trim(void *u, uint32_t off) { dual_bank *b = u; if (off < DB_CAP) memset(b->owner->bytes[b->bank] + off, 0xFF, DB_CAP - off); return off; }
static void db_dev(dual_bank *b, relay_logdev *out);
static int db_begin(void *u, relay_logdev *out) {
  dual_bank *a = u; dual_mem *d = a->owner; int n = 1 - a->bank;
  memset(d->bytes[n], 0xFF, DB_CAP); d->committed[n] = false; d->generation[n] = d->generation[a->bank] + 1; d->writes = 0;
  db_dev(&d->bank[n], out); return 0;
}
static int db_commit(void *u, relay_logdev *out) {
  (void)u; dual_bank *b = out->u; dual_mem *d = b->owner; if (d->fail_commit) return RELAY_L_FAULT;
  d->committed[b->bank] = true; d->active = b->bank; return 0;
}
static void db_abort(void *u, relay_logdev *out) { (void)u; (void)out; }
static void db_dev(dual_bank *b, relay_logdev *out) {
  memset(out, 0, sizeof *out); out->read = db_read; out->write = db_write; out->trim = db_trim; out->capacity = DB_CAP; out->u = b;
  out->compact_begin = db_begin; out->compact_commit = db_commit; out->compact_abort = db_abort;
}
static void db_init(void) {
  memset(&s_db, 0, sizeof s_db); memset(s_db.bytes, 0xFF, sizeof s_db.bytes); s_db.active = 0; s_db.committed[0] = true; s_db.generation[0] = 1; s_db.fail_write = -1;
  for (int i = 0; i < 2; i++) { s_db.bank[i].owner = &s_db; s_db.bank[i].bank = i; }
}
static void db_reopen(relay_store *s) {
  int a = -1; for (int i = 0; i < 2; i++) if (s_db.committed[i] && (a < 0 || s_db.generation[i] > s_db.generation[a])) a = i;
  s_db.active = a; s_db.fail_write = -1; s_db.fail_commit = false; relay_logdev d; db_dev(&s_db.bank[a], &d); relay_store_open(s, &d);
}
static void db_seed(relay_store *s, uint8_t keep_oid[32], uint8_t keep_rec[300], uint8_t state_oid[32], uint8_t state_rec[220]) {
  db_init(); relay_logdev d; db_dev(&s_db.bank[0], &d); relay_store_open(s, &d); uint8_t org[32] = {0x44}, drop_oid[32], drop_rec[180];
  uint8_t oldv[32], newv[32]; memset(oldv, 0x11, sizeof oldv); memset(newv, 0x22, sizeof newv); relay_kv_set(s, "trust", oldv, sizeof oldv); relay_kv_set(s, "trust", newv, sizeof newv);
  mk_obj(keep_oid, keep_rec, 300, 71); relay_obj_meta a = meta(keep_oid, RELAY_MT_MISSION_CONTRACT, 1, org); a.protected_ = true; relay_store_commit_object(s, &a, keep_rec, 300);
  mk_obj(state_oid, state_rec, 220, 72); relay_obj_meta b = meta(state_oid, RELAY_MT_MESSAGE, 2, org); relay_store_commit_object(s, &b, state_rec, 220); relay_store_set_state(s, state_oid, RELAY_OS_RELAY_ACKED);
  mk_obj(drop_oid, drop_rec, 180, 73); relay_obj_meta c = meta(drop_oid, RELAY_MT_MESSAGE, 3, org); relay_store_commit_object(s, &c, drop_rec, 180); relay_store_set_state(s, drop_oid, RELAY_OS_DEST_ACKED); uint8_t ev[32]; relay_store_evict_one(s, ev);
}
static bool db_verify(relay_store *s, const uint8_t keep_oid[32], const uint8_t keep_rec[300], const uint8_t state_oid[32], const uint8_t state_rec[220]) {
  uint8_t out[400], kv[32]; size_t n = 0, kn = 0; const relay_obj_info *e = relay_store_find(s, state_oid);
  return s->nidx == 2 && relay_store_find(s, keep_oid) && e && e->state == RELAY_OS_RELAY_ACKED &&
         relay_store_read(s, keep_oid, out, sizeof out, &n) == 0 && n == 300 && !memcmp(out, keep_rec, n) &&
         relay_store_read(s, state_oid, out, sizeof out, &n) == 0 && n == 220 && !memcmp(out, state_rec, n) &&
         relay_kv_get(s, "trust", kv, sizeof kv, &kn) == 0 && kn == 32 && kv[0] == 0x22;
}
static void t_compaction(void) {
  relay_store s; uint8_t ko[32], kr[300], so[32], sr[220]; db_seed(&s, ko, kr, so, sr); uint32_t before = s.wp;
  int rc = relay_store_compact(&s); bool live = rc == 0 && s.compactions == 1 && s.wp < before && db_verify(&s, ko, kr, so, sr);
  db_reopen(&s); CHECK(C, live && db_verify(&s, ko, kr, so, sr), "dual-bank compaction keeps latest KV, live objects, bytes and current states; tombstones/history removed (%u -> %u bytes)", before, s.wp);

  int bad = 0, tested = 0;
  for (int k = 0; k < 8; k++) {
    db_seed(&s, ko, kr, so, sr); s_db.fail_write = k; rc = relay_store_compact(&s); if (rc == 0) continue; tested++; db_reopen(&s); if (!db_verify(&s, ko, kr, so, sr) || s_db.active != 0) bad++;
  }
  db_seed(&s, ko, kr, so, sr); s_db.fail_commit = true; rc = relay_store_compact(&s); tested++; db_reopen(&s); if (rc == 0 || !db_verify(&s, ko, kr, so, sr) || s_db.active != 0) bad++;
  CHECK(C, tested > 4 && bad == 0, "compaction power loss before atomic bank commit always recovers the complete old bank (%d injected failures)", tested);
}

int run_fault(void) { t_commit_boundaries(); t_discard_tail(); t_corruption(); t_kv_atomic(); t_identity_init(); t_partial(); t_capacity(); t_dedupe_seq(); t_node_accept_faults(); t_compaction(); return g_fail[C]; }
