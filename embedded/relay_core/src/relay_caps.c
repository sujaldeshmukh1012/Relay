#include "relay/relay_caps.h"
#include "relay/relay_object.h"
#include <string.h>

static void setbit(uint8_t *b, unsigned n) { b[n >> 3] |= (uint8_t)(1u << (n & 7)); }
void relay_caps_esp32_default(relay_caps *c, const uint8_t id[32], uint64_t epoch) {
  memset(c, 0, sizeof *c); memcpy(c->device_id, id, 32);
  c->profile_ids[0] = 1; c->nprofiles = 1;
  for (unsigned t = 1; t <= 10; t++) setbit(c->msg_types, t);
  for (unsigned t = 256; t <= 264; t++) setbit(c->msg_types, t);
  setbit(c->msg_types, 768); setbit(c->msg_types, 770);
  c->optional_capabilities = (1u << RELAY_CAP_TRANSPORT_PARTICIPANT) | (1u << RELAY_CAP_VERIFICATION_PARTICIPANT) | (1u << RELAY_CAP_BLE) | (1u << RELAY_CAP_BLE_PERIPHERAL);
  c->supported_transports = (c->optional_capabilities >> 2) & 0x1F; c->available_transports = c->supported_transports;
  c->connection_roles = 2; c->max_frag = RELAY_OUR_FRAG_PAYLOAD; c->max_object_record = RELAY_MAX_OBJECT_RECORD; c->max_connections = 1;
  c->operator_bits[0] = 0xFF; c->operator_bits[1] = 0xFF; c->max_nodes = RELAY_MAX_NODES; c->max_depth = RELAY_MAX_DEPTH;
  c->max_obligations = RELAY_MAX_OBLIGATIONS; c->max_dependencies = RELAY_MAX_DEPENDENCIES; c->max_inventory = RELAY_INVENTORY_PAGE;
  c->crypto_profiles = 1; c->storage_flags = 1; c->intelligence_flags = 0; c->manifest_epoch = epoch;
}
uint64_t relay_caps_hello_bits(const relay_caps *c) { return c->optional_capabilities; }
int relay_caps_check_projection(uint32_t opt, uint32_t sup, uint32_t avail, uint8_t roles, uint16_t intel) {
  if (opt >> 18) return RELAY_E_INVALID_OBJECT;
  if ((opt & 7u) != 7u) return RELAY_E_INVALID_OBJECT;   /* MIP-1 devices MUST set registry bits 0,1,2 (vector: mip1_missing_verification_bit -> 1201) */
  if (sup != ((opt >> 2) & 0x1F)) return RELAY_E_INVALID_OBJECT;
  if (avail & ~sup) return RELAY_E_INVALID_OBJECT;
  if (roles & ~((opt >> 16) & 3)) return RELAY_E_INVALID_OBJECT;
  if (intel != ((opt >> 12) & 7)) return RELAY_E_INVALID_OBJECT;
  return 0;
}
int relay_caps_encode(const relay_caps *c, uint8_t *out, size_t cap, size_t *n) {
  relay_w w; relay_w_init(&w, out, cap);
  relay_w_map(&w, 20);
  relay_w_uint(&w, 0); relay_w_bstr(&w, c->device_id, 32);
  relay_w_uint(&w, 1); relay_w_arr(&w, c->nprofiles); for (int i = 0; i < c->nprofiles; i++) relay_w_uint(&w, c->profile_ids[i]);
  relay_w_uint(&w, 2); relay_w_bstr(&w, c->msg_types, 97);
  relay_w_uint(&w, 3); relay_w_uint(&w, c->supported_transports); relay_w_uint(&w, 4); relay_w_uint(&w, c->available_transports);
  relay_w_uint(&w, 5); relay_w_uint(&w, c->connection_roles); relay_w_uint(&w, 6); relay_w_uint(&w, c->max_frag);
  relay_w_uint(&w, 7); relay_w_uint(&w, c->max_object_record); relay_w_uint(&w, 8); relay_w_uint(&w, c->max_connections);
  relay_w_uint(&w, 9); relay_w_bstr(&w, c->operator_bits, 2); relay_w_uint(&w, 10); relay_w_uint(&w, c->max_nodes);
  relay_w_uint(&w, 11); relay_w_uint(&w, c->max_depth); relay_w_uint(&w, 12); relay_w_uint(&w, c->max_obligations);
  relay_w_uint(&w, 13); relay_w_uint(&w, c->max_dependencies); relay_w_uint(&w, 14); relay_w_uint(&w, c->max_inventory);
  relay_w_uint(&w, 15); relay_w_uint(&w, c->crypto_profiles); relay_w_uint(&w, 16); relay_w_uint(&w, c->storage_flags);
  relay_w_uint(&w, 17); relay_w_uint(&w, c->intelligence_flags); relay_w_uint(&w, 18); relay_w_uint(&w, c->optional_capabilities);
  relay_w_uint(&w, 19); relay_w_uint(&w, c->manifest_epoch);
  if (w.ovf) return RELAY_L_BUFFER;
  *n = w.len;
  return 0;
}
int relay_caps_decode(relay_cur pl, relay_caps *c) {
  relay_cur f; uint64_t u; const uint8_t *p; size_t n; memset(c, 0, sizeof *c);
#define U(k, dst, T) if (!rc_map_find(&pl, k, &f) || !rc_uint(&f, &u)) return RELAY_E_INVALID_OBJECT; dst = (T)u;
  if (!rc_map_find(&pl, 0, &f) || !rc_bstr(&f, &p, &n)) return RELAY_E_INVALID_OBJECT;
  memcpy(c->device_id, p, 32);
  if (!rc_map_find(&pl, 1, &f) || !rc_arr(&f, &n) || n > 4) return RELAY_E_LIMIT_EXCEEDED;
  c->nprofiles = (uint8_t)n;
  for (size_t i = 0; i < n; i++) { rc_uint(&f, &u); c->profile_ids[i] = (uint16_t)u; }
  if (!rc_map_find(&pl, 2, &f) || !rc_bstr(&f, &p, &n)) return RELAY_E_INVALID_OBJECT;
  memcpy(c->msg_types, p, 97);
  U(3, c->supported_transports, uint32_t) U(4, c->available_transports, uint32_t) U(5, c->connection_roles, uint8_t) U(6, c->max_frag, uint16_t)
  U(7, c->max_object_record, uint32_t) U(8, c->max_connections, uint8_t)
  if (!rc_map_find(&pl, 9, &f) || !rc_bstr(&f, &p, &n)) return RELAY_E_INVALID_OBJECT;
  memcpy(c->operator_bits, p, 2);
  U(10, c->max_nodes, uint16_t) U(11, c->max_depth, uint8_t) U(12, c->max_obligations, uint16_t) U(13, c->max_dependencies, uint16_t)
  U(14, c->max_inventory, uint16_t) U(15, c->crypto_profiles, uint16_t) U(16, c->storage_flags, uint16_t) U(17, c->intelligence_flags, uint16_t)
  U(18, c->optional_capabilities, uint32_t) U(19, c->manifest_epoch, uint64_t)
#undef U
  return relay_caps_check_projection(c->optional_capabilities, c->supported_transports, c->available_transports, c->connection_roles, c->intelligence_flags);
}
static uint32_t mn32(uint32_t a, uint32_t b) { return a < b ? a : b; }
int relay_caps_negotiate(const relay_caps *a, const relay_caps *b, relay_limits *e) {
  bool p1a = false, p1b = false;
  for (int i = 0; i < a->nprofiles; i++) if (a->profile_ids[i] == 1) p1a = true;
  for (int i = 0; i < b->nprofiles; i++) if (b->profile_ids[i] == 1) p1b = true;
  if (!p1a || !p1b) return RELAY_E_UNSUPPORTED_PROTOCOL;
  if ((b->optional_capabilities & 7u) != 7u) return RELAY_E_UNSUPPORTED_PROTOCOL;       /* peer lacks TP|VP|BLE */
  if (!(b->crypto_profiles & 1) || !(b->storage_flags & 1)) return RELAY_E_UNSUPPORTED_PROTOCOL;
  if (!(b->supported_transports & 1) || !(b->available_transports & 1)) return RELAY_E_UNSUPPORTED_PROTOCOL; /* no common usable transport */
  for (unsigned t = 1; t <= 10; t++) if (!relay_bit(b->msg_types, t)) return RELAY_E_UNSUPPORTED_PROTOCOL;
  for (unsigned t = 256; t <= 264; t++) if (!relay_bit(b->msg_types, t)) return RELAY_E_UNSUPPORTED_PROTOCOL;
  if (!relay_bit(b->msg_types, 768) || !relay_bit(b->msg_types, 770)) return RELAY_E_UNSUPPORTED_PROTOCOL;
  if (b->operator_bits[0] != 0xFF || b->operator_bits[1] != 0xFF) return RELAY_E_UNSUPPORTED_PROTOCOL;
  if (b->max_object_record < RELAY_MAX_OBJECT_RECORD || b->max_nodes < RELAY_MAX_NODES || b->max_depth < RELAY_MAX_DEPTH ||
      b->max_obligations < RELAY_MAX_OBLIGATIONS || b->max_dependencies < RELAY_MAX_DEPENDENCIES || b->max_inventory < RELAY_INVENTORY_PAGE ||
      b->max_frag < RELAY_MIN_FRAG_PAYLOAD) return RELAY_E_UNSUPPORTED_PROTOCOL;
  e->max_frag = (uint16_t)mn32(a->max_frag, b->max_frag); e->max_object_record = mn32(a->max_object_record, b->max_object_record);
  e->max_nodes = (uint16_t)mn32(a->max_nodes, b->max_nodes); e->max_depth = (uint8_t)mn32(a->max_depth, b->max_depth);
  e->max_obligations = (uint16_t)mn32(a->max_obligations, b->max_obligations); e->max_dependencies = (uint16_t)mn32(a->max_dependencies, b->max_dependencies);
  e->max_inventory = (uint16_t)mn32(a->max_inventory, b->max_inventory);
  return 0;
}
