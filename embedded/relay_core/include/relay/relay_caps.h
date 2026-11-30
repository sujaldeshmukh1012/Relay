/* Capability manifest (CAPABILITIES payload, PROTOCOL_CONSTANTS s7 projections) and negotiation. */
#ifndef RELAY_CAPS_H
#define RELAY_CAPS_H
#include "relay_types.h"
#include "relay_cbor.h"

typedef struct {
  uint8_t device_id[32]; uint16_t profile_ids[4]; uint8_t nprofiles; uint8_t msg_types[97];
  uint32_t supported_transports, available_transports; uint8_t connection_roles;
  uint16_t max_frag; uint32_t max_object_record; uint8_t max_connections; uint8_t operator_bits[2];
  uint16_t max_nodes; uint8_t max_depth; uint16_t max_obligations, max_dependencies, max_inventory;
  uint16_t crypto_profiles, storage_flags, intelligence_flags; uint32_t optional_capabilities; uint64_t manifest_epoch;
} relay_caps;
typedef struct { uint16_t max_frag; uint32_t max_object_record; uint16_t max_nodes; uint8_t max_depth; uint16_t max_obligations, max_dependencies, max_inventory; } relay_limits;

/* ESP32 MIP-1 manifest: registry bits 0,1,2,17; BLE peripheral currently available. */
void relay_caps_esp32_default(relay_caps *c, const uint8_t device_id[32], uint64_t manifest_epoch);
uint64_t relay_caps_hello_bits(const relay_caps *c);    /* HELLO coarse_capabilities == optional_capabilities (low 32) */
int relay_caps_encode(const relay_caps *c, uint8_t *out, size_t cap, size_t *n);
int relay_caps_decode(relay_cur payload, relay_caps *c);   /* 1201 on any projection violation */
int relay_caps_check_projection(uint32_t optional, uint32_t supported_tx, uint32_t available_tx, uint8_t roles, uint16_t intel);
int relay_caps_negotiate(const relay_caps *local, const relay_caps *peer, relay_limits *eff);  /* 0 or 1001 (peer below MIP-1) */
static inline bool relay_bit(const uint8_t *b, unsigned n) { return (b[n >> 3] >> (n & 7)) & 1; }
#endif
