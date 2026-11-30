/* BLE identifiers and advertising payload builders (portable; NimBLE-free so they are host-testable).
 * UUID byte order: BLE/NimBLE transmit 128-bit UUIDs little-endian; the textual UUID is big-endian. */
#ifndef RELAY_BLE_H
#define RELAY_BLE_H
#include "relay_types.h"
#include "relay_node.h"
/* which: 1 service, 2 Control, 3 RX, 4 TX, 5 Status  ->  7e1a000N-6d4b-4c52-8f21-52454c415931, little-endian bytes */
void relay_uuid_le(uint8_t out[16], unsigned which);
/* Advertising PDU: Flags (LE general discoverable, BR/EDR unsupported) + complete 128-bit Service UUID list = 21 bytes. */
size_t relay_adv_build_pdu(uint8_t out[31]);
/* Scan response: ONE AD structure, type 0x21 (service data 128-bit): UUID(LE) + marker 'R''L' + major + temp_id[0..7] + capability_low16 (big-endian). 31 bytes. */
size_t relay_adv_build_scan_rsp(const relay_identity *id, uint64_t monotonic_s, uint32_t hello_coarse_caps, uint8_t out[31]);
#endif
