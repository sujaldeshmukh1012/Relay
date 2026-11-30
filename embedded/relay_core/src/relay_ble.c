#include "relay/relay_ble.h"
#include <string.h>
void relay_uuid_le(uint8_t out[16], unsigned which) {
  static const uint8_t be[16] = { 0x7e, 0x1a, 0x00, 0x01, 0x6d, 0x4b, 0x4c, 0x52, 0x8f, 0x21, 0x52, 0x45, 0x4c, 0x41, 0x59, 0x31 };
  for (int i = 0; i < 16; i++) out[i] = be[15 - i];
  out[12] = (uint8_t)which; out[13] = 0x00;                 /* the 16-bit field 000N sits at BE bytes 2..3 -> LE bytes 13..12 */
}
size_t relay_adv_build_pdu(uint8_t out[31]) {
  out[0] = 2; out[1] = 0x01; out[2] = 0x06; out[3] = 17; out[4] = 0x07; relay_uuid_le(out + 5, 1); return 21;
}
size_t relay_adv_build_scan_rsp(const relay_identity *id, uint64_t secs, uint32_t caps, uint8_t out[31]) {
  uint8_t tid[16]; relay_discovery_temp_id(id, secs, tid);
  out[0] = 30; out[1] = 0x21; relay_uuid_le(out + 2, 1);
  out[18] = 'R'; out[19] = 'L'; out[20] = 1; memcpy(out + 21, tid, 8); out[29] = (uint8_t)(caps >> 8); out[30] = (uint8_t)caps;
  return 31;
}
