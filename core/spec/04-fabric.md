# RELAY Fabric

## 1. Common transport behavior

Each adapter declares discovery, directionality, streaming, connection, fragmentation, link ACK, link encryption, background behavior, maximum frame, and cost. Fabric presents complete canonical object records upward. Link encryption never substitutes for object authorization or at-rest policy.

Frames use the exact 70-byte big-endian header and integrity fields in Protocol Constants §11. The full object ID is present in every frame; prefixes are forbidden. BLE carries each frame through the 5-byte segmentation layer defined there, so no ATT MTU assumption is required.

Maximum header-decoded values MUST be checked before buffering. `offset + length <= total`; overlap is allowed only when bytes match. Reassembly is keyed by authenticated peer, session, transfer, and full object ID learned in the first fragment. Completion requires continuous coverage `[0,total)` and verification of the canonical record/object ID.

Receiver flow control uses the canonical Status value in Protocol Constants §11 with the cumulative-credit semantics of §14.2. Sender MUST NOT send payload while credit is zero or exceed concurrent-transfer allowance. Selective ACK carries contiguous durable offset and missing ranges. A receiver checkpoints and only advertises durable contiguous progress; after reconnect, OBJECT_REQUEST resume offsets are therefore safe. Duplicate bytes do not consume credit; overlapping bytes that differ abort that transfer with 1303.

## 2. Discovery privacy

MIP-1 ESP32 advertising is split across two PDUs because both items cannot fit one 31-byte PDU. The advertising PDU carries Flags and the complete 128-bit Service UUID. The scan response carries one Service Data–128-bit UUID AD structure (type `0x21`) keyed by the Service UUID, whose 13 data bytes are `marker[2] || major[1] || temporary_id_prefix[8] || capability_low16[2]`; `capability_low16` is the low 16 bits of HELLO `coarse_capabilities`, big-endian. Centrals scan by Service UUID and MUST NOT require the scan response to connect: service data is a hint only, and absence of it never prevents HELLO. `temporary_id = first16(HMAC-SHA256(discovery_secret, boot_nonce || window_be))`, where the secret is 32 persistent CSPRNG bytes, boot_nonce is 16 fresh CSPRNG bytes per boot, and `window_be` is `floor(monotonic_seconds/900)` as uint64 big-endian. Every device type uses this derivation for HELLO `temporary_id`. The prefix is its first eight bytes. It rotates on the first advertisement after a window boundary. Advertisements MUST NOT contain a device ID, workspace ID, name, evidence, or location.

## 3. BLE profile

The globally fixed v1 UUIDs are:

- Service: `7e1a0001-6d4b-4c52-8f21-52454c415931`
- Control (write/indicate): `7e1a0002-6d4b-4c52-8f21-52454c415931`
- RX fragments (write/write-without-response): `7e1a0003-6d4b-4c52-8f21-52454c415931`
- TX fragments (notify/indicate): `7e1a0004-6d4b-4c52-8f21-52454c415931`
- Status/credit (read/write-with-response/notify): `7e1a0005-6d4b-4c52-8f21-52454c415931`

Implementations MUST negotiate application payload and use BLE segmentation even with a larger MTU. Control uses writes-with-response/indications. Data may use notifications or writes-without-response only under credit flow control.

The MIP-1 role matrix is normative: iOS and Android MUST implement central; ESP32 MUST implement peripheral. Other roles are optional and advertised only while available. The ESP32 exposes one service instance, accepts one MIP-1 connection, indicates Control responses, and notifies Status/TX only after the central subscribes. A central MUST complete discovery/subscription before HELLO. Control objects use Control; Fabric frames use RX toward peripheral and TX toward central. The central writes its receive credit to Status; the peripheral notifies its receive credit there. Every value uses BLE segmentation.

## 4. QR profile

A QR packet is Base45 per RFC 9285 (uppercase alphabet) of canonical CBOR `{0:"RQ1",1:object_id,2:index,3:count,4:fragment,5:crc32c}`. CRC-32C is over fragment bytes. `count` is 1..64, index is 0..count-1, and each fragment is at most 800 bytes. Fragments are the contiguous equal-size partition chosen by the sender except the shorter final fragment. Reconstruct in index order, verify full record/object ID, then apply normal validation. QR is unidirectional; ACK is a separate QR/object.

## 5. Local container profile

File extension is `.relay`, MIME `application/vnd.relay.container+cbor`. The v1 container is exactly canonical CBOR `{0:"RELAY1",1:created_epoch,2:records}`, with records 1..1024 outer transfer records. Import is never trusted because it came from local storage. Export SHOULD use an atomic temporary file and rename. Removable media does not convey authority.

## 6. Experimental local Wi-Fi

Local Wi-Fi has no frozen v1 transport profile and MUST NOT be claimed as RELAY/1 transport conformance. An experiment may carry unchanged session/Fabric records, but its discovery, port, TLS and framing require a future registered profile.

## 7. Routing and encounter scheduling

The mandatory router is encounter-based store-carry-forward. It exchanges bounded inventories, requests exact missing IDs, respects audience/policy/hop limits, and records relay ACK separately. No node claims a route exists merely from historic contact.

Optional adapters for ESP-NOW, LoRa, serial, USB, satellite gateway, and cloud sync MUST define framing, payload limits, directionality, security, and cost while carrying unchanged canonical records. They require registered capability bits.

## 8. Interruption and resumption

For MIP-1, the receiver checkpoints after each completely validated fragment before including it in contiguous durable offset. It MAY batch noncontiguous-range metadata for at most 5 seconds, but a clean disconnect checkpoints it first. Partial transfers expire after 24 hours unless the object expiry is earlier (devices without a durable clock follow Protocol Constants §14.7). Expiry deletes only partial bytes and causes the next request offset to be zero. Object-level durable ACK occurs only after complete record validation and the acceptance transaction.
