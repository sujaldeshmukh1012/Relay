# RELAY Core v1.0 Protocol Constants

Status: **Normative — frozen for v1.0.0**

This document is the single registry for numeric constants, UUIDs, field identifiers, limits, and Minimal Interoperability Profile 1 (MIP-1). It has precedence over every other document. Values MUST NOT be locally reassigned.

## 1. Version and profile

| Constant | Value |
|---|---|
| Specification release | `1.0.0` |
| Protocol major/minor | `1/0` |
| Object schema version | `1` |
| Fabric frame version | `1` |
| Minimal profile | `MIP-1` (`1`) |
| CBOR media type | `application/relay+cbor` |
| Container media type | `application/vnd.relay.container+cbor` |
| Container extension | `.relay` |
| Discovery marker | bytes `52 4c` (`RL`) |
| Fabric magic | bytes `52 4c` |
| Zero workspace ID | 32 zero bytes; pre-authentication control only |

## 2. Minimal Interoperability Profile 1

Every iOS, Android, and ESP32 v1 reference implementation MUST implement MIP-1 as a Verification Participant.

MIP-1 requires deterministic CBOR, SHA-256, HMAC-SHA-256, P-256 ES256/COSE_Sign1, every message marked required in `registry/message-types.csv`, all operators 0–15, transactional object storage, exact inventories, store-carry-forward, evidence-set merge, targeted invalidation, and the BLE role matrix below. It MUST accept signed object records up to 4096 bytes, signed session-control records up to 3072 bytes, 128 expression nodes, depth 16, 32 obligations, 64 dependencies, 32 inventory entries/page, one inbound transfer, and a 64-byte Fabric fragment payload. MIP-1 text is ASCII bytes U+0020..U+007E plus LF; the optional extended-text profile permits NFC UTF-8.

AI, Firebase, Internet, cloud synchronization, QR, local files on devices without a file interface, Wi-Fi, gateways, attachments, and experimental extensions are not required for MIP-1. Their absence MUST NOT prevent BLE object exchange or PROSP evaluation.

### BLE role matrix

| Platform | Central | Peripheral | Required interoperable path |
|---|---|---|---|
| iOS | MUST | MAY | iOS central → ESP32 peripheral |
| Android | MUST | MAY | Android central → ESP32 peripheral |
| ESP32 | MAY | MUST | advertises/connects as peripheral |

Phone-to-phone BLE is optional in v1. A phone MUST be able to reconnect later to the ESP32 and exchange in either chronological order. A platform unable to run its required role is not MIP-1 conformant.

## 3. Fixed BLE identifiers

| Item | UUID | Properties |
|---|---|---|
| Service | `7e1a0001-6d4b-4c52-8f21-52454c415931` | primary |
| Control | `7e1a0002-6d4b-4c52-8f21-52454c415931` | write-with-response, indicate |
| RX fragments | `7e1a0003-6d4b-4c52-8f21-52454c415931` | write, write-without-response |
| TX fragments | `7e1a0004-6d4b-4c52-8f21-52454c415931` | notify, indicate |
| Status/credit | `7e1a0005-6d4b-4c52-8f21-52454c415931` | read, write-with-response, notify |

## 4. Message identifiers

| ID | Symbol | Signed object | MIP-1 |
|---:|---|---|---|
| 1 | HELLO | yes | yes |
| 2 | CAPABILITIES | yes | yes |
| 3 | AUTH_CHALLENGE | yes | yes |
| 4 | AUTH_RESPONSE | yes | yes |
| 5 | INVENTORY | yes | yes |
| 6 | OBJECT_REQUEST | yes | yes |
| 7 | OBJECT_TRANSFER | no; Fabric frames carry the transfer | yes |
| 8 | ACK | yes | yes |
| 9 | ERROR | yes after HELLO; unsigned fatal framing error MAY only close | yes |
| 10 | SESSION_CLOSE | yes | yes |
| 256 | MISSION_CONTRACT | yes | yes |
| 257 | PROOF_CAPSULE | yes | yes |
| 258 | WITNESS_REQUEST | yes | yes |
| 259 | EVIDENCE_ATOM | yes | yes |
| 260 | COVERAGE_ATTESTATION | yes | yes |
| 261 | PROOF_REDUCTION | yes | yes |
| 262 | PROOF_MERGE | yes | yes |
| 263 | INVALIDATION | yes | yes |
| 264 | VERIFICATION_RESULT | yes | yes |
| 512–514 | AI_REQUEST/AI_RESPONSE/AI_CANCEL | yes | no |
| 768 | MESSAGE | yes | yes |
| 769 | ATTACHMENT_REFERENCE | yes | no |
| 770 | WORKSPACE_UPDATE | yes | yes |

## 5. Immutable object envelope

Every signed object is a canonical integer-keyed CBOR map. No field has a default; all required fields are encoded.

| Key | Name | Type and limit | Required |
|---:|---|---|---|
| 0 | protocol | `[uint8 major,uint8 minor]`; exactly `[1,0]` | yes |
| 1 | message_type | uint16 | yes |
| 2 | workspace_id | bstr32; zero exactly for HELLO, proposed nonzero workspace for AUTH_*, authorized nonzero workspace otherwise | yes |
| 3 | origin_device_id | bstr32 | yes |
| 4 | sequence | uint64 | yes |
| 5 | schema_version | uint16; exactly `1` | yes |
| 6 | payload | map | yes |
| 7 | audience | bstr32 or array 1..16 of bstr32 | no |
| 8 | not_before | epoch | no |
| 9 | expires | epoch | no |
| 10 | extension_flags | uint32; exactly `0` in v1 | yes |

Durable object sequence is monotonically increasing per `(origin_device_id,workspace_id)`. Session-only control sequence starts at zero independently in each connection and increments by one for each object sent. HELLO uses the zero workspace ID; AUTH_CHALLENGE and AUTH_RESPONSE use the proposed nonzero workspace ID. Sequence is not used to order evidence truth.

`object_id = SHA-256(canonical CBOR bytes of the complete immutable object map)`.

Signed record is COSE_Sign1 array `[protected:bstr, unprotected:{}, payload:bstr, signature:bstr64]`, optionally tagged with CBOR tag 18 on export; MIP-1 transmitters MUST omit tag 18 and receivers MUST accept either form. The protected map is `{1:-7,3:"application/relay+cbor",4:device_id}` and its exact canonical bytes are signed. The unprotected map MUST be empty in v1. External AAD is the empty byte string. The outer transfer record is `{0:object_id bstr32,1:cose_sign1 bstr}` where key 1 is a byte string holding the exact bytes of the untagged COSE_Sign1 array; no forwarding map is permitted in MIP-1. See §14.1.

HELLO contains the public key and is self-signed. The receiver derives the device ID from that key, compares it with envelope field 3 and protected `kid`, then verifies the signature. This proves key possession only; workspace trust is established later.

## 6. Common value schemas

| Name | Encoding |
|---|---|
| epoch | `{0:kind uint8,1:value uint64,2:uncertainty uint32}` |
| epoch kinds | `0 UNIX_MS`, `1 SOURCE_SEQUENCE`, `2 WORKSPACE_EPOCH` |
| scope | `{0:scope_id bstr32,1:entity_ids array 0..32 bstr32}` |
| evaluation context | `{0:scope,1:evaluation_epoch,2:time_confidence uint8,3:policy_epoch uint64,4:trust_policy_id bstr32}` |
| time confidence | `0 UNTRUSTED`, `1 APPROXIMATE`, `2 TRUSTED` |
| fixed point | `[coefficient int64,decimal_exponent int8 -9..9]`; zero uses exponent 0; nonzero coefficient is not divisible by 10 unless exponent is 9 |
| object reference list | array 0..64 of bstr32, sorted bytewise ascending, no duplicates |
| expression | array defined in PROSP; maximum 128 nodes/depth 16 |

MIP-1 membership credentials and envelope `not_before`/`expires`, when present, use WORKSPACE_EPOCH so a device without wall time can decide them. UNIX_MS validity requires the optional trusted-time capability; a participant lacking it retains the object as inactive and reports INCOMPLETE rather than treating it as valid or expired.

## 7. Payload field registry

Keys `0..127` are mandatory-to-understand. Keys `128..255` are optional-to-understand, MUST NOT affect v1 semantics, and are discarded when a receiver reconstructs an object (signed original bytes remain stored). Every unlisted key 0..127 causes `UNSUPPORTED_SCHEMA`.

### Session and transfer control

| Type | Key: name and type |
|---|---|
| HELLO | `0 versions array 1..4 of [major,min_minor,max_minor]`; `1 session_nonce bstr32`; `2 temporary_id bstr16 (derived per spec/04 §2 by every device type)`; `3 coarse_capabilities uint64`; `4 max_fragment_payload uint16 64..65535`; `5 public_cose_key map`; `6 role uint8 (0 initiator,1 responder)` |
| CAPABILITIES | `0 device_id bstr32`; `1 profile_ids array uint16`; `2 supported_message_types bstr97`; `3 supported_transports uint32`; `4 available_transports uint32`; `5 connection_roles uint8`; `6 max_fragment_payload uint16`; `7 max_object_record uint32`; `8 max_connections uint8`; `9 operator_bits bstr2`; `10 max_nodes uint16`; `11 max_depth uint8`; `12 max_obligations uint16`; `13 max_dependencies uint16`; `14 max_inventory_entries uint16`; `15 crypto_profiles uint16`; `16 storage_flags uint16`; `17 intelligence_flags uint16`; `18 optional_capabilities uint32`; `19 manifest_epoch uint64` |
| AUTH_CHALLENGE | `0 challenge bstr32`; `1 hello_transcript_hash bstr32`; `2 workspace_id bstr32`; `3 credential_id bstr32` |
| AUTH_RESPONSE | `0 challenge_object_id bstr32`; `1 auth_signature bstr64`; `2 membership_credential signed-record bstr 1..2048`; `3 policy_epoch uint64` |
| INVENTORY | `0 page uint32`; `1 final bool`; `2 entries array 0..128`; entry `[id bstr32,type uint16,size uint32,priority uint8,expires epoch-or-null]` sorted by id |
| OBJECT_REQUEST | `0 ids array 1..64 bstr32 sorted`; `1 resume array 0..64 of [object_id bstr32,contiguous_offset uint32]` sorted by id |
| ACK | `0 object_id bstr32`; `1 status uint8`; `2 relay bool`; `3 stored_epoch epoch`; `4 destination_id bstr32-or-null` |
| ERROR | `0 error_code uint16`; `1 offending_id bstr32-or-null`; `2 retryable bool`; `3 detail_code uint16` |
| SESSION_CLOSE | `0 reason uint16`; `1 last_received_sequence uint64` |

### Verification

| Type | Key: name and type |
|---|---|
| MISSION_CONTRACT | `0 contract_version uint32`; `1 question tstr 1..256 bytes`; `2 scope`; `3 expression`; `4 source_rules array 0..32 of [predicate uint32,role uint32]`; `5 freshness_rules array 0..32 of [predicate uint32,max_age uint64,epoch_kind uint8,min_confidence uint8]`; `6 coverage_rules array 0..32 of [predicate uint32,source bstr32,closed_world bool]`; `7 trust_policy_id bstr32`; `8 approval_ids array, exactly empty in MIP-1`; `9 limits [max_nodes,max_depth,max_obligations]`; `10 global_blocker_node_ids array 0..32 bstr16` |
| PROOF_CAPSULE | `0 contract_id bstr32`; `1 contract_version uint32`; `2 scope`; `3 evaluation_context`; `4 residual_expression`; `5 remaining_node_ids array 0..128 bstr16`; `6 satisfied_node_ids array 0..128 bstr16`; `7 required_dependencies object-reference-list`; `8 conflict_ids object-reference-list`; `9 coverage_ids object-reference-list`; `10 evidence_ids object-reference-list`; `11 parent_capsule_ids object-reference-list`; `12 valid_until epoch-or-null`; `13 max_forward_hops uint8`; `14 invalidation_ids object-reference-list` |
| WITNESS_REQUEST | `0 capsule_id bstr32`; `1 node_ids array 1..32 bstr16`; `2 predicate_ids array 1..32 uint32`; `3 authorized_source_ids array 0..32 bstr32`; `4 freshness_rule-or-null`; `5 coverage_rule-or-null`; `6 max_bytes uint32`; `7 expires epoch` |
| EVIDENCE_ATOM | `0 entity_id bstr32`; `1 predicate_id uint32`; `2 value typed-value`; `3 unit_id uint16`; `4 source_id bstr32`; `5 source_sequence uint64`; `6 observed_epoch epoch`; `7 uncertainty fixed-point-or-null`; `8 confirmation uint8`; `9 observation_commitment bstr32`; `10 dependencies object-reference-list`; `11 authorization_context bstr32` |
| COVERAGE_ATTESTATION | `0 source_id bstr32`; `1 scope`; `2 sequence_start uint64`; `3 sequence_end uint64`; `4 epoch_start epoch`; `5 epoch_end epoch`; `6 set_commitment bstr32`; `7 gaps array 0..32 of [start uint64,end uint64]` sorted/nonoverlapping |
| PROOF_REDUCTION | `0 parent_capsule_id bstr32`; `1 contract_id bstr32`; `2 evaluation_context`; `3 prior_residual_hash bstr32`; `4 resulting_residual expression`; `5 reduced_node_ids array 1..128 bstr16`; `6 evidence_ids object-reference-list`; `7 coverage_ids object-reference-list`; `8 invalidation_ids object-reference-list` |
| PROOF_MERGE | `0 contract_id bstr32`; `1 evaluation_context`; `2 input_capsule_ids array 2..16 bstr32 sorted`; `3 union_evidence_ids object-reference-list`; `4 union_coverage_ids object-reference-list`; `5 union_invalidation_ids object-reference-list`; `6 resulting_capsule_id bstr32` |
| INVALIDATION | `0 affected_ids array 1..64 bstr32 sorted`; `1 scope`; `2 reason uint16`; `3 replacement_ids object-reference-list`; `4 effective_epoch epoch`; `5 dependency_ids object-reference-list`; `6 authority_priority uint8, exactly 0 in v1` |
| VERIFICATION_RESULT | `0 contract_id bstr32`; `1 scope`; `2 evaluation_context`; `3 state uint8`; `4 root_value uint8`; `5 evidence_ids object-reference-list`; `6 coverage_ids object-reference-list`; `7 conflict_ids object-reference-list`; `8 residual_capsule_id bstr32-or-null`; `9 freshness_boundary epoch` |

### Intelligence and general

| Type | Key: name and type |
|---|---|
| AI_REQUEST | `0 request_id bstr32`; `1 task_id uint16`; `2 input_ids object-reference-list`; `3 inline_input bstr 0..1024`; `4 output_schema_id uint16`; `5 privacy_class uint8`; `6 allowed_locations uint8`; `7 max_input_bytes uint32`; `8 max_output_bytes uint32`; `9 expires epoch`; `10 policy_id bstr32` |
| AI_RESPONSE | `0 request_id bstr32`; `1 location uint8`; `2 provider tstr 0..64`; `3 model tstr 0..64`; `4 candidate bstr 0..2048`; `5 input_commitment bstr32`; `6 completed_epoch epoch`; `7 error uint16-or-null` |
| AI_CANCEL | `0 request_id bstr32`; `1 reason uint16` |
| MESSAGE | `0 content_type uint8 (0 UTF8)`; `1 body tstr 0..1024`; `2 reply_to bstr32-or-null` |
| ATTACHMENT_REFERENCE | `0 digest bstr32`; `1 media_type tstr 1..96`; `2 byte_length uint32`; `3 chunks array 0..64 bstr32` |
| WORKSPACE_UPDATE | `0 update_type uint8`; `1 policy_epoch uint64`; `2 subject_id bstr32`; `3 roles uint32`; `4 valid_from epoch`; `5 valid_until epoch-or-null`; `6 replacement_key map-or-null`; `7 reason uint16` |

Typed value is exactly one of `[0,bool]`, `[1,int64]`, `[2,fixed-point]`, `[3,tstr 0..128]`, `[4,bstr 0..256]`. Confirmation values: `0 CANDIDATE`, `1 OBSERVED`, `2 CONFIRMED`. MIP-1 admits only OBSERVED and CONFIRMED; CANDIDATE is retained/forwarded but cannot satisfy an expression. Evidence uncertainty is exactly null in MIP-1; quantitative uncertainty semantics are an extension.

A sender MUST split INVENTORY (at most 32 entries per page) and OBJECT_REQUEST (at most 16 `ids`, and `resume` entries only for those ids) so that every signed control record fits 3072 bytes; a receiver rejects a larger or over-limit record with LIMIT_EXCEEDED (1206) without allocating beyond the bound.

All listed payload fields are required unless their type says `-or-null`; a null field is still encoded. Set-like arrays are sorted and unique. Bitsets number bit `N` as the least-significant bit of byte `floor(N/8)`. `supported_message_types` uses the numeric message ID as N; unused/reserved bits are zero. `operator_bits` uses operator ID. `registry/capabilities.csv` is the sole numbering for HELLO `coarse_capabilities` (uint64, bit N = registry bit N, bits 18..63 zero) and CAPABILITIES `optional_capabilities` (uint32, bit N = registry bit N, bits 18..31 zero). A set registry bit means *supported*; `optional_capabilities` MUST equal the low 32 bits of the sender's HELLO `coarse_capabilities`. The `supported_transports`, `available_transports`, `connection_roles` and `intelligence_flags` fields are projections with their own local numbering: `supported_transports == (optional_capabilities>>2)&0x1F` (registry bits 2..6 → transport bits 0..4); `available_transports` MUST be a subset of `supported_transports` and means currently usable; `connection_roles` (registry bits 16..17 → role bits 0..1) MUST be a subset of `(optional_capabilities>>16)&3` and means currently available; `intelligence_flags == (optional_capabilities>>12)&7` (registry bits 12..14 → LOCAL, PEER, CLOUD). A receiver MUST reject (INVALID_OBJECT) a CAPABILITIES or HELLO that violates any equality/subset above. Every MIP-1 device MUST set registry bits 0, 1 and 2; iOS and Android MUST set bit 16 and ESP32 MUST set bit 17, and each MUST report that role in `connection_roles` while operational. Transport bits are `0 BLE`, `1 QR_TX`, `2 QR_RX`, `3 FILE`, `4 LOCAL_WIFI`. Crypto profile bit 0 is mandatory ES256. Storage flag bit 0 is transactional durability. Intelligence flags are zero for a MIP-1 device that does not advertise optional AI. Profile IDs are sorted unique. AI location bits are `0 LOCAL`, `1 PEER`, `2 CLOUD`, `3 MANUAL`; a request bitmask may combine them.

An evidence selector value term is `[selector]`; a literal value term is `[typed_value,unit_id]`. `observation_commitment = SHA-256(original_observation_bytes)`. `authorization_context` is the bstr32 ID of the policy/credential authorizing the atom. Coverage `set_commitment = SHA-256(canonical CBOR array of the ascending unique Evidence Atom IDs claimed in the covered source/scope/interval)`.

## 8. Operators and verification values

Operator IDs 0–15 are fixed as listed in `registry/operators.csv`. Expression encoding is `[operator_id uint8,node_id bstr16,arguments...]`; `node_id = first16(SHA-256(canonical CBOR of [operator_id,arguments...]))`.

Values: `0 FALSE`, `1 TRUE`, `2 UNKNOWN`, `3 CONFLICT`, `4 STALE`, `5 UNSUPPORTED`, `6 INVALID`. Result states: `0 SUPPORTED`, `1 BLOCKED`, `2 INCOMPLETE`, `3 CONFLICTED`, `4 STALE`, `5 UNSUPPORTED`, `6 INVALID`.

## 9. Transfer, ACK, and operational states

ACK status: `0 RECEIVED`, `1 DURABLY_STORED`, `2 REJECTED`, `3 DESTINATION_APPLIED`. Transfer lifecycle: `0 CREATED`, `1 STORED`, `2 QUEUED`, `3 TRANSFERRING`, `4 RECEIVED_VOLATILE`, `5 DURABLY_ACKED_RELAY`, `6 FORWARDED`, `7 DESTINATION_ACKED`, `8 EXPIRED`, `9 REJECTED`, `10 QUARANTINED`.

Session states: `0 DISCONNECTED`, `1 CONNECTED`, `2 HELLO_EXCHANGED`, `3 VERSION_SELECTED`, `4 AUTHENTICATING`, `5 AUTHENTICATED`, `6 AUTHORIZED`, `7 CAPABILITIES_EXCHANGED`, `8 LIMITS_SELECTED`, `9 INVENTORY_EXCHANGED`, `10 TRANSFERRING`, `11 CLOSING`, `12 CLOSED`.

## 10. Error codes

| Code | Symbol |
|---:|---|
| 1001 | UNSUPPORTED_PROTOCOL |
| 1002 | UNSUPPORTED_SCHEMA |
| 1003 | UNSUPPORTED_OPERATOR |
| 1101 | INVALID_SIGNATURE |
| 1102 | UNAUTHORIZED_SOURCE |
| 1103 | UNTRUSTED_WORKSPACE |
| 1104 | AUTHENTICATION_FAILED |
| 1105 | REPLAY_OR_SEQUENCE_ROLLBACK |
| 1201 | INVALID_OBJECT |
| 1202 | MISSING_DEPENDENCY |
| 1203 | EXPIRED_OBJECT |
| 1204 | INSUFFICIENT_STORAGE |
| 1205 | OBJECT_TOO_LARGE |
| 1206 | LIMIT_EXCEEDED |
| 1207 | INVALID_CANONICAL_ENCODING |
| 1301 | COMMUNICATION_INTERRUPTED |
| 1302 | TRANSFER_TIMEOUT |
| 1303 | FRAGMENT_INTEGRITY_FAILED |
| 1304 | FLOW_CONTROL_VIOLATION |
| 1401 | INFERENCE_UNAVAILABLE |
| 1402 | INFERENCE_PROHIBITED |
| 1501 | INVALID_REDUCTION |
| 1502 | INCOMPATIBLE_CONTRACT |
| 1503 | UNRESOLVED_CONTRADICTION |
| 1504 | INCOMPATIBLE_EVALUATION_CONTEXT |

## 11. Fabric frame constants

All integers are unsigned big-endian. Header is 70 bytes. `total` is the complete outer signed-record byte count and negotiated `max_object_record` applies to it:

`magic[2] version[1] flags[1] session_id[4] transfer_id[16] object_id[32] total[4] offset[4] length[2] header_crc32c[4]`

`header_crc32c` is CRC-32C Castagnoli over the preceding 66 header bytes. Payload follows, then `payload_sha256[32]`. Flags: `0x01 FIRST`, `0x02 FINAL`, `0x04 RETRANSMIT`; bits 3–7 MUST be zero. A frame is invalid unless `length` equals received payload bytes, `offset+length<=total`, `total<=negotiated max_object_record`, and SHA-256(payload) matches.

Credit/status message on the Status characteristic (semantics in §14.2) is canonical CBOR `{0:session_id,1:credit_bytes,2:max_concurrent,3:acks}`, where `acks` is 0..32 entries `[transfer_id,contiguous_offset,missing_ranges]`; each range is `[start,end)` sorted/nonoverlapping. Initial credit is zero until explicitly advertised. Credit counts payload bytes, is consumed once per newly received byte, and is replenished only by a later status value.

`session_id = first4(SHA-256(initiator_nonce || responder_nonce))`, interpreted as uint32 big-endian. `transfer_id = first16(SHA-256(object_id || sender_device_id || session_id_be))`. Initial frames are sent in ascending offset with payload length `min(negotiated_max_fragment_payload,total-offset)`. FIRST is set exactly at offset 0; FINAL exactly when `offset+length=total`. Retransmissions set RETRANSMIT and preserve the same offset/bytes.

### BLE segmentation of Fabric frames

A serialized Fabric frame or signed control record may exceed one GATT attribute value. Each Control/RX/TX/Status GATT value begins with a 5-byte segment header: `segment_flags u8 | frame_sequence u16 BE | segment_index u8 | segment_count u8`, followed by bytes. Flag `0x01` means first and `0x02` last; other bits are zero. `segment_count` is 1..255, index is 0..count-1, FIRST/LAST flags agree with index, and all segments use one sequence. Values are sent in increasing index. A missing/out-of-order segment discards only that in-memory value; object-level missing ranges request Fabric data again, while a control timeout repeats the signed control object. Segment payload is `negotiated_att_value_length - 5`; MIP-1 requires an ATT value length of at least 20. `frame_sequence` starts at zero independently for each characteristic and direction and wraps modulo 65536; at most one segmented value per characteristic/direction may be in assembly. The central writes its receive-credit Status to the Status characteristic; the peripheral notifies its receive-credit Status.

## 12. Cryptographic constants

Curve P-256/secp256r1; uncompressed coordinates x/y are exactly 32-byte big-endian. COSE_Key is `{1:2,-1:1,-2:x,-3:y}`. Device ID is SHA-256 of its deterministic CBOR bytes. A receiver MUST validate that the point is on P-256, not infinity, and coordinates are in range.

COSE Sig_structure is canonical CBOR `['Signature1', protected, h'', payload]`; ES256 signs SHA-256 of those bytes. `r` and `s` are 32-byte big-endian concatenated. Reject zero/out-of-range r/s and high-S where `s > n/2`, with `n=FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`.

HELLO transcript hash is `SHA-256(canonical(initiator HELLO immutable object) || canonical(responder HELLO immutable object) || 0x01 || 0x00)`. Initiator is the transport connector/central. AUTH_RESPONSE `auth_signature` is raw low-S ES256 over SHA-256 of:

`UTF8('RELAY-AUTH-1') || initiator_nonce || responder_nonce || challenge || hello_transcript_hash || workspace_id || challenge_object_id`.

The concatenation is hashed once with SHA-256; `auth_signature` is ECDSA over that already-computed digest using a prehashed-SHA-256 API (no second hash). AUTH_RESPONSE envelope signature and inner auth signature are both required. The credential is a COSE_Sign1 WORKSPACE_UPDATE with update_type `0 ENROLL`, signed by a configured workspace-authority key; subject ID, roles, validity, workspace ID, and policy epoch MUST match the session. v1 defines authentication and integrity but no RELAY-layer confidentiality or session encryption.

## 13. Reserved registries

Unit IDs: `0 NONE`, `1 BOOLEAN`, `2 COUNT`, `3 MILLISECOND`, `4 METER`, `5 CELSIUS_X100`, `6 PERCENT_X100`. Privacy: `0 PUBLIC_EXERCISE`, `1 WORKSPACE`, `2 RESTRICTED_AUDIENCE`, `3 LOCAL_ONLY`. Roles bitmask: `0x01 TRANSPORT`, `0x02 VERIFY`, `0x04 WORKSPACE_AUTHORITY`, `0x08 CONTRACT_APPROVER`, `0x10 EVIDENCE_AUTHORITY`, `0x20 AI_PROVIDER`, `0x40 TIME_AUTHORITY`, `0x80 GATEWAY`.

MIP-1 uses one trust policy whose ID is `aa6abe33eb0c47b3fa520d0577ae5c8cbdad9d18ce86d58256df9135b2b70fdb`, equal to `SHA-256(UTF8("RELAY-MIP1-TRUST-1"))`. WORKSPACE_AUTHORITY issues workspace updates; CONTRACT_APPROVER may originate/activate contracts; source_rules name the role allowed for each evidence predicate; VERIFY may originate reductions, merges and results; TRANSPORT may forward but not originate evidence by that fact alone. Contract activation is the authorized origin's signature and explicit application action; approval_ids is reserved as an empty array in MIP-1.

Predicate IDs and AI task IDs `0..1023` are workspace-defined and MUST be interpreted only with the contract/policy object identified by ID. `1024..65535` are reserved for a future central registry. Unknown predicates remain opaque evidence and cannot satisfy an expression.

## 14. v1.0.1 clarifications (normative)

These rules resolve ambiguities found by the first independent implementations. Where they differ from earlier text in this release, this section governs. Section numbers ISSUES-xxx refer to `ISSUES.md`.

### 14.1 Records on the wire (EMB-001, IOS-012)

Every signed object is transmitted as the outer transfer record `{0:object_id,1:bstr(COSE_Sign1)}`, both on Control (session control objects) and in Fabric frames (durable objects). The receiver recomputes `object_id` from the COSE payload and rejects a mismatch with INVALID_OBJECT. The exception is AUTH_RESPONSE field 2 `membership_credential`, which carries the bare untagged COSE_Sign1 bytes of the credential (not wrapped in a transfer record).

### 14.2 Credit (EMB-002, IOS-001)

`credit_bytes` is a cumulative, nondecreasing uint64 per session and direction: the total number of first-transmission payload bytes the receiver permits the sender to have sent in this session. A receiver SHOULD set it to `(distinct payload bytes accepted so far this session) + window`. The sender may transmit a first-time byte only while `first_time_bytes_sent + length <= credit_bytes`. Frames with the RETRANSMIT flag consume no credit. A status value lower than the last one seen is ignored, so duplicated, reordered or repeated Status notifications are harmless. Initial credit is zero. Counters restart at zero in every session; after reconnect, bytes sent from a resume offset are first-time bytes. A receiver SHOULD re-send its Status when it has not changed for 1 second while a transfer is stalled.

### 14.3 CBOR limits and set-like arrays (IOS-002, IOS-008)

The maximum nesting depth of any decoded CBOR item is 24. The PROSP expression depth limit (16) is counted in expression nodes and enforced separately. These arrays are set-like (sorted bytewise ascending by canonical encoding, no duplicates, else INVALID_OBJECT): `audience`, `entity_ids`, every `*_ids` or object-reference list, `*_node_ids`, `predicate_ids`, `profile_ids`, `source_rules`, `freshness_rules`, `coverage_rules`, `authorized_source_ids`, `gaps` (also non-overlapping), and the entry/request/resume/ack lists already stated as sorted. Expression child order, `versions`, `limits` and typed-value arrays are ordered and not set-like. Unknown keys in nested maps (scope, epoch, evaluation context, COSE_Key, selector, typed value) cause INVALID_OBJECT; the 0..127/128..255 rule applies only to envelope and payload maps (EMB-017).

### 14.4 Trust state (EMB-012, IOS-007, EMB-003, IOS-005, IOS-006, EMB-009, IOS-004)

- WORKSPACE_UPDATE `ENROLL` (0) and `ROTATE_KEY` (3) MUST carry `replacement_key` = the subject's COSE_Key; `subject_id` MUST equal `SHA-256` of its canonical encoding. A verifier learns a device's public key from an authenticated HELLO or from such an authority-signed update; it MUST NOT accept a durable object whose origin key is unknown as valid, but MUST retain it as incomplete with MISSING_DEPENDENCY (1202) and request the update named by its `authorization_context`, instead of rejecting it with 1102.
- `authorization_context` of every Evidence Atom is the object ID of an authority-signed WORKSPACE_UPDATE whose `subject_id` equals the atom's `source_id`.
- The current WORKSPACE_EPOCH value is the highest `policy_epoch` among valid authority-signed WORKSPACE_UPDATE objects the device holds (0 if none). A credential is valid when its `valid_from <= current WORKSPACE_EPOCH <= valid_until` (null = unbounded); a credential whose epoch kind is not WORKSPACE_EPOCH is not valid in MIP-1.
- A subject's roles are those of its highest-`policy_epoch` update held (ENROLL or CHANGE_ROLES); a held valid REVOKE for the subject at an equal or higher policy epoch removes all roles. No historic role resolution is performed: admissibility uses the receiver's current state.
- A source holds a role value `r` only if it holds every bit set in `r`.
- AUTH_CHALLENGE `credential_id` is the object ID of the challenger's own ENROLL credential; verifiers only check that it is 32 bytes.
- Unit IDs: `0..6` registered, `7..255` workspace-defined (compared by equality only), `256..65535` reserved; an atom carrying a reserved unit is inadmissible.

### 14.5 Capability minimum (EMB-010)

A HELLO or CAPABILITIES whose `optional_capabilities`/`coarse_capabilities` lacks any of registry bits 0, 1, 2 is rejected with INVALID_OBJECT, as in `capabilities.json`. Any other sub-MIP-1 limit, operator, profile or transport set is an incompatibility (error 1001) at negotiation.

### 14.6 Audience and relays (IOS-010)

An `audience` restricts which devices may apply or display an object, not which workspace members may carry it. An authenticated workspace member holding the TRANSPORT role MAY store, inventory and forward an audience-restricted object; a device not named in `audience` MUST NOT evaluate or display it. v1 provides no confidentiality (see KNOWN_LIMITATIONS).

### 14.7 Discovery and ACK details (EMB-013, EMB-016, EMB-014)

`capability_low16` in advertising service data is big-endian. A relay ACK sets `relay=true`, `destination_id=null` and `stored_epoch` to the device's current WORKSPACE_EPOCH value `{0:2,1:value,2:0}` (kind 2) unless it has a trusted UNIX_MS clock. A rejected durable object is answered by ACK status REJECTED followed by an ERROR carrying the error code and offending ID. A device with no durable time source SHOULD (not MUST) expire partial transfers by storage pressure, oldest first; the 24-hour rule applies where a durable clock exists.

### 14.8 Contract acceptance (IOS-016, EMB-004)

A MISSION_CONTRACT that violates any structural or semantic rule of spec/05 (unknown predicate without source_rule, bad blocker ID, NOT without closed-world coverage, more than 32 obligations, more than 128 nodes, depth over 16) is rejected at acceptance with INVALID_OBJECT (LIMIT_EXCEEDED, 1206, for a limit). An evaluator handed such a contract still returns INVALID.