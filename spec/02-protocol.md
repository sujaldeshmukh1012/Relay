# RELAY Protocol Specification

## 1. Session state machine

For bidirectional transports the only legal forward state path is:

`CONNECTED → HELLO_EXCHANGED → VERSION_SELECTED → AUTHENTICATING → AUTHENTICATED → AUTHORIZED → CAPABILITIES_EXCHANGED → LIMITS_SELECTED → INVENTORY_EXCHANGED → TRANSFERRING → CLOSING → CLOSED`.

Any validation failure enters `CLOSING`; a fatal framing or authentication failure closes immediately. No private inventory or object MAY be sent before `AUTHORIZED`.

### 1.1 HELLO and version selection

The central/connector is initiator and sends HELLO first; the peripheral/listener replies. HELLO is self-signed and includes the public COSE_Key. Neither HELLO contains workspace hints. Each receiver validates the key/ID/signature binding before advancing. Select the highest common minor for major 1; with v1 this is 0. No common major produces error 1001 and closure.

### 1.2 Authentication

After version selection, initiator sends AUTH_CHALLENGE and receives AUTH_RESPONSE, then responder sends its challenge and receives a response. The exact transcript, input concatenation, credential encoding, and two required signatures are defined in Protocol Constants §12.

Both directions MUST complete before AUTHENTICATED. Credentials MUST validate to the same nonzero workspace ID, must bind the HELLO device ID, include the required MIP-1 roles, be within their validity policy, and not be revoked at the receiver's known policy epoch. Otherwise send error 1104 when possible and close. AUTHORIZED follows only after object-type/role policy is loaded.

### 1.3 Negotiation

After authorization, each side sends CAPABILITIES. The effective value of every numeric maximum is the minimum. A feature is usable only if its support bit and availability bit are present on the device that must perform it. MIP-1 is compatible only if both advertise profile 1, all message/operator/crypto requirements, a common transport, and minima no lower than MIP-1. Optional mismatches disable only that feature.

### 1.4 Inventory and exchange

Inventories contain entries sorted by object ID, page 0 first, consecutive page numbers, and `final=true` only on the last page. A changed inventory restarts at page 0; a receiver discards an incomplete older page set. Bloom filters MAY be offered only by an extension and never replace exact dependency requests. OBJECT_REQUEST lists exact sorted IDs. Transfer priority is: security/workspace update; invalidation/blocking evidence; requested dependencies; expiring evidence; proof capsules; general messages; bulk attachments. Aging MUST prevent indefinite starvation.

Session-control sequence starts at 0 per direction. A receiver accepts the exact next sequence or a byte-identical duplicate of an already seen object ID; a new object with a gap or reused sequence returns 1105 and closes. Durable objects remain valid out of arrival order as defined by Identity and Security.

## 2. Offline/unidirectional validation

QR and container imports do not create a session. Imported objects pass the identical pipeline: syntactic bounds → canonicality → object ID → signature → workspace trust → authorization → schema → dependency handling → transactional store → idempotent apply. Any acknowledgment is a separate signed ACK object.

## 3. Object acceptance transaction

Message types 1–10 are session control and are neither inventoried nor durably ACKed; ACK objects are never acknowledged. They still require canonical/signature/state/authorization validation. Message types 256 and above are durable objects. A receiver of a durable object MUST atomically:

1. Write verified immutable bytes to durable storage.
2. Write object ID and status to the deduplication index.
3. Write dependency and outbound-routing indexes.
4. Commit storage.
5. Only then emit ACK status `DURABLY_STORED`.

After power loss, a sent durable ACK MUST correspond to a recoverable object. If atomicity is unavailable, a write-ahead journal with checksum and commit marker MUST provide equivalent behavior.

## 4. Transfer lifecycle

Transfer and ACK numeric states are frozen in Protocol Constants §9. A sender advances to DURABLY_ACKED_RELAY only on a valid signed ACK with status DURABLY_STORED from the authenticated peer and matching object ID. DESTINATION_ACKED requires status DESTINATION_APPLIED from an audience/destination identity.

A relay ACK MUST state `relay=true` and MUST NOT be displayed as destination delivery. Duplicate transfers return the previously durable status without reapplying the object.

## 5. Error consequences

| ID | Symbol | Required consequence |
|---:|---|---|
| 1001 | UNSUPPORTED_PROTOCOL | Close; MAY retry on another advertised major |
| 1002 | UNSUPPORTED_SCHEMA | Retain/forward only if optional and policy permits; otherwise reject |
| 1003 | UNSUPPORTED_OPERATOR | Mark verification unresolved/unsupported; do not reduce |
| 1101 | INVALID_SIGNATURE | Reject and audit; repeated events MAY close session |
| 1102 | UNAUTHORIZED_SOURCE | Quarantine or reject; MUST NOT evaluate |
| 1103 | UNTRUSTED_WORKSPACE | Reject private exchange |
| 1201 | INVALID_OBJECT | Reject |
| 1202 | MISSING_DEPENDENCY | Retain incomplete object and request dependency |
| 1203 | EXPIRED_OBJECT | Retain only for audit/policy; MUST NOT use as fresh evidence |
| 1204 | INSUFFICIENT_STORAGE | Decline transfer; advertise constrained health |
| 1205 | OBJECT_TOO_LARGE | Reject before allocation |
| 1104 | AUTHENTICATION_FAILED | Close; do not expose private inventory |
| 1105 | REPLAY_OR_SEQUENCE_ROLLBACK | Quarantine object and audit |
| 1206 | LIMIT_EXCEEDED | Reject operation without allocating beyond bound |
| 1207 | INVALID_CANONICAL_ENCODING | Reject bytes; never normalize |
| 1301 | COMMUNICATION_INTERRUPTED | Preserve progress; retry with backoff |
| 1302 | TRANSFER_TIMEOUT | Preserve progress until retention deadline |
| 1303 | FRAGMENT_INTEGRITY_FAILED | Discard affected frame/transfer bytes; request again |
| 1304 | FLOW_CONTROL_VIOLATION | Stop transfer; repeated violation closes session |
| 1401 | INFERENCE_UNAVAILABLE | Use permitted fallback; core continues |
| 1402 | INFERENCE_PROHIBITED | Reject request and audit |
| 1501 | INVALID_REDUCTION | Reject reduction; MAY retain evidence dependencies |
| 1502 | INCOMPATIBLE_CONTRACT | Keep capsules separate |
| 1503 | UNRESOLVED_CONTRADICTION | Return CONFLICTED; request resolving witness |
| 1504 | INCOMPATIBLE_EVALUATION_CONTEXT | Keep evaluations separate |

Errors are machine-readable objects containing error ID, offending object ID when safe, retryability, and bounded detail code. Human text is non-normative.

## 6. Store-carry-forward

Forwarding eligibility is the conjunction of workspace policy, audience, expiration, hop limit, derived privacy class, object support policy, and available storage. MIP-1 local hop metadata starts at zero on origin and is limited to 8; PROOF_CAPSULE may lower it with field 13. Hop metadata is mutable and outside signed content, so import through an offline container starts a new forwarding path at zero. Receivers use exact IDs to prevent loops. A node MUST NOT evict the sole local copy of unresolved required evidence unless retention policy explicitly permits it and records the reason.

Eviction order is: expired non-audit data; destination-acknowledged replicated data; safely replicated low-priority optional data; general messages. Active contract dependencies, trust state, keys, pending invalidations, and sole-copy evidence are protected.

## 7. Retry policy

The default retry delay is `min(300 s, 2^min(attempt,8) s) + deterministic_jitter`, where `attempt` is uint8, encoded as one byte, `first_u16` is the first two digest bytes interpreted big-endian, and `deterministic_jitter = first_u16(SHA-256(object_id || peer_id || attempt_byte)) mod 1000 ms`. Attempts reset after newly durable bytes or an object ACK. Platform background restrictions MAY delay retry but MUST NOT change ordering or state.

## 8. Initialization and health events

The application interface receives ordered state-change events and immutable snapshots. Events may coalesce, so applications MUST query current state after wake. Protocol correctness MUST NOT depend on UI observation or event delivery.
