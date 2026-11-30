# RELAY Core v1.0 Implementation Guide

This guide gives all three teams the same build order. Normative behavior remains in Protocol Constants and `spec/`.

## 1. Implement only MIP-1 first

Build one Verification Participant profile. Do not begin QR, Wi-Fi, AI, Firebase, cloud sync, phone-peripheral BLE, or adaptive decomposition until MIP-1 passes. iOS and Android are BLE centrals; ESP32 is a BLE peripheral. All three evaluate the same PROSP operators.

## 2. Recommended dependency order

1. Bounded CBOR decoder/encoder with byte-for-byte deterministic re-encoding checks.
2. SHA-256, P-256 key validation, COSE_Key/device ID, COSE_Sign1 low-S verify/sign.
3. Immutable object parser and complete schema/limit validation.
4. Transactional object store, deduplication, sequence tracking, dependency indexes, partial-transfer journal.
5. Fabric frame and BLE segment codecs, credit flow control, reassembly, recovery.
6. HELLO, mutual authentication, workspace credentials, capability intersection, inventory/request/ACK.
7. Evidence admissibility and the pure PROSP evaluator.
8. Capsule reduction verification, set-union merge, and invalidation reopening.
9. Conformance vectors, storage fault injection, cross-platform physical scenario.

## 3. Required processing pipelines

### Incoming durable object

Apply in this exact order: transport bounds → complete record reassembly → CBOR syntax/bounds → deterministic-byte equality → COSE protected-header schema → envelope structure → known-key lookup (HELLO: key from payload) → device-ID/key binding → object-ID recomputation → low-S signature → full payload schema → time validity → workspace trust → role authorization → dependency state → transactional commit → signed durable ACK. Never ACK before commit.

Session control types 1–10 use the same validation through authorization but are processed in the session state machine, are not inventoried or committed as durable application objects, and are never ACKed. An ACK is never acknowledged.

### Session

Central connects and subscribes; initiator HELLO; responder HELLO; version selection; initiator challenge/response; responder challenge/response; credential authorization; capabilities; effective limits; exact inventories; requests/transfers; signed ACKs; signed close. Any missing transition is an error, not an implicit transition.

### Verification

Load immutable contract and exact context; validate and sort object sets by ID; apply authorized invalidations; select admissible evidence; resolve selectors; evaluate every node postorder; build canonical residual; map root value to state; persist result with every input ID and freshness boundary.

## 4. Storage invariants

- Canonical received bytes are immutable.
- Object ID is the primary dedupe key.
- `(origin,workspace,sequence)` detects rollback/equivocation but does not order truth.
- A durable-progress offset names bytes recoverable after immediate power loss.
- Active proof dependencies, trust records, and sole-copy evidence are protected from ordinary eviction.
- Indexes are reconstructible from committed records or transactionally consistent with them.

## 5. Cross-language hazards

- Use unsigned handling for CBOR uint64 even where the host language lacks it; reject values the local API cannot preserve.
- Never use locale string comparison, native dictionary order, floating point, implicit Unicode normalization, platform dates, or database row order in canonical logic.
- Apple/Java crypto signatures are often DER encoded; convert to/from fixed 32-byte `r||s` and normalize low-S explicitly.
- COSE protected headers are a bstr containing canonical CBOR, not a map embedded directly.
- Do not double-hash the authentication digest.
- Preserve the signed original bytes when ignoring optional fields.

## 6. Completion gate

An implementation is ready for cross-platform testing only when it passes every static vector, rejects every negative vector with the specified error, survives commit-boundary power-loss tests, and reports no unsupported item from MIP-1.
