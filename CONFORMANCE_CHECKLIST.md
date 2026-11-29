# RELAY Core v1.0 Conformance Checklist

## Static and cryptographic

- [ ] Every constant matches `PROTOCOL_CONSTANTS.md` and registry CSV files.
- [ ] Canonical positive and negative CBOR vectors pass byte-for-byte.
- [ ] COSE_Key/device ID, object ID, Sig_structure, raw signature, and authentication digest vectors pass.
- [ ] Off-curve keys, bad key/ID binding, high-S, zero/out-of-range r/s, altered payload, and altered protected headers are rejected.

## Session and BLE

- [ ] Implements the platform's required MIP-1 BLE role and fixed UUID/properties.
- [ ] Works without a large MTU using 5-byte BLE segmentation.
- [ ] Enforces session state order, both authentication directions, same workspace, credential roles, and policy epoch.
- [ ] Computes capability intersection and rejects a peer below MIP-1 without disabling unrelated optional features.
- [ ] Enforces initial zero credit, credit consumption, sequence/index rules, CRC-32C, payload SHA-256, overlap equality, and full object ID.
- [ ] Resume offsets name durable bytes; duplicates are idempotent; corrupted/oversized frames are never committed.

## Storage and delivery

- [ ] Object bytes and all required indexes commit before DURABLY_STORED ACK.
- [ ] Reset at every transaction step recovers either the prior state or complete new state.
- [ ] Relay and destination acknowledgment remain distinct.
- [ ] Protected objects are not silently evicted; storage exhaustion yields 1204.

## PROSP

- [ ] Every operator and precedence row matches `spec/05-prosp.md`.
- [ ] Evidence order, selector conflict, coverage, freshness, global blockers, and state mapping match vectors.
- [ ] Same contract/object sets/context in different arrival orders produce identical residual/result bytes.
- [ ] Reductions are recomputed; merge is set union and passes idempotence/commutativity/associativity tests.
- [ ] Invalidations only target allowed types and reopen all dependent conclusions.
- [ ] Unsupported or over-limit semantics abstain; they never produce SUPPORTED/BLOCKED.

## Offline and scope

- [ ] Cold startup, enrollment import, BLE exchange, verification, reset recovery, and later merge work without Internet/Firebase.
- [ ] AI and cloud loss do not affect MIP-1.
- [ ] No implementation claims confidentiality, physical truth, global freshness, exactly-once delivery, consensus, BFT, or safety-action authority.

## Release claim

- [ ] Frozen vectors and negative cases pass independently on iOS, Android, and ESP32.
- [ ] Physical scenario completes with canonical IDs and traces.
- [ ] Resource measurements remain within advertised values.
- [ ] Deviations and optional features are documented; no MIP-1 deviation remains.

## Reference verifier

`python3 -I conformance/verify_vectors.py` independently re-derives CBOR canonicality, IDs, transcripts, CRC/segmentation, ES256 signatures (via OpenSSL), capability projections and PROSP operator cases. It needs only Python 3 and OpenSSL, and is a check on the vectors, not a RELAY implementation.
