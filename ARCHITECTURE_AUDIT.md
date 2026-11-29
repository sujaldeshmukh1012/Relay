# RELAY Core v1.0 Pre-Implementation Architecture Audit

Audit date: 2026-11-29. Scope: every file under `relay-core/`.

## Outcome

The specification is frozen for independent MIP-1 implementation. No known architecture decision is left to the iOS, Android, or ESP32 teams. Runtime interoperability and resource targets remain claims to be demonstrated by implementations, not properties this document audit can establish.

## Findings resolved in this freeze

| Area | Prior defect | Resolution |
|---|---|---|
| Registries | Error/state/field values were spread across prose | One highest-precedence Protocol Constants registry; CSVs aligned |
| Serialization | Map sorting/NFC and ignored-field preservation could diverge | Exact RFC 8949 deterministic rule, byte comparison, NFC reject, original-byte forwarding |
| Objects | Forwarding map and control signing were ambiguous | MIP-1 record has two fields; all control except Fabric transfer is signed; HELLO key binding fixed |
| Crypto | Authentication transcript, prehash behavior, credentials and validation order incomplete | Exact transcript/digest, no double hash, low-S/raw format, on-curve checks, authority-signed credential |
| Session | Missing AUTHENTICATING transition and direction/order | Central is initiator; two ordered challenge/response exchanges; explicit gates |
| BLE roles | “where permitted” could leave no common path | Phones MUST central; ESP32 MUST peripheral; phone-to-phone optional |
| BLE MTU | 70-byte frame header could not fit minimum ATT value | Deterministic 5-byte GATT segmentation layer |
| Transfer | Frame endian/CRC/IDs/credit/recovery incomplete | Exact header, CRC-32C, derived IDs, zero initial credit, per-fragment durability |
| PROSP | Operator arguments, blocker precedence, conflict and invalidation underdefined | Pure postorder semantics, complete operator forms, monotonic typed invalidation, exact merge context |
| Embedded | Targets mixed with requirements | Bounded MIP-1 minima separated from unverified RAM/binary targets |
| Scope | QR/files/AI appeared mandatory in places | MIP-1 limited to common BLE path and verifier; optional features advertised |
| Offline | Firebase mention could imply dependency | Explicitly provider-only and outside MIP-1 |
| Vectors | Manifest was placeholder-only | Frozen byte/crypto/PROSP/Fabric vector package and negative requirements |
| Security | Authentication risked being read as confidentiality | Explicit integrity/authentication scope; no RELAY encryption/confidentiality claim |

## Verification against requested criteria

1. Identifiers/fields/UUIDs/errors: frozen centrally.
2. Serialization/identity: deterministic and procedural.
3. Crypto: algorithms, formats, inputs, low-S and validation order fixed.
4. Discovery/auth/negotiation/state: complete for MIP-1.
5. BLE roles: a mandatory common path exists.
6. Transfer behavior: deterministic with durable resume.
7. PROSP: operator, residual, merge and invalidation semantics fixed.
8. Determinism: pure function inputs and canonical set order fixed.
9. Embedded: bounded; performance targets remain to measure.
10. Degradation: capability intersection and abstention fixed.
11. Scope split: MIP-1 versus optional/experimental explicit.
12. Offline: no external dependency.
13. Vectors: frozen and independently consumable; implementations must still execute them.
14. Security: guarantees narrowed to mechanisms.

## Release disposition

Repository state is suitable for a `v1.0.0` specification release. This is not an implementation-conformance or security certification. Those gates are intentionally post-specification and listed in the conformance documents.

## Standards checked

- [RFC 8949 §4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1): core deterministic CBOR and lexicographic encoded-key ordering.
- [RFC 9052 §4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4): COSE signing structures and processing.
- [RFC 9053 §2.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1): ES256 algorithm value, P-256/EC2 checks, and fixed-width `R || S` encoding.
