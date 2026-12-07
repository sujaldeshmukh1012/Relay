# RELAY

**RELAY is an offline-first infrastructure for exchanging signed data objects between nearby devices and letting each device independently verify whether a decision is supported by the evidence it holds. It needs no internet, no server and no cloud service.**

Status: specification **v1.0.1 frozen** (errata over v1.0.0) (`core/`). Reference implementations are **in progress**. Nothing here has passed physical interoperability testing, independent security review or research validation. See [Status](#status) for exactly what exists.

## What RELAY is, precisely

RELAY is a protocol stack plus a deterministic verification model. The two parts work together.

### 1. Transport and storage: store-carry-forward object exchange

- **Objects** are small (≤ 4096 bytes) immutable records encoded as deterministic CBOR (RFC 8949 §4.2.1). An object's identity is `SHA-256` of its canonical bytes, so the same object has the same ID on every device, on every transport, forever.
- Every object is signed with **COSE_Sign1 / ES256 (P-256)**. A device's identity is the SHA-256 of its public COSE key. Devices mutually authenticate with a challenge-response bound to the session transcript, and are authorized by a signed workspace membership credential.
- **Fabric** moves objects over Bluetooth Low Energy. Objects are split into 64-byte fragments with CRC-32C and SHA-256 integrity, carried in a 5-byte BLE segmentation layer so no MTU assumption is needed. Receivers grant byte credit (flow control), checkpoint durable progress and resume interrupted transfers.
- A receiver **persists an object before it acknowledges it** (`DURABLY_STORED`). A phone can hand an object to an ESP32, disconnect, and the ESP32 keeps it, survives a reboot, and later passes it on to another device. That is store-carry-forward: data moves as devices happen to meet.
- Relay acknowledgment ("a device stored it") is always distinct from destination acknowledgment ("the intended recipient applied it").

### 2. PROSP: portable, deterministic verification

PROSP answers: *given this contract and this evidence, is the decision supported?*

- A **mission contract** is an immutable signed object holding a bounded logical expression over fixed operators (AND, OR, NOT, comparisons, THRESHOLD, PRESENT, FRESH, AUTH_SOURCE, COVERED, BLOCK).
- **Evidence atoms** are signed observations (source, predicate, value, epoch). **Coverage attestations** say what a source has looked at, so absence of evidence is never treated as a negative unless coverage is closed. **Invalidations** retract specific evidence.
- Evaluation is a **pure function**: identical contract + evidence set + context gives byte-identical results on iOS, Android and ESP32, regardless of arrival order. Results are one of `SUPPORTED, BLOCKED, INCOMPLETE, CONFLICTED, STALE, UNSUPPORTED, INVALID`.
- A device with partial evidence produces a **residual proof capsule**: the contract with satisfied obligations reduced away. Another device can **independently recompute** that reduction from the original contract and the cited evidence, and never has to trust a claimed result. Capsules from different devices **merge by set union** of evidence, so disconnected parties converge.
- Authorized **invalidation** reopens only the obligations that depended on the retracted evidence.
- Field reports are created and signed by people or authorized devices. The product has no generative-AI dependency; cloud inference and AI-specific credentials/configuration are being removed from the applications.

### What the smallest compatible device must do (MIP-1)

Minimal Interoperability Profile 1 requires every participant (iOS, Android, ESP32) to implement deterministic CBOR, SHA-256, HMAC-SHA-256, ES256, mutual authentication, the BLE Fabric profile, transactional storage, exact inventories and the full bounded PROSP evaluator (128 nodes, depth 16, 32 obligations). Topology: **iOS and Android are BLE centrals; ESP32 is the BLE peripheral.** Phone-to-phone BLE, QR, file containers, Wi-Fi and AI are optional or experimental and not needed for MIP-1.

### What RELAY is not

No confidentiality (v1 authenticates and signs; it does not encrypt payloads). No consensus or Byzantine fault tolerance: a compromised authorized source can sign false evidence. Signatures prove origin, not physical truth. No exactly-once or guaranteed delivery. No global revocation freshness while partitioned. No automatic mesh routing in v1. Full list: [core/KNOWN_LIMITATIONS.md](core/KNOWN_LIMITATIONS.md).

## Repository layout

```
core/         Frozen v1.0.0 specification, registries, golden vectors (READ-ONLY for implementers)
ios/          Swift implementation (CryptoKit, CoreBluetooth, SwiftUI)
android/      Kotlin implementation (planned; placeholder only today)
embedded/     C implementation for ESP32 (ESP-IDF, NimBLE, mbedTLS) + host-testable core
station/      RELAY Station: macOS app + Swift engine; local data hub, map dashboard, HTTP API, built-in Cloudflare tunnel
dashboard/    Earlier browser dashboard prototype (React/TypeScript), paused in favour of station/
shared/       TypeScript verifier used by the paused dashboard; kept as an independent conformance implementation
conformance/  Recorded cross-platform test results (never fabricated)
benchmarks/   Research experiments
demo/         Demonstration assets
ISSUES.md     Specification ambiguities found by implementers
```

Start reading at [core/README.md](core/README.md), then [core/PROTOCOL_CONSTANTS.md](core/PROTOCOL_CONSTANTS.md) (the single normative registry) and [core/IMPLEMENTATION_GUIDE.md](core/IMPLEMENTATION_GUIDE.md).

## Status

| Item | State |
|---|---|
| Specification v1.0.1 (`core/`) | Frozen; golden vectors verified by an independent script (`python3 -I core/conformance/verify_vectors.py`, needs only Python 3 + OpenSSL) |
| iOS implementation | In progress; see [ios/](ios/) |
| ESP32 implementation | In progress; see [embedded/](embedded/) |
| Android implementation | Planned; placeholder only |
| RELAY Station (macOS) | Engine, signed HTTP API, local SQLite store, map dashboard and tunnel implemented; engine tested over loopback HTTP, UI built and launched, not yet exercised with a physical iPhone |
| Cloud services | None. Firebase was removed on 2026-12-06; the station is the hub |
| Physical interoperability | iOS/ESP32 runs are recorded under `conformance/`; Android not tested |
| Independent security review | **Not done** |
| Generative AI | Removed from the target product; manual signed field reports retained |

Per-platform status files record what has actually been run. Test categories (unit, golden-vector, simulated transport, physical BLE, cross-platform, cloud synchronization) are reported separately and one is never evidence for another.

## Rules for implementers

`core/` is read-only. If the spec is ambiguous or contradictory, add an entry to [ISSUES.md](ISSUES.md) with the exact reference, affected behavior and a proposed resolution; do not invent platform-specific behavior or wire formats.

## License

Proprietary. All rights reserved. See [LICENSE](LICENSE). The repository is private until intellectual-property disclosure considerations are resolved.
