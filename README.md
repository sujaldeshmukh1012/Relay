# RELAY Core Standards Package

Status: **RELAY Core v1.0.0 specification release candidate**  
Protocol target: **RELAY/1.0**  
Normative language: **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are interpreted as in RFC 2119/RFC 8174.

This repository defines the implementation-independent RELAY protocol. It deliberately contains no iOS, Android, ESP32, UI, or application source code. Independent implementations conform by producing the same bytes and observable behavior, not by sharing a runtime library.

## Document set

1. [Architecture](spec/01-architecture.md)
2. [Protocol](spec/02-protocol.md)
3. [Wire Format](spec/03-wire-format.md)
4. [Fabric](spec/04-fabric.md)
5. [PROSP](spec/05-prosp.md)
6. [Identity and Security](spec/06-identity-security.md)
7. [Intelligence](spec/07-intelligence.md)
8. [Embedded Profile](spec/08-embedded-profile.md)
9. [Platform Integration Contract](spec/09-platform-integration.md)
10. [Conformance Suite](spec/10-conformance.md)
11. [Research Methodology](spec/11-research-methodology.md)
12. [Implementation Readiness Checklist](spec/12-readiness-checklist.md)

Machine-readable registries live in `registry/`. Conformance scenarios and vectors live in `conformance/`.

Release-facing documents: [Implementation Guide](IMPLEMENTATION_GUIDE.md), [Protocol Constants](PROTOCOL_CONSTANTS.md), [Conformance Checklist](CONFORMANCE_CHECKLIST.md), [Platform Requirements](PLATFORM_REQUIREMENTS.md), [Architecture Audit](ARCHITECTURE_AUDIT.md), and [Known Limitations](KNOWN_LIMITATIONS.md).

## Normative precedence

If documents disagree, precedence is: Protocol Constants; registry files; Wire Format; PROSP; Identity and Security; Protocol; Fabric; Embedded Profile; Platform Integration Contract; Architecture. A contradiction is a specification defect and MUST be reported rather than guessed around.

## v1 profile summary

- Canonical representation: deterministic CBOR per RFC 8949 §4.2.
- Object digest: SHA-256 over canonical immutable object content.
- Object signatures: COSE_Sign1, ES256, P-256.
- Device identifier: SHA-256 of the canonical COSE_Key public key.
- First-release profile: MIP-1 Verification Participant on all three reference platforms.
- Minimum logical object size: 4096 bytes.
- Mandatory transport path: iOS/Android BLE central to ESP32 BLE peripheral. QR, file and Wi-Fi are capability-advertised options.
- Verification is deterministic and bounded. AI output is never authoritative protocol state.

## Release qualification

The specification is frozen for independent implementation. This does not claim deployed interoperability, benchmark performance, formal verification, novelty, patentability, confidentiality, or production security review. Implementations claim conformance only after passing the frozen vectors and behavioral suite.

## License

Proprietary. All rights reserved. See [LICENSE](LICENSE).
