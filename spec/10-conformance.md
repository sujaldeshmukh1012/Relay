# RELAY Conformance Suite

## 1. Claim levels

An implementation may claim `RELAY/1 TP`, `RELAY/1 VP-EMVP`, and optional transport/AI profiles. A claim names protocol minor, schemas, registry revision, crypto provider, platform, and tested limits. No product may claim cross-device interoperability solely from unit tests.

## 2. Test harness contract

The platform-independent harness supplies canonical diagnostic values, canonical bytes, keys, objects, frame sequences, evidence sets, evaluation contexts, interruptions, and storage fault points. The implementation returns bytes, IDs, errors, state transitions, durable records, residuals, and metrics. Comparisons are byte-exact where specified and semantic otherwise.

## 3. Mandatory test groups

1. CBOR canonical serialization and rejection of duplicate/non-minimal/indefinite/floating encodings.
2. Exact SHA-256 content IDs and COSE cross-verification among Swift, Kotlin, and C/C++.
3. Capability intersection, unavailable-vs-unsupported, incompatible version/schema/operator behavior.
4. BLE fragmentation at several MTUs, reordering, duplication, corruption, credit violation, interruption, and resumption.
5. Commit-before-ACK under power loss at every storage fault point.
6. Duplicate, delayed, and out-of-order object application.
7. Independent reduction and evidence-derived merge in both orders and grouped three ways.
8. Positive, negative, missing, stale, conflicting, unsupported, and invalid evidence.
9. Coverage gaps and closed/open-world absence.
10. Targeted invalidation and reopening only dependent nodes.
11. Unauthorized source, expired credentials, stale revocation, replay, oversized inputs, deep nesting, queue exhaustion.
12. AI location/privacy restrictions, unavailable fallback, cancellation, and candidate-only status.

Property tests MUST verify merge idempotence, commutativity, and associativity for identical context; residual recomputation equivalence; and parser boundedness. Fuzz corpora MUST include malformed CBOR and Fabric frames.

## 4. Golden vectors

`conformance/vectors/manifest.json` inventories the frozen static vectors and expected results. The package includes:

- canonical immutable object bytes and object ID;
- canonical COSE_Key and device ID;
- COSE Sig_structure bytes, raw low-S signature, and signed record;
- authentication transcript digest/signature;
- each mandatory operator truth/state case;
- fragmentation and resumption trace.

Vectors were frozen centrally and MUST be independently consumed—not regenerated as expected values by each implementation. ECDSA signatures are verification vectors because signing nonces need not reproduce the supplied signature.

## 5. Cross-device scenario

The normative scenario is [ios-android-esp32.md](../conformance/scenarios/ios-android-esp32.md). Test reports distinguish physical exchange from simulated conditions, list actual device/OS/firmware versions, disclose unavailable local inference, and attach canonical object IDs plus traces.

## 6. Pass criteria

All mandatory vectors match; all required behavioral tests pass; no definitive result is emitted for unsupported semantics; peak resources stay within advertised bounds; corruption never reaches durable acceptance; ACK atomicity survives injected faults; and three independent implementations converge for the reference scenario.
