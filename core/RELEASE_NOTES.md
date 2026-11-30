# RELAY Core Specification v1.0.0

This release freezes MIP-1 for independent native implementations on iOS, Android, and ESP32.

Frozen surfaces include protocol/schema version 1.0/1; CBOR/COSE identity; P-256 ES256 profile; message, field, operator, state and error registries; BLE UUIDs and role matrix; Fabric framing/segmentation/recovery; mutual authentication; capability negotiation; PROSP evaluation/reduction/merge/invalidation; embedded bounds; and conformance vectors.

Compatibility changes to any frozen byte or logical outcome require a future protocol/schema version. Editorial errata that do not change bytes or behavior may be published against 1.0.0.

## Pre-tag errata (editorial, no vector bytes changed)

- Capability bitset numbering reconciled: `registry/capabilities.csv` numbers HELLO `coarse_capabilities` and CAPABILITIES `optional_capabilities`; transport, connection-role and intelligence fields are defined projections with equality/subset rules (PROTOCOL_CONSTANTS.md) and a new `capabilities.json` vector.
- HELLO vectors regenerated: field 5 is a CBOR map (as specified), coarse capabilities now carry the platform BLE role bits, transcript hash and auth signature re-derived. The test-only private scalar was removed from the repository.
- Status characteristic properties (read/write-with-response/notify) made consistent between spec/04 and Protocol Constants; ESP32 advertising split into advertising PDU + scan response.
- PROSP: removed conflicting epoch-ordering admissibility rule (FRESH alone judges it); defined PRESENT/AUTH_SOURCE conflict behaviour, comparison-operator precedence and fixed-point comparison, FRESH-vs-freshness_rules authority, and residual node-ID stability.
- Control-record bounds: INVENTORY ≤32 entries/page, OBJECT_REQUEST ≤16 ids so records fit 3072 bytes.
- Provisioning of trust state is channel-agnostic (spec/06 §2).

# RELAY Core v1.0.1 (errata)

Resolves the ambiguities found by the first independent iOS and ESP32 implementations (ISSUES.md EMB-001..019, IOS-001..016). Wire-affecting changes vs v1.0.0, no deployed implementations existed:

- Transfer record key 1 is a bstr holding the untagged COSE_Sign1; it is the Control and Fabric encoding. AUTH_RESPONSE carries the bare COSE_Sign1.
- `credit_bytes` is cumulative and idempotent (Protocol Constants §14.2).
- WORKSPACE_UPDATE ENROLL/ROTATE_KEY carry the subject COSE_Key in `replacement_key`; unknown-origin objects are retained with MISSING_DEPENDENCY, not rejected.
- PROOF_CAPSULE gains key 14 `invalidation_ids`.
- CBOR nesting limit is 24; expression depth 16 is separate. Set-like array list made explicit.
- PROSP: obligation definition, operator argument encoding (bare selector map vs `[selector]` term), admissibility additions, FRESH atom choice and freshness_boundary, coverage and invalidation applicability, canonical Eval residual (obligation leaves only), reduction verification procedure, capsule fields and merge (spec/05 §12).
- Trust-state rules: current WORKSPACE_EPOCH, role resolution, credential_id, unit IDs, audience/relay rule, ACK/ERROR on rejection, advertising byte order (§14).
- New byte-level vector `prosp-bytes.json` (contract V = A∧B∧(C∨D), three reductions, two merges, invalidation, ENROLL credentials; signed by freshly generated test keys, no private keys shipped) and a reference evaluator `conformance/prosp_ref.py`. The reference verifier now passes 187 checks.

The frozen v1.0.0 vectors (`canonical-cose`, `auth`, `fabric`, `negative`, `prosp`, `capabilities`) are unchanged. Not changed or claimed: no physical interoperability, security review or research validation.
