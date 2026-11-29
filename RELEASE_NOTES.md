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
