# RELAY Core v1.0 Known Limitations

- RELAY-layer confidentiality is absent. Canonical objects are plaintext to transports, forwarders, and stores; link encryption is outside MIP-1.
- Offline revocation is not globally fresh. Results report the policy epoch known to the evaluator.
- Signatures prove key origin/integrity, not observation truth, sensor accuracy, identity of a human, or physical completeness.
- v1 has no consensus or Byzantine-fault-tolerance claim. A compromised authorized source can sign false evidence.
- Delivery is best effort and at-least-once. No eventual physical path means no delivery guarantee.
- iOS/Android background restrictions can delay discovery, reconnect, and forwarding.
- Mandatory BLE topology uses a phone central and ESP32 peripheral. Phone-to-phone and ESP32-central interoperability are optional.
- MIP-1 accepts only bounded expressions and fixed operators; unsupported semantics abstain.
- Wall-clock-free devices cannot prove UNIX-time freshness and must use compatible signed epochs or return INCOMPLETE/STALE.
- Resource figures below 64 KiB RAM and 256 KiB protocol binary are engineering targets until measured on reference implementations.
- Frozen vectors establish selected byte-level behavior, not exhaustive parser correctness, formal verification, production security, or physical interoperability.
- Firebase AI Logic, App Check, all inference, cloud sync, and QR are optional; local Wi-Fi and other extended transports are experimental. None contributes authoritative behavior unless converted to policy-admissible evidence.
- Patentability and novelty are not claimed; prior-art and legal review remain outside the specification release.
- The invitation/provisioning channel for authority keys and ENROLL credentials is not standardized in MIP-1 (QR/file are optional profiles; ESP32 may be provisioned at flash time). It does not affect BLE bytes, but teams must agree on a tool-side format for the first physical test.
- Reduction, merge and invalidation vectors are logic-level examples; there is no byte-level PROOF_REDUCTION/PROOF_MERGE vector yet. Cross-platform agreement on those encodings is untested until three implementations exchange them.
- INVENTORY and OBJECT_REQUEST are bounded by the 3072-byte control-record limit (32 entries/page, 16 ids/request); larger working sets need many round trips on BLE.
- ESP32 advertising uses a scan response for service data; platforms that do not perform active scanning see only the service UUID, and discovery still works.
- BLE link-layer address privacy is a platform setting and is not specified by RELAY.
