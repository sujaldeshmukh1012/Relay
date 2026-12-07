# Android protocol findings

## ANDROID-001 — merge_m2 adds an invalidation absent from input capsules

References: core/spec/05-prosp.md §9 and §12.9; core/conformance/vectors/prosp-bytes.json objects merge_m2, capsule_p2, capsule_p3.

The frozen merge_m2 cites P2/P3, whose invalidation lists are both empty, but declares a nonempty union_invalidation_ids. The specified Merge(A,B) is Eval over the exact input-set unions. Android therefore rejects this merge record with INVALID_REDUCTION (1501), while independently accepting/recomputing its resulting capsule as a new evaluation including the explicitly cited invalidation. No core bytes were changed.

Proposed resolution: amend the fixture to cite an additional input capsule carrying invalidation_c, or explicitly amend the protocol to allow separately supplied new inputs in a merge. Until resolved this is a recorded vector/spec discrepancy, not an all-vectors-pass claim.

## ANDROID-002 — network hop metadata is absent from the MIP-1 record

References: core/spec/02-protocol.md §6; core/PROTOCOL_CONSTANTS.md §5 and §14.1.

The protocol describes mutable hop metadata outside signed content and an eight-hop bound. The normative MIP-1 transfer record permits only object_id and COSE bytes; it prohibits a forwarding map. No control payload carries a previous hop count. Android therefore enforces an eight-successful-forward local scheduling bound (lowered by capsule field 13), without adding a wire field or claiming a measured end-to-end hop distance. A receiver cannot authenticate or reconstruct the number of earlier disconnected hops from these bytes.

Proposed resolution: clarify whether the bound is a local forwarding budget, or define an explicit versioned transport metadata extension. The frozen wire format remains unchanged.
