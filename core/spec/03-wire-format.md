# RELAY Wire Format

`PROTOCOL_CONSTANTS.md` is the normative field and value registry. This document defines encoding and validation procedure; it does not reassign constants.

## 1. Canonical encoding

All canonical objects use the Core Deterministic Encoding Requirements of RFC 8949 §4.2.1: preferred serialization, definite lengths, and map keys sorted by bytewise lexicographic order of their deterministic encodings. This is not the RFC's alternative length-first ordering. Duplicate map keys, invalid UTF-8, floats, simple values other than false/true/null, and indefinite items are forbidden. Text used in an identifier or signed payload MUST already be Unicode NFC; a receiver rejects non-NFC and MUST NOT normalize signed bytes.

Integers are signed/unsigned 64-bit subject to tighter schema ranges. Quantities use integer values plus a registered unit or signed fixed-point pair `(coefficient, decimal_exponent)` with exponent -9..9. Remote lengths MUST be checked before allocation.

## 2. Immutable object and identity

An immutable object is the integer-keyed map frozen in Protocol Constants §5. The table below is informative:

| Key | Field | Type | Requirement |
|---:|---|---|---|
| 0 | protocol | `[major, minor]` uint | required; `[1,0]` |
| 1 | message_type | uint16 | required |
| 2 | workspace_id | bstr32 | required; zero/nonzero rules in Protocol Constants |
| 3 | origin_device_id | bstr32 | required |
| 4 | sequence | uint64 | required; durable or session sequence by object class |
| 5 | schema_version | uint16 | required |
| 6 | payload | map | required; type-specific |
| 7 | audience | bstr32 or array(bstr32), max 16 | optional |
| 8 | not_before | epoch map | optional |
| 9 | expires | epoch map | optional |
| 10 | extension_flags | uint32 | required; zero in core v1 |

`object_id = SHA-256(canonical_cbor(immutable_object))`.

The transferable signed object is COSE_Sign1 as frozen in Protocol Constants §§5 and 12. The unprotected map is empty. Validation order is: bounds; CBOR syntax; deterministic encoding by decode/re-encode byte comparison; protected-header exact fields; envelope structure; public-key lookup and device-ID binding (for HELLO the key comes from the payload); object-ID recomputation; low-S signature verification; full payload schema; time; workspace trust; authorization. Failure at a step MUST NOT be repaired or reserialized.

The outer transfer record is `{0: object_id,1:cose_sign1}`. Forwarding metadata is Fabric-local state and never encoded in the MIP-1 record.

## 3. Epoch and time

An epoch map is `{0: kind, 1: value, 2: uncertainty}`. Kinds: `0=UNIX_MS`, `1=SOURCE_SEQUENCE`, `2=WORKSPACE_EPOCH`. UNIX milliseconds use uint64 and uncertainty milliseconds. Freshness-sensitive verification requires compatible kinds and sufficient confidence; otherwise the predicate is INCOMPLETE or STALE as specified by the contract.

## 4. Message identifiers

The normative list is [registry/message-types.csv](../registry/message-types.csv). Ranges: `0x0001–0x00ff` control; `0x0100–0x01ff` verification; `0x0200–0x02ff` intelligence; `0x0300–0x03ff` general; `0x8000–0xbfff` registered optional; `0xc000–0xffff` private experimental and never authoritative across implementations.

## 5. Core payload schemas

Protocol Constants §7 is the sole complete normative payload registry. Duplicate summaries are intentionally omitted so fields cannot drift.

## 6. Limits and unknown fields

MIP-1 signed control records MUST fit 3072 bytes and durable signed records 4096 bytes. Arrays/maps are bounded by schema; absent a tighter bound, maximum items is 128 and maximum nesting is 24 (the PROSP expression depth limit of 16 is separate; see Protocol Constants §14.3). Text and byte strings obey their schema and MIP-1 ASCII rule.

Unknown keys 0..127 cause UNSUPPORTED_SCHEMA. Unknown keys 128..255 are ignored for semantics; because the signed original remains immutable, a relay forwards its original bytes, not a reconstructed map. Duplicate fields, wrong types, unsorted set-like arrays, duplicate set members, out-of-range values, invalid UTF-8/NFC, excess nesting, trailing bytes, or a bytewise mismatch after deterministic re-encoding cause INVALID_OBJECT or INVALID_CANONICAL_ENCODING as applicable.

## 7. Container format

A `.relay` file is the exact canonical map `{0:"RELAY1",1:created_epoch,2:records[array(transfer_record),1..1024]}`. No other v1 keys are allowed. Maximum import size is implementation-advertised. Each record is validated independently; failure of one record MUST NOT implicitly accept or reject another, but the import report lists all results.
