# RELAY Identity and Security

## 1. Cryptographic profile

- Hash/HMAC: SHA-256/HMAC-SHA-256.
- Device signature key: P-256 (`secp256r1`) ECDSA, COSE algorithm ES256 (`-7`).
- Public key: canonical COSE_Key `{1:2, -1:1, -2:x32, -3:y32}`.
- Device ID: `SHA-256(canonical_cbor(public_cose_key))`.
- Signature: COSE_Sign1 raw 64-byte `r||s`; signers normalize to low-S and verifiers reject high-S.
- Random nonces/challenges: 32 bytes from a CSPRNG.

Private keys MUST be non-exportable where platform support exists and MUST be protected at rest. Cryptographic failure is FAULTED, not downgraded.

## 2. Workspace and enrollment

A workspace has a CSPRNG-generated 32-byte ID, one or more pinned authority public keys, protocol profile, authorization policy ID, and monotonically increasing policy epoch. A MIP-1 invitation is an authority-signed WORKSPACE_UPDATE plus its authority COSE_Key. The accepting user MUST verify the workspace ID and authority-key fingerprint through the invitation channel. Invitation validity/expiry and explicit acceptance mitigate replay; v1 has no one-time online redemption service.

MIP-1 does not standardize the invitation channel. A conformant device MUST accept the authority COSE_Key, workspace ID and its own ENROLL credential through at least one local provisioning path (for an ESP32, factory/serial/NVS provisioning is conformant) and persist them as pinned trust state; only that stored state, not the channel, affects interoperability.

Enrollment requires explicit local acceptance. Discovery never enrolls. The joining device proves possession of its key through the session authentication exchange; the authority issues a WORKSPACE_UPDATE `ENROLL` credential binding device ID, workspace, roles, validity, and policy epoch. Offline QR/file transfer is allowed. Update types are `0 ENROLL`, `1 CHANGE_ROLES`, `2 REVOKE`, `3 ROTATE_KEY`, `4 POLICY_EPOCH`; only an authority credential with WORKSPACE_AUTHORITY role may issue them.

## 3. Authentication versus authorization

Session challenge-response authenticates key possession. Authorization independently evaluates membership, role, object type, scope, predicate, audience, policy epoch, and revocation knowledge. A trusted forwarder is not automatically an evidence source, contract approver, or policy editor.

## 4. Rotation, expiration, and revocation

Key rotation uses ROTATE_KEY with subject old ID and replacement key; the new ID is derived and both IDs are linked from the effective epoch. Sequence spaces never transfer in v1. Compromised/lost keys use REVOKE. For competing valid updates at one policy epoch, the lexicographically smallest object ID is applied and the workspace is marked policy-conflicted; authoritative operations stop until a higher authority epoch resolves it. Devices retain the highest contiguous valid policy epoch and expose it as `revocation_fresh_through`.

Offline devices MUST label results with their policy epoch/freshness and MUST NOT claim knowledge of later revocations. Expired credentials prevent new authoritative objects but MAY permit policy-defined forwarding of already valid objects.

## 5. Replay and sequencing

Immutable object IDs make byte-identical replay idempotent. An origin MUST transactionally allocate increasing durable sequence values and never reuse them. Receivers accept delayed/out-of-order unseen values and retain a sparse `(origin,workspace,sequence)→object_id` index. The same tuple with the same ID is a duplicate; the same tuple with a different ID is rejected with 1105 and audited as equivocation/rollback. Sequence never decides evidence precedence across sources. Session nonces and challenges prevent handshake replay.

## 6. Confidentiality

v1 signatures and session authentication do not encrypt data. BLE pairing/TLS, when present, protects only a hop and is not required by MIP-1. Deployments MUST use non-sensitive exercise data or a separately reviewed secure environment. Radio observers may learn metadata and, without link encryption, content; forwarders and persistent stores always see plaintext. RELAY v1 provides origin integrity/authentication under key and trust assumptions, not confidentiality.

## 7. Threat handling

| Threat | v1 control / limitation |
|---|---|
| Impersonation/tampering | key-possession authentication, COSE signatures, IDs |
| Unauthorized enrollment | explicit invitation acceptance and signed membership |
| Replay | object dedupe, origin sequence, session nonces |
| Parser/resource attack | canonical bounded CBOR, advertised limits, credits, quotas |
| Unauthorized AI delegation | execution-location and privacy policy enforcement |
| Stolen device | protected keys, revocation; offline revocation delay remains |
| Compromised participant | least-privilege roles, provenance, conflicts, invalidation; no BFT claim |
| Erroneous evidence | source policy, confirmation, conflict preservation; signature is not truth |
| Metadata leakage | minimal rotating advertisements; session authorization before inventory |

Rate limits SHOULD apply per authenticated peer and unauthenticated transport endpoint. Parse/auth work MUST have budgets. Repeated invalid signatures MAY trigger temporary local denial without creating a global revocation.

## 8. Privacy classes

MIP-1 derives privacy rather than adding an undeclared envelope field: pre-authentication control is PUBLIC_EXERCISE; a nonzero workspace with no audience is WORKSPACE; a nonzero workspace with audience is RESTRICTED_AUDIENCE. LOCAL_ONLY data is never encoded for transfer. AI requests additionally carry explicit privacy class and allowed execution locations. Forwarding requires workspace and audience authorization.

## 9. Required security review

Production deployment requires independent review of canonicalization, COSE interoperability, ECDSA malleability, invitation replay, transcript binding, sequence rollback, storage atomicity, parser fuzzing, BLE metadata, revocation behavior, and platform key-store differences. This requirement does not prevent independent implementation of the frozen specification; passing conformance tests is not a security certification.
