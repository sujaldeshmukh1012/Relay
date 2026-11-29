# RELAY Implementation Readiness Checklist

An implementation MUST NOT claim RELAY/1 compatibility until every applicable mandatory item is evidenced.

## Protocol core

- [ ] Implements deterministic bounded CBOR and rejects non-canonical signed content.
- [ ] Computes immutable object IDs exactly and verifies COSE_Sign1 ES256 low-S signatures.
- [ ] Uses registry message/operator/error/state identifiers without local reinterpretation.
- [ ] Enforces schema types, ranges, nesting, lengths, and advertised limits before allocation.
- [ ] Implements session state, mutual challenge-response, workspace authorization, and capability intersection.
- [ ] Keeps supported hardware separate from current availability.

## Durability and fabric

- [ ] Commits object bytes and indexes before durable ACK.
- [ ] Recovers identity, committed objects, queues, and partial transfers after injected power loss.
- [ ] Handles duplicate, reordered, delayed, corrupted, interrupted, and resumed transfers idempotently.
- [ ] Distinguishes relay from destination acknowledgment.
- [ ] Applies protected retention and explicit storage-exhaustion behavior.
- [ ] Passes mandatory BLE tests and any optional transport profile tests it claims.

## Trust and safety

- [ ] Enrollment is explicit and offline-capable; discovery does not grant trust.
- [ ] Authentication and per-object authorization are separate.
- [ ] Exposes credential/revocation freshness and handles rotation/loss/reset.
- [ ] Never presents signatures as truth or plaintext signatures as encryption.
- [ ] Enforces AI privacy/location restrictions and candidate-only status.
- [ ] Does not autonomously authorize high-risk physical action.

## Verification (VP only)

- [ ] Implements every EMVP operator and exact state precedence/truth behavior.
- [ ] Uses explicit evaluation context and conservative time handling.
- [ ] Preserves conflicts, missing evidence, stale evidence, coverage gaps, and unsupported semantics.
- [ ] Validates reductions by recomputation from contract and dependencies.
- [ ] Merges validated evidence sets, not completion claims.
- [ ] Reopens dependent nodes after valid targeted invalidation.
- [ ] Passes convergence and residual-equivalence properties.

## Interoperability and release

- [ ] Passes all frozen byte vectors produced independently of implementation code.
- [ ] Cross-validates signatures and objects with the other two reference platforms.
- [ ] Completes the physical iOS–Android–ESP32 scenario with retained traces.
- [ ] Documents claimed role/profile, limits, optional extensions, and known deviations.
- [ ] Parser fuzzing, storage fault injection, and independent security review are complete.
- [ ] No MIP-1 deviation or unresolved specification erratum remains in the implementation.
