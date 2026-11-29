# RELAY Architecture

## 1. Scope and invariants

RELAY is a decentralized, delay-tolerant object exchange and deterministic verification infrastructure. It assumes partitions, duplication, reordering, constrained memory, stale trust information, and heterogeneous computation.

The following are invariant:

- A canonical object's identity and meaning MUST NOT depend on transport, operating system, database, AI model, or forwarding path.
- A receiver MUST authenticate, authorize, bound-check, and durably store an object before acknowledging durable receipt.
- Verification MUST be derived from an immutable approved contract plus admissible evidence under an explicit evaluation context.
- A participant MUST abstain with a precise non-definitive state when it lacks semantics, dependencies, time confidence, trust freshness, or resources.
- AI output MUST enter PROSP only as candidate evidence governed by the same authorization and admissibility rules as other evidence.
- RELAY does not guarantee delivery without an eventual physical path or global freshness while partitioned.

## 2. Layer model

| Layer | Name | Boundary |
|---:|---|---|
| 1 | Platform Adapter | Storage, clocks, entropy, cryptography, radios, sensors, permissions, optional inference |
| 2 | Capability Discovery | Static support and current availability; manifest construction |
| 3 | RELAY Fabric | Sessions, frames, fragmentation, resumption, inventories, routing, store-carry-forward |
| 4 | Object Protocol | Canonical envelopes, identities, schemas, signatures, object lifecycle |
| 5 | PROSP | Contracts, evidence, residual expressions, reduction, merge, invalidation |
| 6 | RELAY Intelligence | Policy-bound inference adapters; candidate output only |
| 7 | Application Interface | Commands, events, health, and diagnostics exposed to native shells |

An upper layer MAY depend only on behavior guaranteed by lower layers. Platform limitations MUST be expressed in a capability manifest; they MUST NOT change wire semantics.

## 3. Participant roles

**Transport Participant (TP).** MUST parse bounded envelopes, verify IDs and supported signatures, enforce workspace authorization, persist objects transactionally, deduplicate, inventory, request, acknowledge, and forward policy-permitted opaque optional objects.

**Verification Participant (VP).** MUST satisfy TP and implement the Embedded Mandatory Verification Profile (EMVP), including all mandatory operators and deterministic state reduction.

Optional roles are Gateway, Workspace Authority, Evidence Authority, Contract Approver, AI Provider, and Time Authority. A role is an authorization claim, not a hardware class.

## 4. Initialization lifecycle

The ordered lifecycle is `ADAPTER_INIT → IDENTITY → WORKSPACES → INTERFACES → PERMISSIONS → STORAGE → VERIFY_CAPS → AI_CAPS → MANIFEST → RECOVERY → OPERATIONAL → DISCOVERY`.

Each step MUST be restart-safe. A failure enters `DEGRADED` if unrelated core operation remains safe, otherwise `FAULTED`. Identity creation requires a CSPRNG and atomic key persistence. Recovery MUST complete or quarantine ambiguous transactions before discovery begins.

Factory reset MUST delete local identity keys, workspace credentials, pending secrets, and local indexes; it MUST NOT imply deletion from other devices. Reinstallation or key loss creates a new identity. Restoration of an exported key is allowed only under workspace policy and MUST preserve the identifier.

## 5. Operational model

Implementations MUST expose independent observations for local transports, discovered peers, trusted peers, authenticated sessions, Internet reachability, cloud reachability, local/peer inference, storage health, verification readiness, time confidence, and revocation freshness.

Local infrastructure states are `INITIALIZING`, `READY`, `DISCOVERING`, `CONNECTING`, `AUTHENTICATING`, `EXCHANGING`, `DISCONNECTED`, `DEGRADED`, `STORAGE_CONSTRAINED`, `INCOMPATIBLE`, and `FAULTED`. Mission state is independent.

## 6. Foundational objects

Transferable MIP-1 objects are those assigned message IDs in Protocol Constants. “Decision Contract” and MISSION_CONTRACT are the same object. Workspace state is represented by authority-signed WORKSPACE_UPDATE objects. A MIP-1 mission is the contract scope ID; an entity is an opaque workspace-scoped bstr32 allocated with a CSPRNG by an authorized application and carried in contracts/evidence. Mission and Entity do not introduce unregistered wire message types. Corrections reference prior objects; they never overwrite history.

## 7. Data and failure assumptions

- No synchronized wall clock is assumed. Freshness evaluation requires an explicit evaluation instant and declared clock confidence.
- Signatures establish origin and integrity, not physical truth.
- Authenticated devices may be faulty or malicious; v1 is not Byzantine consensus.
- A workspace authority may be offline. Revocation state therefore carries a freshness boundary.
- Idempotent application, not exactly-once delivery, handles duplicates.

## 8. Versioning

Protocol major `1` is incompatible across differing majors. Minor versions add optional backward-compatible behavior. Schema and extension versions are negotiated independently. Unknown optional fields are ignored but retained only where the schema says `forward-preserve`; unknown mandatory semantics yield `UNSUPPORTED`, never an approximation.

## 9. v1 versus experimental

Mandatory MIP-1 includes canonical objects, VP-EMVP, store-carry-forward, the phone-central/ESP32-peripheral BLE path, offline workspaces, deterministic reduction, evidence-set merge, and targeted invalidation.

Optional frozen v1 profiles include QR, local containers, phone peripheral role, AI messages, and attachments. Experimental extensions include local Wi-Fi, adaptive decomposition planners, multi-hop privacy-preserving routing, LoRa/ESP-NOW/cloud profiles, encrypted object groups, richer operators, probabilistic evidence, and adaptive witness scheduling. They MUST be separately advertised and MUST NOT alter MIP-1 results.
