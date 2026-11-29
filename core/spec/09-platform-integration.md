# RELAY Platform Integration Contract

## 1. Adapter obligations

Every shell supplies: transactional durable storage, CSPRNG, P-256/ES256 and SHA-256, monotonic clock, wall-clock confidence, interface discovery, permission state, bounded timers, device health, and optional sensors/inference. It MUST report failures without changing protocol semantics.

## 2. Abstract commands

Commands have a caller-supplied idempotency token and return accepted/rejected plus a stable operation ID. Completion arrives as state/events.

- Infrastructure: `initialize`, `capabilities`, `health`, `setDiscovery`, `discover`, `connect`, `closeSession`.
- Workspace: `createWorkspace`, `importInvitation`, `joinWorkspace`, `membership`, `applyWorkspaceUpdate`.
- Communication: `createMessage`, `queueObject`, `requestObject`, `exchange`, `deliveryStatus`, `peers`.
- Verification: `importContract`, `createCapsule`, `submitEvidence`, `reduce`, `generateWitness`, `merge`, `obligations`, `applyInvalidation`, `evaluate`.
- Intelligence: `inferenceAvailability`, `submitInference`, `cancelInference`.
- Observability: `storageHealth`, `queues`, `protocolEvents`, `exportDiagnostics`, `exportMetrics`.

Inputs are logical values matching normative schemas; language bindings MUST NOT add implied defaults that affect canonical bytes. Evaluation always requires an explicit context.

## 3. Events

Required event kinds: infrastructure state, capability/availability change, peer discovered/lost, session state, object accepted/rejected, transfer progress/status, dependency missing, verification changed, invalidation applied, inference state, storage pressure, security alert, and fatal fault. Events carry a monotonic local sequence and current-state revision. Delivery may coalesce; snapshots are authoritative.

## 4. Shell ownership

iOS owns Swift/SwiftUI, Core Bluetooth, permissions, persistence, camera/QR, platform crypto, background rules, and inference adapters. Android owns Kotlin/Compose, Android Bluetooth, permissions, Room/SQLite, camera/QR, platform crypto, background rules, and inference adapters. Embedded owns C/C++, ESP-IDF/equivalent, BLE/Wi-Fi, display/touch, sensors, flash/media, and power.

None may redefine message IDs, canonical encoding, object identity, expression semantics, state precedence, or error consequence. UI wording is non-normative.

## 5. Persistence abstraction

The store MUST support atomic commit or equivalent journal for immutable bytes plus indexes, lookup by ID/type/origin/scope/dependency, outbound and partial-transfer queues, protected retention classes, and recovery enumeration. Database choice is local.

## 6. Diagnostics and privacy

Diagnostics include version, capability/limit snapshots, state transitions, error IDs, byte/fragment counts, recovery outcomes, and benchmark counters. They MUST redact private keys, enrollment secrets, sensitive payloads, provider credentials, and restricted audience data by default.
