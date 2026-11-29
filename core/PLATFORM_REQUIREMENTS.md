# RELAY Core v1.0 Platform Requirements

## Common MIP-1 requirements

All platforms MUST provide a CSPRNG, persistent P-256 private key, SHA-256/HMAC-SHA-256, low-S ES256, bounded deterministic CBOR, monotonic timer, explicit wall-clock confidence, transactional or journaled storage, BLE adapter, and at least the resource limits in Protocol Constants §2.

All MUST operate with airplane-mode Internet disabled. Firebase, accounts, DNS, NTP, cloud databases, external authentication, and cloud inference are never startup or protocol dependencies.

## iOS

- Native Swift implementation; CoreBluetooth central role is mandatory.
- Discover only the fixed RELAY service; subscribe to Control, TX, and Status before HELLO.
- Treat background suspension as availability loss; persist transfer progress before the background deadline.
- Use Keychain/Secure Enclave where compatible, but the selected API must export public x/y and support interoperable P-256 signatures. Normalize DER ECDSA to low-S raw form.
- Persistence must support the acceptance transaction; SQLite or equivalent is acceptable.
- SwiftUI, camera/QR, Firebase AI Logic, App Check, local inference, and peripheral role are outside MIP-1.

## Android

- Native Kotlin implementation; Android BLE central/GATT client is mandatory.
- Requesting a larger MTU is an optimization only; BLE segmentation MUST work at the negotiated value.
- Persist progress before process/background termination; reconnect through the normative session from DISCONNECTED.
- Android Keystore or equivalent must provide P-256 and public x/y; convert DER ECDSA and normalize low-S.
- Room/SQLite or equivalent must provide the acceptance transaction.
- Compose, camera/QR, Firebase AI Logic, App Check, local inference, and peripheral role are outside MIP-1.

## ESP32-class

- Native C/C++ under ESP-IDF or equivalent; BLE peripheral/GATT server is mandatory.
- Advertise the fixed service and accept at least one connection. Maintain at most one segmented frame in each direction and one inbound object transfer for MIP-1.
- Use hardware CSPRNG only after platform entropy readiness. Validate all public keys before ECDSA.
- NVS/LittleFS/flash journal must make identity, credentials, committed objects, progress offsets, and indexes recoverable after arbitrary reset.
- Incremental protocol RAM target is below 64 KiB; the mandatory behavior is bounded by the advertised/profile maxima, not the unverified target.
- No wall clock is required; advertise UNTRUSTED and evaluate compatible source/workspace epochs or abstain.
- Display, touch, sensors, Wi-Fi, SD card, AI, BLE central, and QR are optional.

## Platform acceptance evidence

Each implementation records compiler/toolchain, OS/SDK, crypto provider, storage backend, maximum measured incremental RAM, binary contribution, tested ATT value sizes, reset/fault points, and vector-suite hash. A platform exception may disable an optional feature, never a MIP-1 rule.
