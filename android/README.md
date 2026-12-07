# RELAY Witness Android — MIP-1 implementation

Version 0.3.0-design-v3. Native Kotlin / Jetpack Compose; supplied design v3.0; frozen Core v1.0.1 at upstream commit `757ee2b48a246c8e3bfb11ee426cd2e132839fac`. The core specification is unchanged.

This is an implementation and validation build. Physical Android–ESP32–iOS interoperability and independent security review are not completed. Two frozen-specification issues are recorded in `PROTOCOL_ISSUES.md`; do not describe this build as unconditionally MIP-1-qualified or production-ready.

## Build and install

Android 8.0 / API 26 or newer. Open `android/` in Android Studio. Use JDK 17 or 21 and Android SDK Platform 35. Set `ANDROID_HOME` or `local.properties` to your SDK directory.

```sh
./gradlew assembleDebug testDebugUnitTest lintDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
# Disposable emulator only:
./gradlew connectedDebugAndroidTest
```

The APK is debug signed. No account, internet, cloud service, Firebase configuration or API key is needed. Test fixtures are isolated to test sources/resources and are not seeded into the APK's store. Private device keys remain in Android Keystore and are not in the source archive.

## Enroll real devices

1. On the authority Android device, create a workspace. This pins that device's authority key and issues its local ENROLL credential.
2. On each joining Android device, open Home > Settings > Enroll this device and copy its public COSE_Key. On an ESP32, obtain its public key through the existing reference firmware console. This is public identity data, not a private key.
3. On the authority, use Settings > Enroll another device. Paste the joining device's canonical public-key CBOR as hex, select roles and issue a signed invitation. Ordinary field-device roles are TRANSPORT + VERIFY + EVIDENCE_AUTHORITY; the authority role is not granted.
4. Transfer the invitation through your authorized local provisioning channel. The blob matches the existing reference format: canonical CBOR `{0:workspace_id,1:authority_COSE_Key,2:credential_COSE_Sign1_bytes,3:policy_epoch,4:workspace_epoch}`. This local bootstrap format is not an added MIP-1 wire transport.
5. On Android, paste the invitation under Enrollment, compare the workspace and authority fingerprints through the invitation channel, and explicitly accept. On ESP32/iOS use their existing provisioning path. Discovery alone never enrolls.
6. All devices must hold valid credentials for the same pinned authority/workspace. Distribute policy updates before attempting sessions involving credentials not yet valid at a device's known workspace epoch.

## Authenticated exchange and remote messages

Open Network, allow nearby-device access, discover an actual RELAY ESP32 peripheral, and tap it to connect. The Android central discovers the fixed characteristics, serializes descriptor/write operations, subscribes to Control/TX/Status, then starts HELLO and both authentication directions. No private inventory is sent before authorization.

Objects are exchanged with exact inventories, bounded requests, cumulative byte credits, 64-byte Fabric payloads, CRC-32C, SHA-256, and the mandatory five-byte GATT segmentation layer. It works at a 20-byte ATT value length. Interrupted contiguous progress is checkpointed before advertising a resume offset; the partial journal survives process/database reopen. Android partials age out after 24 hours using persisted local retention timestamps, which are separate from evidence epochs.

In Messages, select an enrolled recipient device ID to sign and queue an audience-restricted MESSAGE. A free-text recipient label creates only a local draft. New queued objects are advertised by a refreshed inventory during an active authenticated session, or exchanged at the next encounter.

A relay may store and carry a restricted message but cannot apply or display it unless it is named in the audience. `Received by relay` requires a signed DURABLY_STORED receipt. `Delivered` requires a signed DESTINATION_APPLIED receipt from a named audience identity. A completed GATT write never establishes either state.

MIP-1 uses phones as centrals and ESP32 as peripheral. The sender can hand objects to a board and disconnect; another enrolled phone can retrieve them later. The originating sender may continue to show `Received by relay` after a later, disconnected destination encounter: session-control ACKs are not standardized as forwardable durable receipt objects. This build does not invent such an extension or promise an eventual route.

## Missions and portable verification

The native editor issues the shelter exercise template after explicit contract review. The runtime also accepts and evaluates arbitrary structurally valid MIP-1 contracts received over BLE; it is not restricted to that template.

All 16 operators, seven values/states, selector resolution, exact fixed-point comparison, authorization, closed-world coverage, freshness uncertainty, global blockers, targeted invalidation and canonical residuals are implemented. The UI renders the actual expression tree and actual node states. Context, transport and delivery remain independent.

Mission > Portable capsules supports creating a canonical capsule, selecting an existing capsule's explicit evaluation context, recomputing/reducing a parent, issuing unresolved witness requests, recording a signed verification result and merging compatible capsule evidence sets. Reductions are independently recomputed. Merge is exact set union for identical contract/context; it never trusts an asserted completed result. Incoming signed objects with missing dependencies remain incomplete and cannot drive a destination-applied acknowledgment.

Manual capture supports boolean, int64, normalized fixed-point, ASCII text and byte-string values, registered/workspace units, and selecting either selector of a comparison. Missing/unknown observations are not converted to false. Context epochs are shown before confirmation; receipt times are separate device-clock metadata. No unsupported AI or encryption feature is claimed.

## Runtime layout

- `mip/Wire.kt`: bounded canonical CBOR, uint64 preservation, COSE, P-256 point validation, low-S signatures, prehashed authentication.
- `mip/Schema.kt`: frozen envelope and payload fields, nested types, sets, limits and capability projections.
- `mip/Trust.kt`: pinned authority updates, current membership/roles, validity, revocation and policy conflicts.
- `mip/Prosp.kt`, `Capsules.kt`: all operators, admissibility, residuals, reductions and merge verification.
- `mip/Fabric.kt`, `Session.kt`: segmentation, integrity, credit, mutual authentication, exact inventories, retransmission and honest receipts.
- `mip/SqlRepository.kt`, `Node.kt`: transactional records/sequence indexes, incomplete/quarantined objects, recovery, local commands and versioned runtime snapshots.
- `mip/GattCentral.kt`: foreground Android central adapter with serialized GATT operations and subscription gating.

## Validation and limits

See `STATUS.md` for the exact executed checks. JVM tests consume the frozen files; Android tests exercise actual Keystore and SQLite APIs in an emulator. Simulated transport is explicitly labeled and is not evidence of physical BLE interoperability.

The frozen `merge_m2` fixture adds an invalidation absent from its input capsules; strict set-union verification rejects it. Its resulting capsule is independently recomputed and validated. The eight-hop wording also lacks transferable hop metadata in the fixed MIP-1 record: Android applies a local eight-successful-forward scheduling cap, not a claimed measured network distance. Neither issue is hidden by changing core or inventing wire fields.

Reference-device Back/keyboard/accessibility, physical pairing/session behavior, radio interruption tests, power-cut testing at all hardware commit boundaries, independent security/privacy review, localization, background-policy qualification and publication signing remain release checks. The UI is initially English. No confidentiality, safety certification, exactly-once delivery or global revocation freshness is claimed.

## Upgrading from 0.1

The restricted prototype's `witness-exercise.db` is preserved. Version 0.2 uses a separate `witness-mip1.db` and a protocol identity capable of both ordinary ES256 and prehashed challenge signing. The old identity was restricted to SHA-256 signing and cannot perform the required prehashed authentication operation. Re-enroll using the displayed 0.2 identity; this build does not silently treat the old local exercise as remote enrollment. Old exercise data is retained, but is not automatically imported into the new workspace.

## Design v3 completion pass

Requirement details expose real evidence provenance, admission and conflicts. Capture uses explicit time where Unix epochs apply, inline type/range validation, whole-row Boolean controls and commit feedback. Home readiness opens independent health checks. Settings exposes privacy/storage and previously trusted workspace switching. Discovery opens a peer review page before connecting; advertisements never assert authenticated identity. Message details distinguish local drafts and held signed receipts, with no read-receipt claim.

Navigation retains four accessible roots, uses a rail on wide displays and an active-destination caption with labeled accessible icons at large font scales. Android resources contain initial English UI strings, semantic state names and local exercise labels. Native dates/times, automatic RTL back arrows, saved drafts and lifecycle updates are supported. The app has no custom animation requiring motion to understand a result.

See DESIGN_REVIEW.md for the tested scope and DEVICE_VALIDATION.md for the unexecuted physical procedure. Version 0.3 retains the version 0.2 database and signing identity; no re-enrollment is required merely to upgrade 0.2 to 0.3.
