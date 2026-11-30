# RELAY: submission text

**One line:** A disaster-response network that lets rescuers' phones and small beacons connect directly over Bluetooth and pass information on to everyone on the team, with no internet or mobile signal. Every device checks the information itself, and Firebase AI Logic helps write field reports as an optional helper whose suggestions never count until a person confirms them.

## Problem
When networks fail in a disaster, rescuers still need to know things like "is this shelter ready?" and need every team member to get the same trustworthy answer, from devices that may never reach a server or a cell tower.

## What we built
- **Protocol (RELAY Core v1.0.1, MIP-1):** items (deterministic CBOR, COSE/ES256), mutual authentication from a workspace credential, a Bluetooth LE fabric with resumable transfer, and PROSP: a deterministic verifier that gives the same answer on every device regardless of arrival order.
- **iOS app (SwiftUI):** Home, Mesh view of really observed devices, Missions with a Proof Path, evidence capture, messages, system and lab diagnostics.
- **ESP32-S3 firmware (C, NimBLE, mbedTLS/PSA) with a touch display:** acts as a Bluetooth peripheral, stores objects in a crash-safe flash log, runs the same verifier, shows missions, link, device and workspace status.
- **Firebase AI Logic (Gemini):** drafts candidate evidence from a description or a photo. Output is stored only as suggested reports and can never satisfy a mission until a person validates it into a new signed observation. Works with the AI off or the phone offline.

## How Firebase is used
Firebase AI Logic (Gemini Developer API through the Firebase proxy) from the iOS app, with the Firebase API key held in the Keychain and App Check supported. We call the Firebase AI Logic REST endpoint directly (contract taken from the official SDK source) instead of linking the Swift SDK; swapping to the SDK is a small change.

## What is verified on real hardware (iPhone and ESP32-S3, 2026-11-30)
- Discovery, mutual authentication, capability and limit negotiation, inventory exchange over BLE.
- Transfer of 34 items from the phone to the board in one session with no rejections, signed storage acknowledgements, and independent verification on the board.
- The board reaches the same `Supported` verdict as the phone after evidence is added.
- Bugs found and fixed through this testing are recorded in `conformance/` and `ISSUES.md`.

## Honest limits
- Two platforms tested together (iOS and ESP32). Android is not implemented. The three-device scenario was not run.
- No independent security review, no fuzzing campaign, no measured memory, throughput or power figures.
- The board's store holds 48 objects with no compaction, and its identity key is stored unencrypted in flash.
- The protocol has no confidentiality (it authenticates and signs) and no multi-hop routing; "mesh" here means store-carry-forward between devices that meet.
- The Firebase AI path needs the internet and a configured project; it was set up late and may depend on App Check settings.

## Repository
`core/` frozen specification and vectors, `ios/`, `embedded/`, `conformance/` (recorded results), `demo/` (this script), `TODO.md` (working log).
