# RELAY: submission text

**One line:** A three-tier disaster-response system where phones and emergency beacons continue exchanging signed information offline while RELAY Command coordinates incidents whenever synchronized records reach an operations center.

## Problem
When networks fail in a disaster, rescuers still need to know things like "is this shelter ready?" and need every team member to get the same trustworthy answer, from devices that may never reach a server or a cell tower.

## What we built
- **Protocol (RELAY Core v1.0.1, MIP-1):** items (deterministic CBOR, COSE/ES256), mutual authentication from a workspace credential, a Bluetooth LE fabric with resumable transfer, and PROSP: a deterministic verifier that gives the same answer on every device regardless of arrival order.
- **iOS app (SwiftUI):** Home, Mesh view of really observed devices, Missions with a Proof Path, evidence capture, messages, system and lab diagnostics.
- **ESP32-S3 firmware (C, NimBLE, mbedTLS/PSA) with a touch display:** acts as a Bluetooth peripheral, stores objects in a crash-safe flash log, runs the same verifier, shows missions, link, device and workspace status.
- **RELAY Station (macOS, SwiftUI):** a single-page research dashboard that is also the local data hub. It verifies every record before storing it, keeps the signed objects, an ingest log and device reports in a local database, shows every reported position on a map, and opens a free Cloudflare tunnel on launch so devices off the LAN can reach it. No cloud account is involved.

## How the station is used
The station is a courier and archive, never a source of truth. Every request is signed by an enrolled device key; every uploaded record must pass RELAY Core verification (signature, workspace, role, schema, replay) before it is stored or served; devices verify again what they download. Positions come only from authenticated device reports or from coordinates inside signed help requests, and nodes without a fix are not drawn. Generative AI is not part of the product.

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
- The station has been tested against loopback clients and a simulated device, not yet against a physical iPhone; its quick-tunnel URL changes on every launch, and map tiles need Internet.

## Repository
`core/` frozen specification and vectors, `ios/`, `android/`, `embedded/`, `station/`, `conformance/` (recorded results), `demo/`, and `TODO.md` (master execution log).
