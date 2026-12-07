# ANDROID_CHANGE: what Android must change to match current RELAY behaviour

Audience: whoever continues `android/` (branch `codex/android-build`, merged 2026-12-06).
Basis: static reading of `android/` at merge commit `dc7eed4`. Nothing in `android/` was built, run or modified for this document, and the Android test results claimed in `android/STATUS.md` are unverified here.

Compared against: the iOS apps (`ios/`), the ESP32 firmware (`embedded/`), and the RELAY Station (`station/`, API in `station/API.md`). Where a claim comes from a real device run it says so.

## 1. Summary

The Android protocol runtime (`mip/`) is a serious port of frozen MIP-1 and matches our core on wire format, signatures and session mechanics. It diverges from our current behaviour in the product layer (messages, roles, sync, station) and in a few transport details that cost performance or delay alerts on real hardware.

| # | Area | Android today | Current behaviour | Change | Priority |
|---|---|---|---|---|---|
| 1 | Station link | none; no INTERNET permission, no HTTP client | Lite uploads/pulls records and reports telemetry through the Station API | add `StationLink` (section 3) | P0 |
| 2 | Message vocabulary | free-text MESSAGE, always audience-restricted to one enrolled recipient (`Node.sendMessage`) | `RL1\|kind\|epoch\|text` bodies: broadcast, alert, direct, help request (section 4) | add RL1 codec, composer for broadcast/alert (admin) and help request (member), render RL1 in lists | P0 |
| 3 | Fetch priority | `Session.priority`: 770=0, 263=1, contracts/evidence=2, capsules=3, **everything else (MESSAGE 768) = 4** | Lite requests only MESSAGE + WORKSPACE_UPDATE (`acceptedTypes`); messages are never queued behind site checks | give MESSAGE priority 0 or 1 and/or add a receiver-side accepted-types filter (section 5.1) | P0 |
| 4 | Roles | field devices get TRANSPORT+VERIFY+EVIDENCE (0x13); approver 0x08 not exposed | member 0x13, admin 0x1B (adds contract approver 0x08). Admin = approver role or authority; only admins' broadcasts/alerts are official | expose role presets Member 0x13 / Admin 0x1B; derive "official" from role, not from UI mode (section 6) | P0 |
| 5 | Sync model | manual: scan 15 s, user taps a device, foreground only | voluntary automatic mesh: keeps scanning, auto-connects to team devices not synced in the last 45 s, finishes only after real quiet time | add an opt-in auto-sync loop (section 5.3) | P1 |
| 6 | ATT MTU | never calls `requestMtu`; runs at the 20-byte default | iOS negotiates ~244; ESP32 measured MTU ~247 | `requestMtu(247)` after connect; keep the 20-byte path (MIP-1 minimum) as fallback | P1 |
| 7 | GATT writes | every write is `WRITE_TYPE_DEFAULT` (with response), one in flight | iOS uses write-without-response for RX data; ESP32 RX characteristic accepts both | use `WRITE_TYPE_NO_RESPONSE` for RX data frames, honour cumulative credit; keep acknowledged writes for Control/Status | P1 |
| 8 | Telemetry / location | none; location permissions only up to API 30 for scanning | opt-in position sharing, battery always, 30 s reports | add consented position sharing (section 3.3) | P1 |
| 9 | Help requests | none | member to admins only, with need/people/optional location/battery; admin inbox with map link | implement (section 4.3) | P1 |
| 10 | Voice | none | phone records <=10 s and sends on-device transcript text (iOS) | out of scope for now; text only | P2 |
| 11 | Naming/IA | "RELAY Witness", exercise/mission-first UI | disaster-response vocabulary (site check, field report, team, network, connected) | align strings with `core/design.md` 3.3d glossary | P2 |
| 12 | Code health | 300-800 char lines, hash-named string resources (`ui_f7fe28f54817`), legacy `Protocol.kt`/`Runtime.kt` beside `mip/` | n/a | reformat, name resources, delete the legacy prototype path | P1 (before any audit) |

## 2. What already matches (do not change)

- Transfer record `{0: object_id, 1: bstr(COSE_Sign1)}`, canonical CBOR, COSE_Key, device id = SHA-256(COSE_Key), low-S ES256, prehashed authentication signature.
- Cumulative credit, exact inventories, selective ACK ranges, 5-byte GATT segmentation, 64-byte Fabric payloads, resume with persisted partials.
- Receiver accepts any *requested* object next, not only in request order (`f.id in wanted`, one inbound at a time). This is the behaviour the ESP32 needed (ESP-020); Android as receiver is fine. Keep it.
- Workspace isolation of stored objects and sessions (`WorkspaceIsolationTest`). Our iOS fix was the same: offer only objects of the session workspace.
- Provisioning blob format `{0:workspace_id,1:authority COSE_Key,2:credential COSE_Sign1,3:policy_epoch,4:workspace_epoch}` (identical to relay-tool and the ESP32 `relay-provision` line).

## 3. Station link (new)

Contract: `station/API.md`. Summary for Android:

1. **Manifest**: add `INTERNET`. For plain-HTTP LAN stations also set a network security config that permits cleartext only for local/private addresses (the Station is HTTP on the LAN; the Cloudflare tunnel is HTTPS). Do not enable cleartext globally.
2. **Check first**: `GET {base}/v1/info` (public). `workspaceId` must equal the device's workspace, otherwise stop with "station belongs to a different team". If the stored pull cursor is greater than `feedHead`, reset it to 0 (station data was reset).
3. **Signed requests**: header `X-Relay-Auth: <deviceId hex>.<unix s>.<sig hex>` where the signature is ES256 over the *digest* `SHA-256("RELAY-STATION-v1\n" + METHOD + "\n" + target + "\n" + ts + "\n" + hex(SHA-256(body)))`. `target` is path plus query exactly as sent. Android already has the right primitive: `Signer.sign(digest, prehashed = true)` returns raw low-S `r||s`. Do not use `SHA256withECDSA` here (it would hash twice).
4. **Upload**: `POST /v1/records` with `{"records":[hex...]}` (at most 64). Send WORKSPACE_UPDATE (type 770) records first: the station must know the phone's enrollment before it can verify its messages. `stored` and `duplicate` count as sent; `rejected` stays unsent and is retried later (the reason is in the station's ingest log).
5. **Download**: `GET /v1/records?after=<cursor>&limit=100` until `more` is false. Verify each record with the normal acceptance pipeline (`Node` accept, imported source) before storing: the station is an untrusted transport, exactly like BLE. Persist the cursor per station id.
6. **Telemetry** every ~30 s: `POST /v1/telemetry` `{"v":1,"ts":<ms>,"platform":"android","app":"RELAY Witness","battery":<0-100>,"location":{...}|null}`.
7. Failure mapping for the UI: 401 "check the phone and station clocks", 403 "this phone is not enrolled at the station: ask the operator to enroll it", network error "station not reachable". Never block local/BLE operation on station availability.

### 3.3 Position sharing

Off by default, explicit toggle ("Share my position with the station"), requesting `ACCESS_FINE_LOCATION` only when switched on (the manifest currently limits location permissions to API <= 30 for scanning). Send `location` only with a real fix (`accuracy >= 0`), include `fixTs`; omit it otherwise. Battery level may always be reported. Location is never attached to signed protocol objects except inside a user-initiated help request.

## 4. Message vocabulary (RL1)

Messages remain ordinary signed MESSAGE objects (type 768, ASCII body <= 1024 bytes). The body carries an app-level envelope, shared by iOS, the ESP32 display and the Station:

```
RL1|B|<epoch s>|<text>          broadcast   (official only if sender is an admin)
RL1|A|<epoch s>|<text>          important alert (admins)
RL1|D|<epoch s>|<text>          direct reply (admin <-> member)
RL1|H|<epoch s>|need=a,b;people=n;lat=..;lon=..;acc=..;bat=..;note=<free text>   help request
```

- `epoch` is Unix seconds on the sender (0 on the ESP32, which has no clock: show "time unknown").
- Help `need` values: medical, water, food, shelter, rescue. `lat`/`lon`/`acc` present only with consent; out-of-range coordinates must be ignored, never plotted. `note=` must be last and may contain `;`.
- **Position in text:** the iPhone app appends the sender's position to alerts/broadcasts as a text line, `\nLocation: <lat>, <lon>` (5 decimals), in addition to the structured `lat=`/`lon=` fields of help requests. The Station reads both (`RL1.embeddedLocation`, rejects out-of-range and 0,0). Android should emit and parse the same line (and keep it within the 1024-byte body limit) until a structured location field replaces it.
- Audience rules (current behaviour): broadcast/alert have no audience (everyone); help requests and member direct messages are audience-restricted to the admin device ids (authority always included); a direct message between two non-admins is never shown. An alert/broadcast whose sender lacks the approver (0x08) or authority role must be shown as "sender not verified as admin", never as official.
- Android today restricts every message to one enrolled recipient and renders bodies verbatim: incoming `RL1|A|...` would show as raw text. Add the codec, composers, and list rendering. Keep the existing audience-restricted direct message path.
- Reference implementations: `ios/RelayApp/RelayLite/LiteMessages.swift` (codec + help request), `station/Sources/StationCore/Support.swift` (`RL1`, parser with the coordinate sanity checks).

## 5. Transport behaviour learned on real hardware

These came from physical iPhone <-> ESP32 runs (`TODO.md` T4, T14-T22, `conformance/physical-ble-ios-esp32-2026-11-30.md`). Android has not been run against an ESP32.

### 5.1 Fetch order and alerts (change 3)

An alert sat behind ~25 old site checks because the receiver asked for older, higher-priority types first (about 1 s per object). Our fix is receiver-side only and does not change the protocol: a device may choose *what it requests*. Lite requests only `{768, 770}`. For Android either (a) raise MESSAGE priority above contracts/evidence, or (b) add an accepted-types filter used by the "messages only" product mode. Do not change the *serving* order rules; the spec leaves serving order open and the ESP32 receiver tolerates any requested order.

### 5.2 Do not hang up early

The first iPhone auto-sync closed the session ~1.5 s after TRANSFERRING began because only object counters were treated as activity. Rule now: activity includes stage changes and every byte/frame counter; finish after >10 s quiet **and** >15 s since start, hard stop at 60 s. Android's `Session.tick` has its own idle logic: re-check it against this rule before adding an automatic loop.

### 5.3 Automatic sync loop (change 5)

- Opt-in toggle, default on after the user joins a team.
- Keep scanning; connect to a team device not synced in the last 45 s; sync; disconnect when idle; repeat. Stale-peer safety net: if peers look stale and no session ran for 25 s, restart the scan.
- Blocklist ("forget device") must stop auto-connection and be undoable.
- Foreground only unless a foreground service is added (not qualified; say so in the UI).

### 5.4 Facts about the ESP32 peripheral (for Android central)

- NimBLE indication confirmations need `CONFIG_BT_NIMBLE_ROLE_CENTRAL=y` (GATT client) in the firmware; already fixed. Android must enable notifications/indications on Control/TX/Status before HELLO and answer indications promptly (the ESP32 waits for the ATT confirmation).
- ESP32 signature work takes ~0.5 s per verify (software P-256 at 160 MHz): do not use sub-second protocol timeouts during HELLO/AUTH. Android's 30 s authentication timeout is fine.
- The ESP32 stores up to 96 objects in a 1.5 MiB log; a full store answers `INSUFFICIENT_STORAGE (1204)` for new objects. Surface this to the user instead of retrying forever.
- The board has no clock and no GPS: do not expect timestamps or positions from it.
- Enrollment: the board needs the same pinned authority and an ENROLL; a device that connects with a different workspace gets `UNTRUSTED_WORKSPACE (1103)` and the peer hangs up. Show that as "this device is in a different team", not as a generic failure.

## 6. Roles and enrollment (change 4)

Presets used everywhere today: **Member 0x13** (transport 0x01, verify 0x02, evidence authority 0x10), **Admin 0x1B** (adds contract approver 0x08). Only the workspace authority holds 0x04. "Official" status is computed from the sender's credential at the receiver, never from a mode switch in the sender's UI. The Station can enroll any device (paste its public COSE_Key) and returns a provisioning blob in the format Android already imports.

## 7. Validation without hardware

Items that can be done and tested on the JVM without a phone:

1. Add the Station signing helper and a test that signs a known request and checks it against the Station's `StationClientAuth` vector (put a fixed test vector in `station/Tests` and mirror it in Android).
2. RL1 parse/encode tests with the same cases as `station/Tests/StationCoreTests` and `dashboard/src/domain/rl1.test.ts` (kinds, pipes in text, `note=` last, out-of-range coordinates).
3. Priority/ordering unit test: with a store holding 25 site-check objects and one MESSAGE, the MESSAGE must be requested first in messages-only mode.
4. Shared trust vectors (epoch ties, REVOKE ordering, key rotation) generated once and consumed by Swift, C, Kotlin and TypeScript. Today Android's `Trust.kt` is an independent re-implementation with no cross-platform vectors.
5. Resolve the two recorded protocol issues (ANDROID-001 `merge_m2`, ANDROID-002 hop metadata) with the spec maintainers; until then capsule merge between Android and Swift may disagree on the frozen fixture.

## 8. Open questions for the Android maintainers

- ASCII-only text in `Canonical.decode`: intended or a simplification? Swift/C allow NFC UTF-8 text in non-message fields.
- Is the "Witness" product name final, or should the Android app ship as RELAY Mobile with the same vocabulary as iOS?
- Background operation: foreground service with a visible notification, or foreground-only with clear UI?
