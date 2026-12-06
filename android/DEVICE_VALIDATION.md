# Physical validation — NOT RUN

The user confirmed on 6 December 2026 that no physical devices are available. Only an API 34 emulator is connected. This document is a test procedure, not a passed result. Emulator Keystore/SQLite and simulated segmented transport do not establish physical radio interoperability, panel usability, power-loss durability or cold-start performance.

## Setup

Use a physical Android phone (API 26 minimum; include API 31+ and current target OS when available), the actual RELAY ESP32 board and a third enrolled destination device. Record phone/OS/firmware/core commit, board model/pins, screen dimensions, BLE MTU, app version and APK SHA-256. Use synthetic nonsensitive observations. Follow README enrollment; compare authority fingerprints out of band. Never infer membership from advertising.

## Radio and delivery

1. Deny Nearby permissions. Verify local mission inspection/capture still works, permission explanations remain actionable, and Settings can grant permission. On pre-31 Android, also test Location services disabled.
2. Advertise the frozen MIP service on ESP32. Discover, open peer detail, authenticate both directions. Record negotiated capabilities, subscriptions and MTU. Reject a wrong-workspace or tampered credential; preserve local work.
3. Create an unresolved contract/capsule and evidence on A. Send to ESP32 relay B. Confirm durable relay receipt is shown as Received by relay, never Delivered.
4. Disconnect A. Reboot B. Bring enrolled C to B, authenticate and retrieve dependencies, capsule, reduction and addressed message. Independently recompute. Only a verified destination-applied receipt can produce Delivered. Return that signed receipt through B to A.
5. Interrupt at first/middle/final fragment, before durable commit, after commit/before ACK, and during ACK. Reconnect/restart. Confirm duplicate idempotence, bounded partial recovery and no false completion. Repeat with low storage and locked/revoked credentials.
6. Add incompatible admissible observations, inspect both sources and the conflict explanation, then issue authorized invalidation and reevaluate. Do not select a convenient winner in the UI.
7. Record elapsed time, actual bytes/fragments, retries and failures; do not extrapolate global hop count from local scheduling (ANDROID-002).

## Native UI and accessibility

Run Home, Missions, mission/proof path, requirement/evidence detail, capture/review, Network, Transfers, signed and draft conversations, receipt detail, Enrollment and Settings on the phone. Verify system Back and keyboard dismissal, edge-to-edge insets, portrait/landscape, smallest supported width, light/dark, 100%/200% font scale and long labels. Check the composer remains above the keyboard and sends once.

With actual TalkBack and touch exploration, traverse every actionable control in logical order, open each root and secondary page, inspect announced name/role/state, select Boolean evidence, inspect conflicting sources, and confirm focus restoration. Check 48dp action targets, rendered normal/error/disabled contrast, glare/low light and one-handed use. Verify reduced-motion settings; no essential information depends on animation/color.

Background during scan/active transfer/capture, rotate, force-stop and reboot. Verify drafts, selected mission and confirmed receipts restore without claiming background radio guarantees. Switch trusted workspaces during an active session: disconnect, reset routes and confirm drafts/messages/evidence remain isolated.

Measure at least 30 cold launches after reboot with a small known dataset; report p50/p95 usable local content time (design target 2 seconds), input latency during signing/transfers and memory. On the physical embedded display separately measure actual resolution, touch/focus mapping, legibility under field lighting and responsiveness during transfer; these cannot be qualified from the Android app.

## Result record

For each step record PASS/FAIL/NOT RUN, device/firmware, timestamp, logs, screenshots or board photographs, observed receipt object IDs and expected/actual outcome. Public release additionally needs release signing and independent security/privacy review. Keep the two frozen protocol issues open until upstream resolution.
