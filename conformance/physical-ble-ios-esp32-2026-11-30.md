# Physical BLE: iPhone (central) <-> ESP32-S3 ES3C40P (peripheral) - 2026-11-30

Category: **physical BLE, two platforms (iOS + ESP32)**. NOT the three-device scenario (no Android), no AI, no power-cycle step yet. Radio conditions were not controlled or measured (devices on one desk). iPhone: iPhone16,1 (iOS 26.6.2), app built from this repo in Xcode with a free-team signature. ESP32: PlatformIO build, ESP-IDF 5.5.0, NimBLE, 160 MHz.
Workspace: exercise workspace 82b354dc...8793; both devices provisioned by the same authority (411b1af2...); credentials issued with relay-tool.

## Result (session at ESP32 uptime ~90-108 s, last capture)
- Discovery by service UUID 7e1a0001-..., connect, ATT value length 244 (MTU 247).
- HELLO, version, mutual AUTH (iPhone event log: `peer authenticated 8ea42605810c policy epoch 1`), AUTHORIZED, CAPABILITIES, LIMITS, INVENTORY exchange; every Control indication acknowledged in 34-59 ms. iPhone-reported handshake duration 2989 ms.
- Object transfer iPhone -> ESP32: iPhone counters `objects sent 7, frames sent 79, data bytes 12694, retransmitted 0, bad frames 0, flow violations 0, rejected 0`. ESP32 log: 79 `on_data` frames, 7x `object stored ... dup=0`, signed DURABLY_STORED ACK after each, no `RX QUEUE FULL`.
- ESP32 independently ran the PROSP evaluator on every stored MISSION_CONTRACT: all 11 contracts on the board (4 from earlier sessions + 7 now) -> `INCOMPLETE` (correct: no evidence exists yet).
- Not measured: throughput under controlled conditions, ESP32 heap, energy, range.

## Defects found by this test and how each was resolved (all on real hardware)
1. NimBLE config: indication confirmations were never processed because the confirmation handler is compiled only with GATT client support; fixed by enabling BT_NIMBLE_ROLE_CENTRAL/GATT_CLIENT (central code is never used). Proven with a Mac `bleak` client: ack 59 ms after the change.
2. Misleading error code: emit_cb returned -5/-4 that collide with RELAY_L_CRYPTO/L_BUFFER.
3. ESP-020: receiver required request order; sender serves by priority class. Fixed on the ESP32 (accept any still-requested object before bytes arrive); spec gap recorded in ISSUES.md.
4. iOS offered objects of another workspace (inventory not scoped); fixed in RelayStore/RelayNode.
5. ESP32 RX queue (12 items) overflowed on bursts of write-without-response frames and silently dropped them (stall mid-object); fixed with a 96-item PSRAM queue and a drop log. (Cause inferred from the stall + the fix removing it; the earlier run did not log drops.)

## Not verified yet
Android; AI/candidate evidence; ESP32 -> iPhone object serving of non-trivial content; power-cycle recovery after acknowledged objects (scenario steps 7-8); evidence atoms and invalidation on the board; reduction/capsule exchange; runtime memory.
