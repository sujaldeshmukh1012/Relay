# RELAY TODO (working log)

Rule (from user, 2026-11-30): before starting any task, add it here with all context; mark progress as it happens; mark done when finished.
Legend: [ ] todo, [~] in progress, [x] done, [!] blocked.

## Current state (2026-11-30)
- Spec v1.0.1 frozen. iOS: protocol core + app, simulator-tested only. ESP32 (ES3C40P, ESP32-S3 N16R8): firmware builds with PlatformIO (`embedded/firmware`, `pio run`), flashed, boots, advertises, UI works on the display (user-reported). Device id `8ea42605810c3655d35c0566f271728e6613bf9ec026338f04a36b190d8b486b`. Board is NOT provisioned. Port: /dev/cu.usbmodem1101 (native USB; free it from serial monitor before upload).
- Never done: physical BLE iPhone<->ESP32, Android (absent), Firebase/AI (`firebase/` empty), ESP32 runtime heap measurement.

## Tasks

### T1 [~] Provision ESP32 + iOS with one workspace authority
Why: board shows "Workspace not provisioned"; peers will not authenticate until both sides pin the same authority and hold an ENROLL credential. Needed before any BLE test.
Context:
- iOS CLI: `relay-tool authority-new <dir>`, `enroll`, `provision-blob <dir> <cose-key-hex>` (see ios/STATUS.md). Blob = canonical CBOR `{0:workspace_id bstr32,1:authority COSE_Key,2:credential COSE_Sign1 bstr,3:policy_epoch,4:workspace_epoch}`.
- ESP32 console (embedded/firmware/main/relay_console.c): UART line `relay-provision <hex of that same CBOR>`; replies `relay-provision OK 0`. Board prints `relay-identity <COSE_Key hex>` at boot. Format agreement iOS<->ESP32 is EMB-015, unverified until now.
- ESP32 identity COSE_Key: a4010220012158207906e4d9d0a688dcde960c8cd73b7c52204211be279ffc3cae6aeb925f8b7fa422582063e3239b866f55fc4397aac126b9625ef07f50d6da9693bedf4069b4e89eccc8
- Authority keys are secrets: keep out of git (`.gitignore` covers *.key/*.pem, but check the dir the CLI writes to; use a path outside the repo or an ignored dir).
Steps:
- [x] Build relay-tool (`swift build --product relay-tool` in ios/RelayCore; OK)
- [x] Create authority OUTSIDE git: `~/.relay/exercise-ws/` (authority.key 0600, workspace.hex). workspace_id 82b354dcbf0d8dbf65c59e57aee57d1fb78064cc7e7e0aac3260fb099a9f8793, authority_id 411b1af2030c01149ebd3e370e73c3e97b154c5fd3185b09b157cf9ce66eea71. Exercise workspace, not production.
- [x] Generate ESP32 blob -> `~/.relay/exercise-ws/esp32.blob.hex` (943 hex chars, credential sequence 1, roles default 0x1B)
- [x] Script to send it: `embedded/tools/provision_esp32.py <port> <blob file>` (run with ~/.platformio/penv/bin/python)
- [!] Send to board: BLOCKED, /dev/cu.usbmodem* not present (board unplugged / not enumerated at 00:47). Next: user plugs in, closes serial monitor; run `~/.platformio/penv/bin/python embedded/tools/provision_esp32.py /dev/cu.usbmodemXXXX ~/.relay/exercise-ws/esp32.blob.hex`; expect `relay-provision OK 0`, then UI "Workspace not provisioned" row disappears and System shows Workspace: Trusted.
- [ ] Unknown: firmware console reads stdin via fgets on USB-Serial/JTAG; input path untested. If no reply, fix console (relay_console.c) before anything else.
- [ ] Generate iOS blob for the phone key (needs app's public key from Infrastructure tab; user step)
- [ ] Record result in conformance/ (category: physical boot/provisioning, not interop)

### T2 [ ] Verify display touch + orientation (user to answer)
### T3 [ ] BLE advertising/GATT check with nRF Connect (user, 5 characteristics, UUID 7e1a0001-6d4b-4c52-8f21-52454c415931)
### T4 [ ] iPhone <-> ESP32 physical session (scenario core/conformance/scenarios/ios-android-esp32.md, steps 1-12 without Android)
### T5 [ ] Firebase hybrid AI candidate-evidence flow (spec: candidate only, human validate -> evidence atom)
### T6 [ ] Untrack generated sdkconfig / sdkconfig.es3c40p (committed in 28bdc7e), add to .gitignore
### T7 [ ] Measure ESP32 runtime heap (esp_get_free_heap_size / min free) and compare to <64 KiB target
