# ESP32-S3 (ES3C40P) provisioning - 2026-11-30

Category: physical device, console + persistence only. NOT BLE interop, NOT cross-platform (the iOS app was not involved).
- Tooling: `relay-tool authority-new` / `provision-blob` (ios/RelayCore, Swift) -> blob; `embedded/tools/provision_esp32.py` sent it over USB serial.
- Workspace: exercise workspace, id 82b354dcbf0d8dbf65c59e57aee57d1fb78064cc7e7e0aac3260fb099a9f8793, authority id 411b1af2030c01149ebd3e370e73c3e97b154c5fd3185b09b157cf9ce66eea71 (authority key kept outside the repo).
- Device: id 8ea42605810c3655d35c0566f271728e6613bf9ec026338f04a36b190d8b486b.
- Result: `relay-provision OK 0`; after hardware reset boot log: `READY: 1 stored objects, discarded 0 uncommitted bytes at recovery, provisioned=1`; device id unchanged across three reflashes (identity persisted in the relaylog partition).
- Defect found and fixed: the USB-C port is native USB-Serial/JTAG (Espressif 303a:1001); the original config only mirrored log output there, so typed input never reached the firmware. Fixed by making USB-Serial/JTAG the primary console and reading via its driver. Earlier attempts (UART0 driver) did not help.
- Format check: the iOS `provision-blob` format was accepted by the ESP32 `relay-provision` parser (EMB-015 / iOS<->ESP32 blob shape now verified for this one blob; the iOS app import of its own blob is still untested).
- Not verified: BLE authentication of this credential against a real central; what the screen shows after provisioning (user-visible).
