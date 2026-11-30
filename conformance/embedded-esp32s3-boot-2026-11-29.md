# ESP32-S3 (ES3C40P) first boot - 2026-11-29

- Hardware: LCDwiki 4.0inch ESP32-S3 Display, chip rev v0.2, 8 MB OPI PSRAM (memory test OK), flash io qio.
- Firmware: PlatformIO build, ESP-IDF 5.5.0, app `v1.0.0-3-gf8d3b4b-dirty`, compiled Nov 29 2026 23:49:27. Source of log: pasted by the user from the serial monitor ("Connected!").
- Category: **physical boot only**. NOT physical BLE interop, NOT cross-platform. No central connected; no scanner capture recorded.

## Observed (from the log)
- NVS/NimBLE init OK; BT MAC b8:1f:3f:c5:4b:22.
- `READY: 0 stored objects, discarded 0 uncommitted bytes at recovery, provisioned=0` (fresh `relaylog` partition opened, identity generated).
- Console printed identity and device id:
  - device-id `8ea42605810c3655d35c0566f271728e6613bf9ec026338f04a36b190d8b486b`
  - COSE_Key `a4010220012158207906e4d9d0a688dcde960c8cd73b7c52204211be279ffc3cae6aeb925f8b7fa422582063e3239b866f55fc4397aac126b9625ef07f50d6da9693bedf4069b4e89eccc8`
- NimBLE started advertising; app_main returned; `advertising service 7e1a0001-6d4b-4c52-8f21-52454c415931` logged.
- Benign NimBLE message: "Failed to restore IRKs from store; status=8" (NVS persist is disabled by config).

## Not verified
- Actual advertising PDU / scan response bytes, GATT table and properties (needs nRF Connect or similar).
- Persistence across reboot (identity must stay the same after reset), provisioning, any session, any object exchange.
- Runtime heap / throughput.
