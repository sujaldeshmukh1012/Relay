# RELAY Core v1.0.0 (MIP-1) - Embedded reference implementation status

Date: 2026-11-30. Author: Agent 03 (embedded). Scope: `embedded/` only (plus append-only `ISSUES.md` entries EMB-001..EMB-019 and `conformance/embedded-host-2026-11-30.md`).

## Honest summary

| Part | State |
|---|---|
| `relay_core/` portable C11 library | **Built and tested on the host** (macOS arm64, Apple clang 21, OpenSSL 3.6.3 backend). |
| `host_tests/` ctest harness | **Built and run**: 446 checks, 0 failures (also clean under ASan+UBSan). |
| `firmware/` ESP-IDF + NimBLE project | **Compiles and links under PlatformIO (espressif32 6.12.0, ESP-IDF 5.5.0) for ESP32-S3 (LCDwiki ES3C40P, N16R8). Flashed and booted once on the real board (2026-11-29): reaches READY and starts advertising; see `conformance/embedded-esp32s3-boot-2026-11-29.md`. Nothing beyond boot is verified.** mbedTLS backend and NimBLE glue compiled once, 2026-11-29: RAM 157,904 B static (48.2% of 327,680 B), flash 658,269 B (31.4% of 2 MiB factory partition). These are link-time figures, not runtime heap measurements. |
| Physical BLE, NVS/flash, NimBLE, iOS/Android interop | **Not tested at all.** |
| Measured ESP32 RAM/flash/throughput | **Not measured.** Host `sizeof`/`size` figures below are estimates only, and they exceed the 64 KiB target. |

Nothing here claims interoperability with the iOS/Android agents' work. The simulated-transport tests join two instances of *this* library.

## Layout

```
embedded/
  relay_core/                portable library, no ESP-IDF/BLE/JSON dependency
    include/relay/*.h        relay_types, relay_crypto, relay_cbor, relay_object, relay_caps, relay_fabric,
                             relay_storage, relay_node, relay_session (+BLE link glue), relay_prosp, relay_ble
    src/*.c
    crypto/relay_crypto_openssl.c   host backend (used by tests)
    crypto/relay_crypto_mbedtls.c   ESP-IDF backend (mbedTLS 3.x API) -- UNBUILT
    host/relay_host_logdev.c        host file-backed log device with fault injection (tests only)
  host_tests/                CMake/ctest harness, gen_vectors.py (JSON -> C header at build time), src/t_*.c
  firmware/                  ESP-IDF project (UNBUILT): main/{main,relay_gatt,relay_logdev_esp,relay_console,demo_contract,relay_status_view}.c,
                             components/relay_core (CMake references ../../relay_core, no copies/symlinks), partitions.csv, sdkconfig.defaults
  STATUS.md
```

## What was implemented (library)

- **Constants/registries**: error codes, message types, operators, values/states, capability bits, roles, trust policy id (`relay_types.h`).
- **Strict deterministic CBOR**: shortest-form integers, definite lengths only, sorted unique map keys (bytewise on encodings), no floats/simple values/indefinite items, tag 18 only where allowed, depth <= 16 and <=128 items checked *before* iteration, MIP-1 text rule (ASCII 0x20..0x7E + LF, so NFC is trivially satisfied; extended-text profile NOT implemented). Validation is one iterative pass with an explicit 17-frame stack (no recursion on remote input) and is equivalent to decode/re-encode equality. Encoder is a bounded writer.
- **Crypto interface** (`relay_crypto.h`): SHA-256 (incremental), HMAC-SHA-256, CSPRNG, P-256 keygen/validate/sign/verify over a *pre-hashed digest* (no second hash). Portable code does low-S normalisation and r/s range checks.
- **COSE**: COSE_Key / device id, COSE_Sign1 sign/verify (exact protected header `{1:-7,3:"application/relay+cbor",4:kid}`, empty unprotected, external AAD empty, tag 18 accepted on receipt, omitted on send), outer record `{0:oid,1:bstr(cose)}`.
- **Envelope + schemas** for every MIP-1 message type in PROTOCOL_CONSTANTS s7 (1-10, 256-264, 768, 770): table-driven, sorted/unique set checks, fixed-point normalisation, typed values, key 0..127 unknown -> 1002, key 128..255 ignored; full ingest pipeline (`relay_signed_ingest`). AI types 512-514 and 769 are not MIP-1 and are rejected as 1002.
- **Session**: HELLO (zero workspace), version selection, transcript hash, mutual AUTH_CHALLENGE/AUTH_RESPONSE with the prehashed `RELAY-AUTH-1` signature and a workspace-authority-signed ENROLL credential (roles, WORKSPACE_EPOCH validity, subject binding, revocation list), CAPABILITIES with s7 projections and min-negotiation, exact paged INVENTORY (<=32/page), OBJECT_REQUEST (<=16 ids, resume offsets), signed ACK (`DURABLY_STORED` only after commit, `relay=true`), ERROR, SESSION_CLOSE, control-sequence rules (exact next or byte-identical duplicate, else 1105). State machine emits only the legal forward path.
- **Fabric**: 70-byte frame, CRC-32C, payload SHA-256, 5-byte BLE segmentation/reassembly (one in-flight value per characteristic/direction, ATT value length >= 20), Status/credit CBOR, initial credit 0, credit consumed once per new byte, duplicate bytes free, overlap-equality check, resume offsets, selective ACK (+ timer-driven re-advertisement via `relay_session_tick`), one inbound transfer.
- **Storage** (`relay_storage.h`): append-only checksummed log: `data -> index journal -> commit marker` (3 device writes per object), recovery discards uncommitted tail and rebuilds the RAM index, never ACKs; KV records for identity/trust (atomic single record); partial-transfer checkpoints; dedupe by object id; `(origin,sequence)` rollback detection (1105); bounded (48 objects, capacity -> 1204, KV reserve); eviction limited to expired/destination-acked unprotected objects; flash-style sector resync for NOR flash.
- **Node**: automatic initialisation (recovery -> identity load-or-generate only after entropy-ready -> trust -> manifest), durable origin sequence (high-water mark persisted before use), pinned authority + credential provisioning, member keyring, durable-object acceptance with role checks and WORKSPACE_UPDATE application (ENROLL key arrives via HELLO; CHANGE_ROLES, REVOKE, POLICY_EPOCH applied; ROTATE_KEY not applied).
- **PROSP** (`relay_prosp.c`): 128 nodes / depth 16 / 32 obligations / 64 dependencies, parsed with an explicit stack, evaluated in reverse preorder (children before parents, no recursion, no floating point, exact rational fixed-point compare without 128-bit types), all 16 operators with the spec precedence tables, THRESHOLD, global blockers, admissibility, per-source sequence selection and conflict, closed/open-world coverage, FRESH interval arithmetic, invalidation reopening, residual generation (canonical bytes), independent reduction verification (1202/1501), set-union merge preconditions (1502/1504), witness request generation, VERIFICATION_RESULT payload encoder, state mapping.
- **Capability manifest** with s7 bitsets (`supported_message_types` bstr97, `operator_bits`, projections) and the 13-byte discovery payload builders (`relay_ble.c`).

## What was built and run (exact commands, real results)

```
cd embedded
cmake -S host_tests -B build -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build build
ctest --test-dir build          # -> 100% tests passed, 0 tests failed out of 4
build/relay_host_tests all      # per-category counts below; add -v for every PASS line
```

Real output (Release; the ASan+UBSan build gives identical counts with no sanitizer reports):

```
RESULT unit                     pass=216 fail=0
RESULT golden-vector            pass=123 fail=0
RESULT simulated-transport      pass=82 fail=0
RESULT storage-fault-injection  pass=25 fail=0
```

Categories are kept separate (labels printed on every line):

- **unit (216)**: CBOR encode/validate (boundary widths, 24 byte-string cases (22 rejected, 2 accepted), depth 16/17/60, 129 items, 200 000-buffer fuzz), SHA-256/HMAC KATs, 300 sign/verify/low-S rounds, off-curve/infinity/zero-r,s, schema accept/unknown-key/optional-key/missing-field for all 20 MIP-1 types, envelope rules, capability manifest/projections/negotiation, segmentation at random ATT sizes 20..252, frame/credit/selective-ACK/overlap/one-transfer, PROSP (determinism, conflict, admissibility, closed/open world, blockers, depth 16/17, 128/129 nodes, operator 16, THRESHOLD, fixed-point extremes, invalidation reopening only dependents, reduction verification, witnesses, merge set algebra), BLE UUID byte order and advertising payloads.
- **golden-vector (123)**: every case in all six `core/conformance/vectors/*.json` files is executed (`gen_vectors.py` converts the JSON into a C header at build time; expected values are copied verbatim, never regenerated). That includes canonical/COSE bytes and signature verification, both HELLOs, transcript hash, prehashed auth signature (and proof that a double hash does *not* verify), session/transfer ids, frame bytes and CRC, all 12 golden BLE segments at ATT 20, resume trace, all 17 negative cases with their expected codes, the capability valid/invalid lists, and all 45 PROSP operator cases run through the **real parser and evaluator** (not a re-implementation), plus the merge and invalidation examples. Vector files verified against `SHA256SUMS`.
- **simulated transport (82)** - *two relay_link instances joined by an in-memory FIFO of 5-byte-segmented ATT values; no radio, no NimBLE, no timing*: full session at ATT 20/23/100/185/247 (legal state path, convergence of both object stores, relay-ACK states, exact inventories on reconnect, SESSION_CLOSE); link cut mid-transfer + receiver power-cycle + resume from the durable offset (verified by counting transmitted frames); corrupt middle/last frame recovered by selective ACK / tick; different workspace, tampered HELLO signature, replayed handshake records, duplicate record, control-sequence gap, expired credential, credentials lacking roles / bound to another device / bad authority signature, unrequested frame, forged object; contract + evidence + invalidation delivered to the "ESP32" node and evaluated by the demo-hook path (SUPPORTED -> INCOMPLETE after invalidation, same verdict on both sides).
- **storage fault injection (25)** (host file-backed log, write-call-granular "power loss", three tear modes: nothing written / half written / fully written but error reported): object commit at every write step x 3 modes x {byte log, flash-like sector-resync log} = 36 scenarios (prior state or complete new state, ACK implies recoverable, index consistent, store writable afterwards); valid-but-uncommitted tail discarded; mid-log bit rot detected by checksum; KV (identity/trust) update interrupted at each write; identity creation interrupted at each write; no key material before entropy-ready; partial-transfer checkpoint offsets equal the recoverable prefix; capacity exhaustion -> 1204 with KV reserve; eviction never touches protected/unacked objects; dedupe and `(origin,sequence)` 1105; full accept pipeline under reset; origin sequence never reused after reset.

The independent Python reference (`python3 -I core/conformance/verify_vectors.py`) still reports 117/117 on the same vector files; it is a check on the vectors, not on this code.

Full raw record: `conformance/embedded-host-2026-11-30.md`.

## Host size estimates (NOT ESP32 measurements)

Host arm64 `sizeof`/`size`; 32-bit ESP32 pointers would make pointer-heavy structs somewhat smaller, but the conclusion stands: **the full build exceeds the < 64 KiB incremental-RAM target.**

| Object | bytes |
|---|---:|
| `relay_link` (session 22 568 + 3 segment buffers/assemblers) | 26 816 |
| `relay_node` (store index 5 744, trust 3 144, caps, identity) | 9 280 |
| `relay_xfer_rx` (inside the session; one 4 096-byte object buffer) | 4 256 |
| `relay_contract` / `relay_result` / `relay_expr` | 8 176 / 10 408 / 6 152 |
| library static BSS (`size`): prosp 27 000, store 8 340, node 65 696 | 101 036 |
| library code+rodata (host arm64, not Xtensa) | ~85 000 |

Instances (link+node, ~36 KB) plus library statics (~101 KB, ~60 KB of which are the demo-contract evaluator working set in `relay_node_evaluate_contract` and the reduction-verification statics) is ~137 KB. The knobs to shrink it are `RELAY_NODE_EVAL_OBJS`, `RELAY_NODE_EVAL_OBJ_BYTES`, `RELAY_MAX_EVIDENCE`, `RELAY_STORE_MAX_OBJECTS`, `RELAY_PEER_INV_MAX`; dropping the evaluator hook removes most of the statics. No binary-size or energy figure exists for ESP32.

## Not implemented / limitations (be aware before claiming anything)

- No ESP32 build, no mbedTLS backend build, no NimBLE/NVS/flash run: **all of `firmware/` is unverified**, including GATT property flags, little-endian UUID macros (the byte arrays *are* host-tested in `relay_ble.c`), indication-confirmation pacing, advertising rotation, and the UART provisioning console.
- Private key is stored in plaintext in the `relaylog` partition (non-exportable key storage / flash encryption not configured). Identity/trust/objects live in that flash log, **not in NVS** (NVS is initialised only because the BT controller needs it); this is allowed by spec/08 s4 ("NVS/LittleFS/flash journal").
- Log is append-only with no compaction or wear levelling; deleted/evicted objects do not free flash. Capacity exhaustion yields 1204.
- Store-carry-forward is minimal: exact-inventory exchange and request of every missing MIP-1 durable object. Audience filtering, hop limits (mutable local metadata), expiry-based eviction, transfer priority classes/aging, retry back-off, rate limits and the 24 h partial expiry (EMB-014) are **not** implemented.
- Dependency handling: objects with missing dependencies are stored and evaluated as inadmissible; no automatic dependency request (1202 retain-and-request) yet.
- Evaluation working set is bounded (32 resident records of <=448 bytes, 16 coverage, 16 invalidations); larger records are skipped (verdict degrades to INCOMPLETE, never to a wrong definitive value).
- Credential record limit is 1024 bytes here (spec allows 2048); inventory entries kept per session 64; store index 48 objects.
- ROTATE_KEY, optional AI (512-514), attachments (769), QR/file container, extended-text (NFC UTF-8) profile, ESP32-as-central: not implemented (all optional).
- One session per library instance; `relay_prosp_eval`, `relay_expr_syntax_ok`, `relay_verify_reduction`, `relay_node_evaluate_contract` and the store scratch buffers use function-local statics: **not reentrant / single-threaded** (the firmware serialises everything in one worker task).
- Flash-like (NOR sector-resync) recovery is verified only against a host emulation of it, not against a real flash driver.
- Specification gaps found while implementing are in `ISSUES.md` (EMB-001..EMB-019); several change bytes on the wire (EMB-001/002/005/013) and need decisions before cross-platform testing.

## ESP-IDF build/flash (untested instructions)

Requires ESP-IDF 5.x (mbedTLS 3.x API; IDF versions bundling mbedTLS 4 need backend changes). Board is unspecified; any ESP32 with >= 4 MB flash and BLE works in principle.

```
. $IDF_PATH/export.sh
cd embedded/firmware
idf.py set-target esp32
idf.py menuconfig          # optional: RELAY menu (LVGL stub off by default, demo hook on)
idf.py build
idf.py -p <PORT> flash monitor
```

`partitions.csv` adds a 256 KiB raw `relaylog` partition (subtype 0x40) at 0x190000; use `idf.py erase-flash` once if the flash contains old data (the log scanner would otherwise erase non-blank sectors on first boot). Expect on first boot: `READY: 0 stored objects ...` and a console line `relay-identity <hex COSE_Key>`.

Provisioning (needed before any peer will authenticate; format is this implementation's own, see EMB-015): have the workspace authority issue an ENROLL credential for the printed `relay-device-id`, then send one UART line
`relay-provision <hex of canonical CBOR {0:workspace_id,1:authority COSE_Key,2:credential COSE_Sign1 bstr,3:policy_epoch,4:workspace_epoch}>`; the device validates and persists, replying `relay-provision OK 0`.

## Physical test instructions (none executed)

1. Build/flash as above, provision the ESP32 and the phones with the same workspace/authority (tooling format must be agreed, EMB-015).
2. With a BLE scanner (nRF Connect or similar) confirm: advertising PDU = Flags + complete 128-bit UUID `7e1a0001-6d4b-4c52-8f21-52454c415931`; scan response = one service-data (0x21) AD with marker `52 4c`, major 1, rotating 8-byte prefix, `00 07`; GATT table has exactly the five characteristics with the properties of PROTOCOL_CONSTANTS s3; Control/TX/Status only deliver after CCCD subscription.
3. Run `core/conformance/scenarios/ios-android-esp32.md` with iOS central -> ESP32 and Android central -> ESP32 at the negotiated ATT value (also force MTU 23 -> ATT value 20). Record device/OS/firmware versions, object ids and traces in `conformance/` under the categories "physical BLE" and "cross-platform" (both currently empty).
4. Power-cycle the ESP32 mid-transfer and confirm resume from the durable offset; disconnect/reconnect in both chronological orders; fill the log to confirm 1204 and that trust/identity survive.
5. Measure on target (not done): peak heap/DRAM, `idf.py size` for the relay component, indication throughput, flash wear.

## PlatformIO build (ES3C40P target)

Target board: LCDwiki 4.0inch ESP32-S3 Display (ESP32-S3 N16R8: 16 MB flash, 8 MB OPI PSRAM; ST7796S SPI LCD, FT6336U touch). Pins per vendor page (display IO10/11/12/13/46, backlight IO45, touch I2C IO15/16, UART0 IO43/44); the SD pin map was ambiguous on the page and is unused.

```
cd embedded/firmware
pio run                  # -> .pio/build/es3c40p/{bootloader,partitions,firmware}.bin
pio run -t upload        # untested: no board connected when this was written
pio device monitor       # 115200; expect "READY:" and `relay-identity <hex>`
```

Files: `platformio.ini`, `partitions_s3.csv` (2 MiB factory + 256 KiB `relaylog` at 0x210000), `sdkconfig.defaults` (S3, 16 MB QIO flash, OPI PSRAM 80 MHz, NimBLE peripheral-only). Not yet done: console path (UART0 via USB bridge vs native USB-JTAG is unconfirmed for this board), display status screen (LVGL stub is still off), BLE advertising check with a scanner, any measurement of runtime heap. Build success is not evidence of correct BLE or flash behaviour.

## On-device UI (design.md s4.2/s9)

`main/relay_display.c` (ST7796S + FT6336U + LVGL 9.2.2 task, pins per vendor wiki, init per vendor `ST7796_Init.txt`) and `main/relay_ui.c` (Home launcher, Missions, Network, Messages, System; light tokens from design.md s3.2; midnight header; values only from `relay_status_get`). LVGL is a managed component (`main/idf_component.yml`) and draws from PSRAM-backed `malloc`. Build result 2026-11-30: RAM 158,976 B static, flash 991,921 B (47.3% of the 2 MiB app partition).

**User-reported 2026-11-30: flashed on the real ES3C40P, display works and shows all intended screens/info (no photo or log recorded; touch behaviour and orientation not separately reported).** Still unverified: MADCTL orientation (`MADCTL_PORTRAIT`), whether colours/inversion are right, touch axis mapping (`TOUCH_SWAP_XY/FLIP_X/FLIP_Y`), touch address 0x38, 40 MHz SPI, internal-RAM headroom for the 2x12.8 KB draw buffers next to NimBLE. Not implemented: dark mode, mission detail / Proof Path, evidence capture, hardware-button navigation, the contract title (the device shows the short contract id because it does not decode titles). The Messages screen is an honest "not available" state.
