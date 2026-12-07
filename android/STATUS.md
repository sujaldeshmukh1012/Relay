# Android 0.3.0 design v3 implementation status

Core target: frozen v1.0.1, upstream `757ee2b48a246c8e3bfb11ee426cd2e132839fac`. Design: supplied v3.0. Core remains read-only. This build has implemented the protocol paths below; physical interoperability and release qualification remain open.

| Category | Executed evidence |
|---|---|
| Debug APK build | Passed; debug signature verified separately in handoff |
| JVM tests | 21 tests: eight legacy/encoding regression tests, five conformance tests, six exchange/recovery tests, contrast and trusted-workspace isolation |
| General operator semantics | All 45 frozen cases through the general evaluator; all 16 operators represented |
| Cryptography/canonical bytes | Frozen COSE_Key/device ID, object ID, COSE bytes, tagged receive, Sig_structure, low-S verification and once-hashed authentication |
| Negative validation | Noncanonical/duplicate/unsupported CBOR, malformed keys, high-S and tampering, limits, frame CRC/hash, overlap mismatch, wrong workspace, durable sequence equivocation, unknown-key forgery recovery |
| PROSP byte vectors | All staged residuals, reductions and capsules recomputed; merge_m1 accepted; inconsistent merge_m2 deliberately rejected (ANDROID-001) |
| Simulated attribute transport | 20-byte ATT segmentation; two-way challenge authentication; lost data segment/retransmission; sequential sender–relay–destination exchange; relay reopen; restricted message display; durable/destination ACK separation; active-session inventory refresh |
| Android emulator tests | Six tests: responsive 200%/tablet layout; installed TalkBack focus; complete native exercise; Keystore prehashed signing/non-exportability; SQLite precommit rollback/journal reopen; Android-identity mutual authentication and verified destination receipt |
| Android lint | Passed with non-blocking warnings; see included report |
| Physical Android–ESP32–iOS BLE | Not run: no physical phone or ESP32 serial device attached in this environment |
| Hardware power-cut fault injection | Not run; database-close/reopen and injected transaction failures are narrower tests |
| Independent security/privacy review | Not performed |

The simulated test reopens the relay's durable repository between encounters. The Android-specific tests use actual Android Keystore/SQLite APIs in an API 34 emulator; they do not emulate a physical BLE radio. There are no measured radio throughput, physical interoperability or production-security claims.

Known protocol issues are recorded in `PROTOCOL_ISSUES.md` and the repository root `ISSUES.md`. A blanket all-vectors/MIP-1-qualified claim is inappropriate until they are resolved and physical gates pass.

UI review includes real Compose captures of empty and populated Home, Missions, mission proof, evidence capture, Network, message drafts, Settings, light/dark mode, restoration and a narrow large-text layout. The new enrollment/capsule controls are native routes. Large-text navigation now uses a destination caption and accessible labeled icons. Physical accessibility review remains necessary. Test data is isolated from the delivered APK.

Privacy and lifecycle: no cloud dependency, INTERNET permission, analytics, imported private keys or simulated peers. Android backup and device transfer of the signed store are disabled. Foreground central operation is implemented; OS background execution is not guaranteed. The app retains the old prototype store separately and requires re-enrollment with its protocol-capable identity.

The 0.3 design pass adds requirement/receipt/peer details, independent infrastructure health, privacy/storage pages, trusted workspace selection, explicit observation time, inline validation, string resources, lifecycle feedback and screen-refresh fixes. See DESIGN_REVIEW.md and DEVICE_VALIDATION.md for exact scope and unexecuted hardware gates. The user confirmed that physical devices are unavailable.
