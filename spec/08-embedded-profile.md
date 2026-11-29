# RELAY Embedded Mandatory Verification Profile (EMVP)

## 1. Minimum capability

An EMVP device is a Verification Participant suitable for ESP32-class hardware. It MUST independently parse, store, transfer, and evaluate the mandatory bounded expressions; it is not merely a display or proxy.

| Resource | Mandatory minimum / maximum accepted |
|---|---:|
| Signed durable object record | accept through 4096 bytes |
| Fabric fragment payload | accept at least 64 bytes |
| Evidence atom target | 128–512 bytes (design target) |
| Proof capsule target | 1–4096 bytes (design target) |
| Contract obligations | at least 32 |
| Expression nodes | at least 128 |
| Expression depth | at least 16 |
| Dependencies per object | at least 64 |
| Concurrent inbound transfers | at least 1 |
| Inventory page entries | at least 32 |
| Incremental protocol RAM | target <64 KiB, not a conformance claim |
| Protocol binary | target <256 KiB excluding OS/network/UI, not a conformance claim |

Limits are advertised. Senders MUST adapt or decompose; receivers reject excess before allocation with the appropriate error.

## 2. Mandatory functions

P-256 ES256 verification/signing, SHA-256, HMAC-SHA-256, deterministic CBOR, BLE peripheral, persistent identity/workspaces, transactional object acceptance, dedupe, partial-transfer recovery, all mandatory PROSP operators, invalidation, merge-by-evidence, and capability manifests. `.relay` import/export is required only when claiming the optional container profile.

AI, camera, GPS, Internet, microphone, touchscreen, wall-clock accuracy, and continuous power are optional.

## 3. Memory and parsing

Parsing MUST be incremental or performed into fixed/strictly bounded buffers. No remote length may directly control allocation. Implementations SHOULD hash and store fragments as streams, use an explicit evaluation stack, index only active dependencies in RAM, and keep canonical bytes in chunked flash.

## 4. Storage and power loss

Identity and trust records require redundant or transactional storage. Objects use data write → checksum → index journal → commit marker. Startup discards uncommitted tail records, repairs indexes from committed records, and never emits an ACK during recovery. Flash wear and queue exhaustion are health signals.

## 5. Time

Without a trustworthy wall clock, the device advertises time confidence `UNTRUSTED`. It MAY use signed workspace/source epochs for compatible freshness rules. It MUST return INCOMPLETE/STALE where required freshness cannot be proven.

## 6. Degradation

Storage constrained stops new nonessential inbound transfers while preserving trust and active proof dependencies. Unsupported operators preserve/forward safe bounded objects but yield UNSUPPORTED. Missing sensor/AI capabilities generate witness requests or manual fallback; they never synthesize evidence.
