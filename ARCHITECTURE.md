# RELAY three-tier architecture

RELAY is evolving into three cooperating products over one signed-record protocol. None of the tiers is allowed to impersonate another or turn an observation into a stronger claim than its evidence supports.

## Tiers

### RELAY Mobile

iOS and Android are civilian/field interfaces and BLE centrals. They retain nearby-network visualization, automatic synchronization, roles, broadcasts, help requests, consented location, site checks, manual field reports, cryptographic verification, and local persistence. They add assignment/acknowledgement status plus voice reassembly/playback. They must operate without Firestore or RELAY Command.

### RELAY Beacon

The ESP32-S3 is a low-power emergency communication terminal and BLE peripheral. Its primary interface is a stable minimal home screen for verified alerts, hold-to-send SOS/help/text/voice, pending/handoff state, sleep, and details. It stores and forwards signed records and continues operating without a phone, Internet, or dashboard. It is not an administrative console.

### RELAY Station

The macOS app in `station/` is the operational hub and research dashboard. It is itself a RELAY node and the workspace authority (it can enroll and revoke devices; it can adopt an existing relay-tool authority). It stores every signed object it accepts, an ingest log of every accepted and rejected submission, authenticated device reports and an API access log, all in local SQLite under Application Support. One window shows the map of reported positions, all known nodes, raw records, telemetry and logs with an inspector for every row, and CSV export. It serves a small HTTP API (`station/API.md`), reachable on this Mac, on the LAN, and through a Cloudflare quick tunnel that the app starts by default. It is never required for the offline BLE mesh; without it phones and beacons keep working and later upload what they hold.

## Trust and data flow

```text
 Mobile <---- authenticated BLE / signed objects ----> Beacon
   |                                                   |
   +---- Wi-Fi / Internet ---- HTTP API (signed) ------+
                              |
                        RELAY Station (macOS)
```

The station stores signed bytes plus its own receive metadata (time, link, remote address). A successful upload proves only that the station verified and stored the record. A BLE relay acknowledgement proves only that another device durably stored the object. Destination delivery and responder acknowledgement require their own signed receipts.

Every ingress path uses the same acceptance sequence:

1. Bound size and decode canonical bytes.
2. Recompute and compare the object ID.
3. Verify COSE/ES256 signature and workspace credential.
4. Enforce revocation epoch, role, sequence/replay, message schema, audience, dependency, and expiry rules.
5. Commit transactionally before producing a receipt.
6. Project the accepted record into UI state. Never show or forward unverified records.

## Links (dynamic transport)

BLE, local Wi-Fi, and the Internet are interchangeable **links** under one rule: only signed objects move, and the receiver verifies every object regardless of path. A link reports capabilities (kind, bandwidth class, direct vs gateway, metered, max record size); it never confers trust.

`ios/RelayCore/Sources/RelayLinks` holds the model and policy:

- `Link` / `LinkCapabilities`: what a transport can do right now.
- `Outbox` + `LinkPolicy`: urgent records (alerts, help) go on every usable link at once; normal records use the single best link (unmetered, fastest) until one stores it; bulk records (voice, history) wait for a fast unmetered link. A record is never re-sent on a link that already stored it and stops once settled by a verified receipt. Enqueue is idempotent by object ID.
- `carriedBy`: which links reported the record stored. This is observed provenance, not a delivery guarantee and not a trust input.

A node that can reach the station acts as a **gateway**: it uploads its outbox, pulls the feed, and lets the local mesh carry pulled records onward. RELAY Lite does this today over the station HTTP API. Status of real adapters: model, policy, and simulated flapping-link tests exist; BLE and the station HTTP client are not yet wrapped (RELAY Lite's `StationLink` talks to the station directly); Wi-Fi sockets are not started. None of these are yet wrapped as `Link`s (see TODO N12.3/N12.4). Phone-to-phone BLE hops still require an iOS peripheral role or Wi-Fi.

## Delivery lifecycle

The normal monotonic lifecycle is:

```text
queued -> relay_stored -> destination_delivered -> responder_acknowledged
```

`rejected` and `expired` are terminal side states. UI wording must not collapse these stages into a generic “sent” or “delivered.” Assignment is a separate signed operational record and does not imply acknowledgement.

## Failure behavior

| Failure | Required behavior |
|---|---|
| Station unreachable | Local creation, BLE exchange, verification, and queued outbox continue; uploads resume when it is reachable. |
| Station app closed | Mobile/beacon operations continue; administrative changes wait. |
| Internet returns | Idempotent bounded synchronization resumes with backoff and durable cursors. |
| Malicious cloud document | Reject before local operational projection; retain privacy-bounded diagnostics. |
| Clock unavailable | Preserve signed data, expose time uncertainty, use workspace epochs where specified. |
| Storage constrained | Protect identity/trust/unacknowledged emergencies; warn, compact, and evict only allowed classes. |
| Partial voice transfer | Persist verified prefix/chunks, resume, and never play until complete integrity verification. |

## Repository map

The frozen core and stable platform code remain in place during the migration:

- `core/`: protocol specification, registries, vectors, and design constraints.
- `ios/`: Swift core and retained mobile applications.
- `android/`: Kotlin implementation target.
- `embedded/`: C core, ESP32 firmware, and host fault/conformance tests.
- `station/`: RELAY Station macOS app, Swift engine, HTTP API contract and tests.
- `dashboard/`, `shared/`: earlier browser prototype and TypeScript verifier (paused).
- `conformance/`: real run records, separated by category.

Wire-format changes require registry/spec decisions and cross-language golden vectors before platform rollout. The detailed dependency-ordered execution plan and acceptance gates are in `TODO.md`.
