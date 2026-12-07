# RELAY Station HTTP API v1

Plain HTTP + JSON so any platform (iOS, Android, ESP32 gateway, scripts) can use it. The station listens on port 8787 (or a free port if taken) on all interfaces, and the app opens a Cloudflare quick tunnel to it on launch. The tunnel URL changes every launch; see the app's **Connect** window.

The station is a transport and archive. It verifies every record before storing or serving it; clients must verify what they download exactly as they would over Bluetooth. There is no confidentiality beyond TLS on the tunnel: records are signed, not encrypted.

## Authentication

Every endpoint except `GET /healthz` and `GET /v1/info` requires:

```
X-Relay-Auth: <deviceId hex 64>.<unix seconds>.<signature hex 128>
```

- `deviceId` = SHA-256 of the device's canonical COSE_Key (its RELAY device id). The device must be enrolled in the station's workspace with TRANSPORT and VERIFY roles, not revoked (or be the station authority).
- `signature` = ES256 (P-256, raw `r||s`, **low-S**) over the **digest** `SHA-256(message)`, i.e. the same prehashed-digest primitive RELAY already uses for authentication signatures. `message` (UTF-8):

```
RELAY-STATION-v1\n<METHOD>\n<target>\n<unix seconds>\n<lowercase hex of SHA-256(body)>
```

  `target` is the request path including the query string exactly as sent (e.g. `/v1/records?after=12&limit=100`). `body` is the raw request body (empty for GET: hash of the empty string).
- The timestamp must be within +-300 s of the station clock. An identical header is rejected if replayed within 10 minutes. The signature covers method, path, query and body.
- Reference implementation: `StationClientAuth.header(...)` in `Sources/StationCore/API.swift`; iOS: `StationLink.swift`.

Failures: `401` malformed/stale/replayed/bad signature, `403` unknown device, not enrolled, revoked or missing roles.

## Endpoints

### `GET /healthz` -> `{"ok":true}`

### `GET /v1/info` (public)

```json
{"station":"relay-station","apiVersion":1,"workspaceId":"<64 hex>","stationId":"<64 hex>","stationKey":"<COSE_Key hex>","time":1765000000000,"feedHead":42}
```

`workspaceId` must equal the client's workspace; `feedHead` is the highest feed sequence (a client cursor above it means the station was reset).

### `POST /v1/records`

Body: `{"records":["<transfer record hex>", ...]}` (at most 64). A transfer record is the CBOR `{0: object_id, 1: bstr(COSE_Sign1)}` exactly as exchanged over BLE.

```json
{"results":[{"status":"stored","objectId":"<hex>"},{"status":"duplicate","objectId":"<hex>"},{"status":"rejected","code":1105,"detail":"..."}]}
```

`code` is the RELAY error code (PROTOCOL_CONSTANTS). Upload team updates (type 770: ENROLL etc.) before messages so the station knows the sender's key. Idempotent by object id. Every outcome is written to the station's ingest log.

### `GET /v1/records?after=<seq>&limit=<1..200>`

```json
{"records":[{"seq":13,"objectId":"<hex>","record":"<transfer record hex>"}],"next":13,"more":false}
```

Records in the order the station accepted them. Pass `next` as the next `after`. **Audience filtering:** a device receives broadcasts, records addressed to it and its own records; devices holding the authority or contract-approver role receive everything. Other members' help requests and direct messages are never returned to them.

Devices with no phone (the ESP32 beacon over Wi-Fi) use exactly the same endpoints; the beacon takes its clock from `/v1/info` `time`, so the Station clock is the reference.

### `POST /v1/telemetry`

Body (JSON object, at most 16 KiB; the device id comes from the auth header):

```json
{"v":1,"ts":1765000000000,"platform":"ios","app":"RELAY Lite","battery":81,
 "location":{"lat":37.7749,"lon":-122.4194,"accuracy":9.5,"altitude":12.0,"fixTs":1764999998000}}
```

- `ts` unix ms (required, within 24 h of station time). `location` is an object or `null`/absent; **omit it unless the user has consented and the device has a real fix**. `lat`/`lon` out of range are rejected. `battery` 0..100.
- Stored verbatim (raw JSON is kept) plus parsed columns. Positions are never carried between nodes: a node without a fix has no position on the map.

## Stored data (local, `~/Library/Application Support/RELAY Station/`)

| file | content |
|---|---|
| `relay.db` | signed objects (RELAY ObjectStore) |
| `station.db` | `feed` (accepted records with receive time, link, remote), `ingest_log`, `telemetry`, `api_log` |
| `authority.key` | workspace authority private key (0600). Back it up; losing it loses the ability to enroll/revoke |
| `workspace.hex` | workspace id |

The app exports records, telemetry and the ingest log as CSV.

## Errors

Always `{"error":"..."}` with a 4xx/5xx status. Bodies over 4 MiB are refused (`413`).
