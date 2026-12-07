import Foundation
import RelayProtocol

/// HTTP API v1. See station/API.md. Every route except /healthz and /v1/info requires `X-Relay-Auth`.
public final class StationAPI: @unchecked Sendable {
    public let engine: StationEngine
    public init(engine: StationEngine) { self.engine = engine }

    public func handle(_ req: HTTPRequest) -> HTTPResponse {
        func done(_ status: Int, _ obj: Any, device: Data? = nil, detail: String = "") -> HTTPResponse {
            engine.apiLog(remote: req.remote, method: req.method, path: req.path, status: status, device: device, detail: detail)
            return .json(status, obj)
        }
        if req.method == "GET", req.path == "/healthz" { return .json(200, ["ok": true]) }
        if req.method == "GET", req.path == "/v1/info" {
            return .json(200, ["station": "relay-station", "apiVersion": 1, "workspaceId": engine.workspaceID.hexString, "stationId": engine.stationID.hexString,
                               "stationKey": engine.authority.coseKey.encoded.hexString, "time": engine.nowMs(), "feedHead": engine.status().feedHead])
        }
        let dev: Data
        do { dev = try engine.authenticate(method: req.method, target: req.target, header: req.headers["x-relay-auth"], body: req.body) }
        catch let e as StationEngine.AuthFailure {
            let (code, msg): (Int, String) = { switch e { case .notAuthorised, .unknownDevice: return (403, "\(e)"); default: return (401, "\(e)") } }()
            return done(code, ["error": msg], detail: "auth \(e)")
        } catch { return done(401, ["error": "auth"]) }

        switch (req.method, req.path) {
        case ("POST", "/v1/records"):
            guard let o = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any], let hexes = o["records"] as? [String], hexes.count <= 64 else {
                return done(400, ["error": "body must be {\"records\":[hex,...]} with at most 64 records"], device: dev)
            }
            let recs = hexes.map { Data(hexString: $0) }
            guard !recs.contains(where: { $0 == nil }) else { return done(400, ["error": "records must be hex"], device: dev) }
            let results = engine.ingest(records: recs.compactMap { $0 }, via: "http", remote: req.remote)
            let json = results.map { r -> [String: Any] in var d: [String: Any] = ["status": r.status]; if let i = r.objectId { d["objectId"] = i }; if let c = r.code { d["code"] = c }; if let t = r.detail { d["detail"] = t }; return d }
            return done(200, ["results": json], device: dev, detail: "\(results.count) record(s)")
        case ("GET", "/v1/records"):
            let after = Int64(req.query["after"] ?? "0") ?? 0
            let limit = min(max(Int(req.query["limit"] ?? "100") ?? 100, 1), 200)
            let f = engine.feed(after: after, limit: limit, for: dev)
            return done(200, ["records": f.items.map { ["seq": $0.seq, "objectId": $0.objectID.hexString, "record": $0.record.hexString] as [String: Any] },
                              "next": f.items.last?.seq ?? after, "more": f.more], device: dev, detail: "after \(after)")
        case ("POST", "/v1/telemetry"):
            do { try engine.ingestTelemetry(device: dev, json: req.body, remote: req.remote); return done(200, ["status": "stored"], device: dev) }
            catch StationEngine.TelemetryError.invalid(let why) { return done(400, ["error": why], device: dev, detail: why) }
            catch { return done(500, ["error": "storage"], device: dev) }
        default:
            return done(404, ["error": "not found"], device: dev)
        }
    }
}

/// Reference client-side signing (what iOS/Android/anything must implement; see API.md).
public enum StationClientAuth {
    public static func header(identity: DeviceIdentity, method: String, target: String, body: Data, nowSeconds: Int64 = Int64(Date().timeIntervalSince1970)) throws -> String {
        let digest = Hash.sha256(StationEngine.authMessage(method: method, target: target, ts: nowSeconds, body: body))
        let sig = try identity.signDigest(digest)
        return "\(identity.deviceID.hexString).\(nowSeconds).\(sig.hexString)"
    }
}
