import Foundation
import RelayProtocol
import RelayStore
import RelayKit
import CryptoKit

// MARK: - Row models (what the dashboard and the API show; every field is stored data, nothing synthesised)

public struct RecordRow: Identifiable, Sendable {
    public var id: Int64 { seq }
    public let seq: Int64
    public let objectID: Data, origin: Data, workspace: Data
    public let type: Int, sequence: Int64, size: Int, receivedMs: Int64
    public let via: String, remote: String, summary: String
    public let lat: Double?, lon: Double?, acc: Double?
    public var typeName: String { MessageType(rawValue: UInt16(type)).map { "\($0)" } ?? "type \(type)" }
    public var originHex: String { origin.hexString }
}

public struct MessageRow: Identifiable, Sendable {
    public var id: Int64 { seq }
    public let seq: Int64, objectID: Data, origin: Data, receivedMs: Int64, senderEpoch: Int?
    public let kind: String, text: String, lat: Double?, lon: Double?, via: String
    /// nil = addressed to everyone; otherwise the device ids it is restricted to.
    public let audience: [Data]?
    public var originHex: String { origin.hexString }
}

public struct TelemetryRow: Identifiable, Sendable {
    public var id: Int64 { seq }
    public let seq: Int64, device: Data, receivedMs: Int64, reportedMs: Int64
    public let platform: String, remote: String, raw: String
    public let lat: Double?, lon: Double?, acc: Double?, alt: Double?, fixMs: Int64?, battery: Int?
    public var deviceHex: String { device.hexString }
    public var batterySort: Int { battery ?? -1 }
    public var latSort: Double { lat ?? -999 }
}

public struct LogRow: Identifiable, Sendable {
    public var id: Int64 { seq }
    public let seq: Int64, atMs: Int64, via: String, remote: String, objectID: Data?, result: String, code: Int?, detail: String, bytes: Int
    public var codeSort: Int { code ?? 0 }
}

public struct ApiLogRow: Identifiable, Sendable {
    public var id: Int64 { seq }
    public let seq: Int64, atMs: Int64, remote: String, method: String, path: String, status: Int, device: Data?, detail: String
}

public enum TrustState: String, Sendable { case station, member, revoked, unknown }

public struct NodeRow: Identifiable, Sendable {
    public var id: String { deviceID.hexString }
    public let deviceID: Data
    public let trust: TrustState
    public let roles: UInt32
    public let platform: String
    public let lastSeenMs: Int64?, lastSource: String
    public let lat: Double?, lon: Double?, acc: Double?, fixMs: Int64?, battery: Int?
    public let records: Int, telemetryReports: Int
    public let lastMessage: String, lastMessageMs: Int64?
    // Sort keys (tables need Comparable, non-optional values; missing data sorts first/lowest).
    public var trustName: String { trust.rawValue }
    public var seenSort: Int64 { lastSeenMs ?? 0 }
    public var latSort: Double { lat ?? -999 }
    public var lonSort: Double { lon ?? -999 }
    public var accSort: Double { acc ?? -1 }
    public var batterySort: Int { battery ?? -1 }
    public var messageSort: String { lastMessage }
}

public struct MapPoint: Identifiable, Sendable {
    public enum Kind: String, Sendable { case node, helpRequest }
    public let id: String, kind: Kind, lat: Double, lon: Double, acc: Double?, label: String, atMs: Int64, source: String
}

public struct IngestResult: Sendable, Codable {
    public let objectId: String?, status: String, code: Int?, detail: String?
}

public struct StationStatus: Sendable {
    public var records = 0, nodes = 0, telemetry = 0, rejected = 0, feedHead: Int64 = 0
    public init() {}
}

// MARK: - Engine

/// Schema v2 adds `feed.audience` ('*' = everyone, else comma-separated device ids). Older rows are re-derived from the stored records.
private func migrate(_ db: Database, node: RelayNode) throws {
    let v = (try db.query("PRAGMA user_version")).first?[0].int ?? 0
    guard v < 2 else { return }
    let cols = (try db.query("PRAGMA table_info(feed)")).compactMap { $0[1].text }
    if !cols.contains("audience") { try db.exec("ALTER TABLE feed ADD COLUMN audience TEXT NOT NULL DEFAULT '*'") }
    for r in try db.query("SELECT seq, object_id FROM feed") {
        guard let seq = r[0].int, let id = r[1].blob, let rec = node.store.record(for: id),
              let obj = try? SignedObject.parse(transferRecord: rec, keyResolver: node.keyResolver), let aud = obj.envelope.audience else { continue }
        try db.exec("UPDATE feed SET audience=? WHERE seq=?", [.text(aud.map { $0.hexString }.joined(separator: ",")), .int(seq)])
    }
    try db.exec("PRAGMA user_version=2")
}

private let schemaStatements = [
    "CREATE TABLE IF NOT EXISTS feed(seq INTEGER PRIMARY KEY AUTOINCREMENT, object_id BLOB UNIQUE NOT NULL, type INT NOT NULL, origin BLOB NOT NULL, ws BLOB NOT NULL, sequence INT NOT NULL, size INT NOT NULL, received_ms INT NOT NULL, via TEXT NOT NULL, remote TEXT NOT NULL, summary TEXT NOT NULL, lat REAL, lon REAL, acc REAL)",
    "CREATE TABLE IF NOT EXISTS ingest_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INT NOT NULL, via TEXT NOT NULL, remote TEXT NOT NULL, object_id BLOB, result TEXT NOT NULL, code INT, detail TEXT NOT NULL, bytes INT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS telemetry(seq INTEGER PRIMARY KEY AUTOINCREMENT, device BLOB NOT NULL, received_ms INT NOT NULL, reported_ms INT NOT NULL, platform TEXT NOT NULL, lat REAL, lon REAL, acc REAL, alt REAL, fix_ms INT, battery INT, raw TEXT NOT NULL, remote TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS telemetry_device ON telemetry(device, seq)",
    "CREATE TABLE IF NOT EXISTS api_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INT NOT NULL, remote TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, status INT NOT NULL, device BLOB, detail TEXT NOT NULL)",
]

/// The station: a RELAY node that is also the workspace authority, plus the local research database.
/// All mutating work is serialised on one queue (RelayNode is single-writer).
public final class StationEngine: @unchecked Sendable {
    public let dir: URL
    public let node: RelayNode
    public let authority: DeviceIdentity
    public let workspaceID: Data
    let db: Database
    private let queue = DispatchQueue(label: "relay.station.engine")
    private var replay: [String: Int64] = [:]
    public var nowMs: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    /// Called (on an arbitrary thread) after any stored change so the UI can refresh.
    public var onChange: (() -> Void)?

    private init(dir: URL, node: RelayNode, authority: DeviceIdentity, workspaceID: Data, db: Database) {
        self.dir = dir; self.node = node; self.authority = authority; self.workspaceID = workspaceID; self.db = db
    }

    public static var defaultDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("RELAY Station", isDirectory: true)
    }

    /// Opens (or creates) the station in `dir`: authority key, workspace id, signed-object store, research database.
    public static func open(dir: URL) throws -> StationEngine {
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let authority = try FileIdentityStore(url: dir.appendingPathComponent("authority.key")).loadOrCreate().identity
        let wsURL = dir.appendingPathComponent("workspace.hex")
        let workspace: Data
        if let s = try? String(contentsOf: wsURL, encoding: .utf8), let d = Data(hexString: s.trimmingCharacters(in: .whitespacesAndNewlines)), d.count == 32 {
            workspace = d
        } else {
            workspace = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
            try workspace.hexString.write(to: wsURL, atomically: true, encoding: .utf8)
        }
        let store = try ObjectStore(path: dir.appendingPathComponent("relay.db").path, maxBytes: 1 << 30)
        let node = RelayNode(identity: authority, store: store)
        if !((try? node.loadWorkspace()) ?? false) {
            // An imported authority may already have issued credentials offline (relay-tool sequence.txt): never reuse those numbers.
            var seq = try store.allocateSequence(workspace: workspace, origin: authority.deviceID)
            if let f = try? String(contentsOf: dir.appendingPathComponent("sequence.floor"), encoding: .utf8), let floor = UInt64(f.trimmingCharacters(in: .whitespacesAndNewlines)) {
                while seq <= floor { seq = try store.allocateSequence(workspace: workspace, origin: authority.deviceID) }
            }
            let cred = try RelayNode.issueEnrollment(authority: authority, workspaceID: workspace, subject: authority.coseKey, roles: RelayNode.allRoles, sequence: seq)
            try node.provision(workspaceID: workspace, authorityKeys: [authority.coseKey], credentialRecord: cred.transferRecord, currentEpoch: 1)
        }
        let db = try Database(path: dir.appendingPathComponent("station.db").path)
        for ddl in schemaStatements { try db.exec(ddl) }
        try migrate(db, node: node)
        let engine = StationEngine(dir: dir, node: node, authority: authority, workspaceID: workspace, db: db)
        engine.backfillLocations()
        return engine
    }

    /// Records stored before the text-position parser existed: derive their coordinates from the stored content.
    func backfillLocations() {
        let rows = (try? db.query("SELECT seq, summary FROM feed WHERE lat IS NULL AND type=768 AND summary LIKE '%Location:%'")) ?? []
        for r in rows {
            guard let seq = r[0].int, let text = r[1].text, let p = RL1.embeddedLocation(in: text) else { continue }
            _ = try? db.exec("UPDATE feed SET lat=?, lon=? WHERE seq=?", [.double(p.lat), .double(p.lon), .int(seq)])
        }
    }

    public var stationID: Data { authority.deviceID }

    // MARK: ingest

    /// Verifies and stores signed records. Every outcome (stored, duplicate, rejected + reason) is logged.
    @discardableResult
    public func ingest(records: [Data], via: String, remote: String) -> [IngestResult] {
        let results: [IngestResult] = queue.sync {
            records.map { rec in
                let now = nowMs()
                do {
                    let outcome = try node.accept(record: rec, expectedObjectID: nil, source: .imported)
                    switch outcome {
                    case .stored(let id, let type, _, _):
                        record(id: id, type: type, rec: rec, via: via, remote: remote, now: now)
                        log(now, via, remote, id, "stored", nil, "", rec.count)
                        return IngestResult(objectId: id.hexString, status: "stored", code: nil, detail: nil)
                    case .duplicate(let id, _):
                        log(now, via, remote, id, "duplicate", nil, "", rec.count)
                        return IngestResult(objectId: id.hexString, status: "duplicate", code: nil, detail: nil)
                    }
                } catch let e as RelayError {
                    log(now, via, remote, nil, "rejected", Int(e.code.rawValue), e.detail, rec.count)
                    return IngestResult(objectId: nil, status: "rejected", code: Int(e.code.rawValue), detail: e.detail)
                } catch {
                    log(now, via, remote, nil, "rejected", nil, "\(error)", rec.count)
                    return IngestResult(objectId: nil, status: "rejected", code: nil, detail: "\(error)")
                }
            }
        }
        onChange?()
        return results
    }

    private func record(id: Data, type: UInt16, rec: Data, via: String, remote: String, now: Int64) {
        guard let obj = try? SignedObject.parse(transferRecord: rec, keyResolver: node.keyResolver) else { return }
        var summary = "", lat: Double?, lon: Double?, acc: Double?
        switch obj.type {
        case .message:
            if let body = (try? MessagePayload(payload: obj.payload))?.body {
                summary = body
                if let m = RL1.parse(body), let h = m.help { lat = h.lat; lon = h.lon; acc = h.acc }
                if lat == nil, let p = RL1.embeddedLocation(in: body) { lat = p.lat; lon = p.lon }   // position typed into the text by the phone
            }
        case .workspaceUpdate:
            if let u = try? WorkspaceUpdatePayload(payload: obj.payload) { summary = "\(u.updateType) subject \(u.subjectID.hexString.prefix(8)) roles 0x\(String(u.roles, radix: 16))" }
        default: break
        }
        _ = try? db.exec("INSERT OR IGNORE INTO feed(object_id,type,origin,ws,sequence,size,received_ms,via,remote,summary,lat,lon,acc,audience) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         [.blob(id), .int(Int64(type)), .blob(obj.origin), .blob(obj.envelope.workspaceID), .int(Int64(obj.envelope.sequence)), .int(Int64(rec.count)),
                          .int(now), .text(via), .text(remote), .text(summary), lat.map { .double($0) } ?? .null, lon.map { .double($0) } ?? .null, acc.map { .double($0) } ?? .null,
                          .text(obj.envelope.audience.map { $0.map { $0.hexString }.joined(separator: ",") } ?? "*")])
    }

    private func log(_ at: Int64, _ via: String, _ remote: String, _ id: Data?, _ result: String, _ code: Int?, _ detail: String, _ bytes: Int) {
        _ = try? db.exec("INSERT INTO ingest_log(at_ms,via,remote,object_id,result,code,detail,bytes) VALUES(?,?,?,?,?,?,?,?)",
                         [.int(at), .text(via), .text(remote), id.map { .blob($0) } ?? .null, .text(result), code.map { .int(Int64($0)) } ?? .null, .text(detail), .int(Int64(bytes))])
    }

    func apiLog(remote: String, method: String, path: String, status: Int, device: Data?, detail: String) {
        _ = try? db.exec("INSERT INTO api_log(at_ms,remote,method,path,status,device,detail) VALUES(?,?,?,?,?,?,?)",
                         [.int(nowMs()), .text(remote), .text(method), .text(path), .int(Int64(status)), device.map { .blob($0) } ?? .null, .text(detail)])
        onChange?()
    }

    // MARK: telemetry

    public enum TelemetryError: Error { case invalid(String) }

    /// Stores an authenticated device report. Location is stored only when present and in range; nothing is inferred.
    public func ingestTelemetry(device: Data, json: Data, remote: String) throws {
        guard json.count <= 16 * 1024, let o = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else { throw TelemetryError.invalid("body must be a JSON object <= 16 KiB") }
        guard let ts = (o["ts"] as? NSNumber)?.int64Value, ts > 0 else { throw TelemetryError.invalid("ts (unix ms) required") }
        let now = nowMs()
        guard abs(ts - now) < 24 * 3600 * 1000 else { throw TelemetryError.invalid("ts is more than 24 h from station time") }
        var lat: Double?, lon: Double?, acc: Double?, alt: Double?, fix: Int64?
        if let loc = o["location"] as? [String: Any] {
            guard let la = (loc["lat"] as? NSNumber)?.doubleValue, let lo = (loc["lon"] as? NSNumber)?.doubleValue, abs(la) <= 90, abs(lo) <= 180 else { throw TelemetryError.invalid("location.lat/lon out of range") }
            lat = la; lon = lo; acc = (loc["accuracy"] as? NSNumber)?.doubleValue; alt = (loc["altitude"] as? NSNumber)?.doubleValue; fix = (loc["fixTs"] as? NSNumber)?.int64Value
        } else if o["location"] != nil, !(o["location"] is NSNull) { throw TelemetryError.invalid("location must be an object or null") }
        var battery: Int?
        if let b = (o["battery"] as? NSNumber)?.intValue { guard (0...100).contains(b) else { throw TelemetryError.invalid("battery 0...100") }; battery = b }
        let platform = String((o["platform"] as? String ?? "unknown").prefix(32))
        let raw = String(data: json, encoding: .utf8) ?? ""
        try queue.sync {
            try db.exec("INSERT INTO telemetry(device,received_ms,reported_ms,platform,lat,lon,acc,alt,fix_ms,battery,raw,remote) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        [.blob(device), .int(now), .int(ts), .text(platform), lat.map { .double($0) } ?? .null, lon.map { .double($0) } ?? .null, acc.map { .double($0) } ?? .null,
                         alt.map { .double($0) } ?? .null, fix.map { .int($0) } ?? .null, battery.map { .int(Int64($0)) } ?? .null, .text(raw), .text(remote)])
        }
        onChange?()
    }

    // MARK: authority actions

    /// Imports the authority-signed ENROLL inside provisioning blobs (`*.blob.hex`, as made by relay-tool) so devices enrolled
    /// earlier are known to the station and can authenticate. Blobs for another workspace are skipped. Returns (imported, skipped).
    @discardableResult
    public func importEnrollments(blobHexes: [String]) -> (imported: Int, skipped: Int) {
        var ok = 0, skipped = 0
        for h in blobHexes {
            guard let d = Data(hexString: h.trimmingCharacters(in: .whitespacesAndNewlines)), let blob = try? ProvisioningBlob(encoded: d), blob.workspaceID == workspaceID,
                  let cose = try? COSE.parse(blob.credentialCOSE) else { skipped += 1; continue }
            let record = SignedObject.record(objectID: Hash.sha256(cose.payload), cose: cose.encoded)
            let r = ingest(records: [record], via: "import", remote: "provisioning blob")[0]
            if r.status == "rejected" { skipped += 1 } else { ok += 1 }
        }
        return (ok, skipped)
    }

    /// Reads every `*.blob.hex` in `folder`.
    @discardableResult
    public func importEnrollments(fromFolder folder: URL) -> (imported: Int, skipped: Int) {
        let files = ((try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []).filter { $0.lastPathComponent.hasSuffix(".blob.hex") }
        return importEnrollments(blobHexes: files.compactMap { try? String(contentsOf: $0, encoding: .utf8) })
    }

    /// Issues an authority-signed ENROLL for `coseKeyHex`, stores it, and returns the provisioning blob (hex) for the device.
    public func enroll(coseKeyHex: String, roles: UInt32 = RelayNode.allRoles) throws -> String {
        guard let kd = Data(hexString: coseKeyHex.trimmingCharacters(in: .whitespacesAndNewlines)), let key = try? COSEKey(cbor: try CBORDecoder.decode(kd)) else {
            throw RelayError(.invalidObject, "not a COSE_Key")
        }
        return try queue.sync {
            let seq = try node.store.allocateSequence(workspace: workspaceID, origin: authority.deviceID)
            let cred = try RelayNode.issueEnrollment(authority: authority, workspaceID: workspaceID, subject: key, roles: roles, sequence: seq)
            let outcome = try node.accept(record: cred.transferRecord, expectedObjectID: nil, source: .imported)
            if case .stored(let id, let type, _, _) = outcome { record(id: id, type: type, rec: cred.transferRecord, via: "local", remote: "station", now: nowMs()) }
            let blob = try ProvisioningBlob.make(workspaceID: workspaceID, authority: authority.coseKey, credential: cred, workspaceEpoch: node.trust?.currentEpoch ?? 1)
            onChange?()
            return blob.encoded.hexString
        }
    }

    // MARK: sending from the station

    public enum SendError: Error, CustomStringConvertible {
        case empty, tooLong, recipientNeeded
        public var description: String { switch self { case .empty: return "Write a message first."; case .tooLong: return "Message is longer than 800 characters."; case .recipientNeeded: return "Choose a device for a direct message." } }
    }

    /// Plain ASCII only (the protocol's message body); anything else becomes '?', exactly like the phone app.
    public static func asciiBody(_ text: String) -> String {
        String(text.unicodeScalars.map { ($0.value >= 0x20 && $0.value <= 0x7e) || $0.value == 0x0a ? Character($0) : "?" })
    }

    /// Signs and stores a message as the workspace authority (official: the authority holds the approver role) and queues it for devices.
    /// `.direct` is restricted to `recipient`; alerts and broadcasts go to everyone. Devices receive it on their next sync with the station;
    /// this does NOT claim delivery. Returns the object id.
    @discardableResult
    public func send(kind: RL1.Kind, text: String, recipient: Data? = nil) throws -> Data {
        let clean = Self.asciiBody(text).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { throw SendError.empty }
        guard clean.count <= 800 else { throw SendError.tooLong }
        if kind == .direct && recipient == nil { throw SendError.recipientNeeded }
        let body = "RL1|\(kind.rawValue)|\(Int(nowMs() / 1000))|\(clean)"
        let obj = try queue.sync { () -> SignedObject in
            let o = try node.createMessage(body, audience: kind == .direct ? recipient.map { [$0] } : nil)
            record(id: o.objectID, type: MessageType.message.rawValue, rec: o.transferRecord, via: "local", remote: "station", now: nowMs())
            log(nowMs(), "local", "station", o.objectID, "stored", nil, "sent \(kind)", o.transferRecord.count)
            return o
        }
        onChange?()
        return obj.objectID
    }

    /// Authority-signed REVOKE at the next policy epoch. The device is rejected by the station from the next request on.
    public func revoke(deviceHex: String) throws {
        guard let id = Data(hexString: deviceHex.trimmingCharacters(in: .whitespacesAndNewlines)), id.count == 32 else { throw RelayError(.invalidObject, "device id must be 64 hex chars") }
        guard id != authority.deviceID else { throw RelayError(.unauthorizedSource, "the station authority cannot revoke itself") }
        try queue.sync {
            let seq = try node.store.allocateSequence(workspace: workspaceID, origin: authority.deviceID)
            let payload = WorkspaceUpdatePayload(type: .revoke, policyEpoch: (node.trust?.policyEpoch ?? 1) + 1, subjectID: id, roles: 0,
                                                 validFrom: Epoch(kind: .workspaceEpoch, value: 0), validUntil: nil, replacementKey: nil)
            let obj = try SignedObject.create(Envelope(type: .workspaceUpdate, workspaceID: workspaceID, origin: authority.deviceID, sequence: seq, payload: payload.cbor), identity: authority)
            if case .stored(let oid, let type, _, _) = try node.accept(record: obj.transferRecord, expectedObjectID: nil, source: .imported) {
                record(id: oid, type: type, rec: obj.transferRecord, via: "local", remote: "station", now: nowMs())
            }
        }
        onChange?()
    }

    // MARK: request authentication (see API.md)

    public static func authMessage(method: String, target: String, ts: Int64, body: Data) -> Data {
        Data("RELAY-STATION-v1\n\(method)\n\(target)\n\(ts)\n\(Data(SHA256.hash(data: body)).hexString)".utf8)
    }

    public enum AuthFailure: Error { case missing, malformed, stale, unknownDevice, notAuthorised, badSignature, replayed }

    /// Header: `X-Relay-Auth: <deviceId hex>.<unix seconds>.<ES256 raw signature hex>` over SHA-256(authMessage). Returns the device id.
    func authenticate(method: String, target: String, header: String?, body: Data) throws -> Data {
        guard let header else { throw AuthFailure.missing }
        let p = header.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard p.count == 3, let dev = Data(hexString: p[0]), dev.count == 32, let ts = Int64(p[1]), let sig = Data(hexString: p[2]), sig.count == 64 else { throw AuthFailure.malformed }
        guard abs(ts * 1000 - nowMs()) <= 300_000 else { throw AuthFailure.stale }
        guard let key = node.keyResolver(dev) else { throw AuthFailure.unknownDevice }
        guard let t = node.trust, t.isAuthority(dev) || (t.isActive(dev) && t.hasRole(dev, Roles.transport | Roles.verify)) else { throw AuthFailure.notAuthorised }
        let digest = Hash.sha256(Self.authMessage(method: method, target: target, ts: ts, body: body))
        do { try ES256.verifyDigest(digest, signature: sig, key: key) } catch { throw AuthFailure.badSignature }
        let tag = p[0] + p[1] + p[2].prefix(16)
        try queue.sync {
            let cutoff = nowMs() - 600_000
            replay = replay.filter { $0.value > cutoff }
            if replay[tag] != nil { throw AuthFailure.replayed }
            replay[tag] = nowMs()
        }
        return dev
    }
}
