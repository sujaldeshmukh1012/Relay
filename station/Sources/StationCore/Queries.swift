import Foundation
import RelayProtocol
import RelayKit

extension StationEngine {
    private func opt(_ v: DBValue) -> Double? { v.double }

    public func status() -> StationStatus {
        var s = StationStatus()
        s.records = Int((try? db.query("SELECT COUNT(*) FROM feed"))?.first?[0].int ?? 0)
        s.telemetry = Int((try? db.query("SELECT COUNT(*) FROM telemetry"))?.first?[0].int ?? 0)
        s.rejected = Int((try? db.query("SELECT COUNT(*) FROM ingest_log WHERE result='rejected'"))?.first?[0].int ?? 0)
        s.feedHead = (try? db.query("SELECT COALESCE(MAX(seq),0) FROM feed"))?.first?[0].int ?? 0
        s.nodes = nodes().count
        return s
    }

    public func records(limit: Int = 1000) -> [RecordRow] {
        let rows = (try? db.query("SELECT seq,object_id,origin,ws,type,sequence,size,received_ms,via,remote,summary,lat,lon,acc FROM feed ORDER BY seq DESC LIMIT ?", [.int(Int64(limit))])) ?? []
        return rows.compactMap { r in
            guard let seq = r[0].int, let oid = r[1].blob, let origin = r[2].blob, let ws = r[3].blob else { return nil }
            return RecordRow(seq: seq, objectID: oid, origin: origin, workspace: ws, type: Int(r[4].int ?? 0), sequence: r[5].int ?? 0, size: Int(r[6].int ?? 0), receivedMs: r[7].int ?? 0,
                             via: r[8].text ?? "", remote: r[9].text ?? "", summary: r[10].text ?? "", lat: opt(r[11]), lon: opt(r[12]), acc: opt(r[13]))
        }
    }

    /// Signed messages (type 768) newest first, optionally only those sent by `device`.
    public func messages(limit: Int = 500, from device: Data? = nil) -> [MessageRow] {
        let rows = (try? db.query("SELECT seq,object_id,origin,received_ms,summary,lat,lon,via,audience FROM feed WHERE type=768 \(device == nil ? "" : "AND origin=?") ORDER BY seq DESC LIMIT ?",
                                  (device.map { [DBValue.blob($0)] } ?? []) + [.int(Int64(limit))])) ?? []
        return rows.compactMap { r in
            guard let seq = r[0].int, let oid = r[1].blob, let origin = r[2].blob else { return nil }
            let body = r[4].text ?? ""
            let m = RL1.parse(body)
            let kind: String = { switch m?.kind { case .alert?: return "alert"; case .broadcast?: return "broadcast"; case .direct?: return "direct"; case .help?: return "help"; case nil: return "text" } }()
            let aud = (r[8].text ?? "*") == "*" ? nil : (r[8].text ?? "").split(separator: ",").compactMap { Data(hexString: String($0)) }
            return MessageRow(seq: seq, objectID: oid, origin: origin, receivedMs: r[3].int ?? 0, senderEpoch: m?.epoch, kind: kind, text: m?.text ?? body,
                              lat: r[5].double, lon: r[6].double, via: r[7].text ?? "", audience: aud)
        }
    }

    public func rawRecord(objectID: Data) -> Data? { node.store.record(for: objectID) }

    public func telemetry(limit: Int = 1000, device: Data? = nil) -> [TelemetryRow] {
        let rows = (try? db.query("SELECT seq,device,received_ms,reported_ms,platform,remote,raw,lat,lon,acc,alt,fix_ms,battery FROM telemetry \(device == nil ? "" : "WHERE device=?") ORDER BY seq DESC LIMIT ?",
                                  (device.map { [DBValue.blob($0)] } ?? []) + [.int(Int64(limit))])) ?? []
        return rows.compactMap { r in
            guard let seq = r[0].int, let dev = r[1].blob else { return nil }
            return TelemetryRow(seq: seq, device: dev, receivedMs: r[2].int ?? 0, reportedMs: r[3].int ?? 0, platform: r[4].text ?? "", remote: r[5].text ?? "", raw: r[6].text ?? "",
                                lat: opt(r[7]), lon: opt(r[8]), acc: opt(r[9]), alt: opt(r[10]), fixMs: r[11].int, battery: r[12].int.map(Int.init))
        }
    }

    public func ingestLog(limit: Int = 1000) -> [LogRow] {
        ((try? db.query("SELECT seq,at_ms,via,remote,object_id,result,code,detail,bytes FROM ingest_log ORDER BY seq DESC LIMIT ?", [.int(Int64(limit))])) ?? []).compactMap { r in
            guard let seq = r[0].int else { return nil }
            return LogRow(seq: seq, atMs: r[1].int ?? 0, via: r[2].text ?? "", remote: r[3].text ?? "", objectID: r[4].blob, result: r[5].text ?? "", code: r[6].int.map(Int.init), detail: r[7].text ?? "", bytes: Int(r[8].int ?? 0))
        }
    }

    public func apiLog(limit: Int = 1000) -> [ApiLogRow] {
        ((try? db.query("SELECT seq,at_ms,remote,method,path,status,device,detail FROM api_log ORDER BY seq DESC LIMIT ?", [.int(Int64(limit))])) ?? []).compactMap { r in
            guard let seq = r[0].int else { return nil }
            return ApiLogRow(seq: seq, atMs: r[1].int ?? 0, remote: r[2].text ?? "", method: r[3].text ?? "", path: r[4].text ?? "", status: Int(r[5].int ?? 0), device: r[6].blob, detail: r[7].text ?? "")
        }
    }

    /// Every device the station knows about: trust members, record origins, telemetry senders. Location is the latest authenticated
    /// telemetry fix, or nil. No position is ever carried over from another node.
    public func nodes() -> [NodeRow] {
        var ids = Set<Data>()
        let trust = node.trust
        ids.insert(authority.deviceID)
        trust?.members.keys.forEach { ids.insert($0) }
        trust?.revoked.forEach { ids.insert($0) }
        let latest = (try? db.query("SELECT device,received_ms,platform,lat,lon,acc,fix_ms,battery FROM telemetry WHERE seq IN (SELECT MAX(seq) FROM telemetry GROUP BY device)")) ?? []
        let tcount = Dictionary(uniqueKeysWithValues: ((try? db.query("SELECT device,COUNT(*) FROM telemetry GROUP BY device")) ?? []).compactMap { r in r[0].blob.map { ($0, Int(r[1].int ?? 0)) } })
        let rec = ((try? db.query("SELECT origin,COUNT(*),MAX(received_ms) FROM feed GROUP BY origin")) ?? []).compactMap { r in r[0].blob.map { ($0, (Int(r[1].int ?? 0), r[2].int ?? 0)) } }
        let recMap = Dictionary(uniqueKeysWithValues: rec)
        let lastVia = Dictionary(uniqueKeysWithValues: ((try? db.query("SELECT origin,via FROM feed WHERE seq IN (SELECT MAX(seq) FROM feed GROUP BY origin)")) ?? []).compactMap { r in r[0].blob.map { ($0, r[1].text ?? "") } })
        let lastMsg = Dictionary(uniqueKeysWithValues: ((try? db.query("SELECT origin,summary,received_ms FROM feed WHERE type=768 AND seq IN (SELECT MAX(seq) FROM feed WHERE type=768 GROUP BY origin)")) ?? []).compactMap { r in
            r[0].blob.map { ($0, (RL1.parse(r[1].text ?? "")?.text ?? (r[1].text ?? ""), r[2].int)) } })
        for r in latest { if let d = r[0].blob { ids.insert(d) } }
        recMap.keys.forEach { ids.insert($0) }
        var tel: [Data: [DBValue]] = [:]
        for r in latest { if let d = r[0].blob { tel[d] = r } }

        return ids.map { id in
            let t = tel[id]
            let trustState: TrustState = id == authority.deviceID ? .station : (trust?.revoked.contains(id) == true ? .revoked : (trust?.members[id] != nil ? .member : .unknown))
            let lastRec = recMap[id]?.1, lastTel = t?[1].int
            let last = [lastRec, lastTel].compactMap { $0 }.max()
            return NodeRow(deviceID: id, trust: trustState, roles: trust?.roles(of: id) ?? 0, platform: t?[2].text ?? (id == authority.deviceID ? "macos-station" : "unknown"),
                           lastSeenMs: last, lastSource: (lastTel ?? 0) >= (lastRec ?? 0) ? (lastTel == nil ? "" : "telemetry") : (lastVia[id] ?? ""),
                           lat: t.flatMap { opt($0[3]) }, lon: t.flatMap { opt($0[4]) }, acc: t.flatMap { opt($0[5]) }, fixMs: t?[6].int, battery: t?[7].int.map(Int.init),
                           records: recMap[id]?.0 ?? 0, telemetryReports: tcount[id] ?? 0,
                           lastMessage: (lastMsg[id]?.0 ?? "").replacingOccurrences(of: "\n", with: " "), lastMessageMs: lastMsg[id]?.1)
        }.sorted { ($0.lastSeenMs ?? 0, $0.id) > ($1.lastSeenMs ?? 0, $1.id) }
    }

    /// Points for the map: node fixes (authenticated telemetry) and help requests that carry coordinates (signed records).
    public func mapPoints() -> [MapPoint] {
        var pts: [MapPoint] = nodes().compactMap { n in
            guard let la = n.lat, let lo = n.lon else { return nil }
            return MapPoint(id: "n-" + n.id, kind: .node, lat: la, lon: lo, acc: n.acc, label: String(n.id.prefix(8)), atMs: n.fixMs ?? n.lastSeenMs ?? 0, source: "telemetry")
        }
        for r in records(limit: 5000) where r.lat != nil && r.lon != nil {
            pts.append(MapPoint(id: "h-" + r.objectID.hexString, kind: .helpRequest, lat: r.lat!, lon: r.lon!, acc: r.acc, label: String(r.objectID.hexString.prefix(8)), atMs: r.receivedMs, source: "signed record"))
        }
        return pts
    }

    // MARK: feed (pull API)

    /// `device` nil = unrestricted (the station's own use). For a requesting device: broadcasts and records addressed to it, plus everything for
    /// privileged devices (authority or contract approver). A member never receives other people's help requests or direct messages.
    public func feed(after seq: Int64, limit: Int, for device: Data? = nil) -> (items: [(seq: Int64, objectID: Data, record: Data)], more: Bool) {
        var privileged = device == nil
        if let d = device, let t = node.trust { privileged = t.isAuthority(d) || t.hasRole(d, Roles.contractApprover) }
        let filter = privileged ? "" : " AND (audience='*' OR audience LIKE ? OR origin=?)"
        let extra: [DBValue] = privileged ? [] : [.text("%\(device!.hexString)%"), .blob(device!)]
        let rows = (try? db.query("SELECT seq,object_id FROM feed WHERE seq>?\(filter) ORDER BY seq LIMIT ?", [.int(seq)] + extra + [.int(Int64(limit + 1))])) ?? []
        let items = rows.prefix(limit).compactMap { r -> (Int64, Data, Data)? in
            guard let s = r[0].int, let id = r[1].blob, let rec = node.store.record(for: id) else { return nil }
            return (s, id, rec)
        }
        return (items.map { (seq: $0.0, objectID: $0.1, record: $0.2) }, rows.count > limit)
    }

    // MARK: export (research)

    public func exportCSV(_ table: String) -> String {
        func esc(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\"" }
        switch table {
        case "records":
            return "seq,object_id,type,origin,sequence,size,received_utc,via,remote,lat,lon,acc,summary\n" + records(limit: 1_000_000).reversed().map {
                [String($0.seq), $0.objectID.hexString, $0.typeName, $0.origin.hexString, String($0.sequence), String($0.size), isoUTC($0.receivedMs), $0.via, $0.remote,
                 $0.lat.map { String($0) } ?? "", $0.lon.map { String($0) } ?? "", $0.acc.map { String($0) } ?? "", esc($0.summary)].joined(separator: ",")
            }.joined(separator: "\n")
        case "messages":
            return "seq,received_utc,from,kind,to,lat,lon,text\n" + messages(limit: 1_000_000).reversed().map {
                [String($0.seq), isoUTC($0.receivedMs), $0.originHex, $0.kind, $0.audience.map { $0.map { $0.hexString }.joined(separator: " ") } ?? "everyone",
                 $0.lat.map { String($0) } ?? "", $0.lon.map { String($0) } ?? "", esc($0.text)].joined(separator: ",")
            }.joined(separator: "\n")
        case "telemetry":
            return "seq,device,received_utc,reported_utc,platform,lat,lon,accuracy_m,altitude_m,battery,remote,raw\n" + telemetry(limit: 1_000_000).reversed().map {
                [String($0.seq), $0.device.hexString, isoUTC($0.receivedMs), isoUTC($0.reportedMs), $0.platform, $0.lat.map { String($0) } ?? "", $0.lon.map { String($0) } ?? "",
                 $0.acc.map { String($0) } ?? "", $0.alt.map { String($0) } ?? "", $0.battery.map { String($0) } ?? "", $0.remote, esc($0.raw)].joined(separator: ",")
            }.joined(separator: "\n")
        default:
            return "seq,at_utc,via,remote,object_id,result,code,detail,bytes\n" + ingestLog(limit: 1_000_000).reversed().map {
                [String($0.seq), isoUTC($0.atMs), $0.via, $0.remote, $0.objectID?.hexString ?? "", $0.result, $0.code.map { String($0) } ?? "", esc($0.detail), String($0.bytes)].joined(separator: ",")
            }.joined(separator: "\n")
        }
    }
}
