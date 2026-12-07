import SwiftUI
import Foundation
import CoreLocation
import Network
import RelayProtocol
import RelayKit
import RelayStore

/// Link to the RELAY Station (the laptop app that stores everything locally). Plain HTTP API, no cloud services.
/// The station is just another untrusted transport: every record is verified here exactly as over Bluetooth, and every
/// request to the station is signed with this phone's device key (see station/API.md).
final class StationLink: ObservableObject {
    @Published var enabled: Bool { didSet { UserDefaults.standard.set(enabled, forKey: "lite.station.enabled") } }
    @Published var urlText: String { didSet { UserDefaults.standard.set(urlText, forKey: "lite.station.url") } }
    /// Explicit consent: sends this phone's position to the station. Off by default.
    @Published var shareLocation: Bool { didSet { UserDefaults.standard.set(shareLocation, forKey: "lite.station.sharelocation"); if shareLocation { model?.telemetry.enableLocation() } } }
    @Published var status = "Not connected"
    @Published var detail = ""
    @Published var lastPush: Date?
    @Published var lastPull: Date?
    @Published var lastReport: Date?
    @Published var totalPushed = 0
    @Published var totalPulled = 0
    @Published var lastError: String?
    @Published var busy = false
    /// Address found by Bonjour on the local network (same team only). Used when no address is typed.
    @Published var discoveredURL: String?
    private var browser: NWBrowser?

    private weak var model: AppModel?
    private var timer: Timer?
    private var lastReportTry = Date.distantPast
    private var pushedIDs: Set<String>
    private var rejectedForGood = Set<String>()

    init() {
        let d = UserDefaults.standard
        enabled = d.object(forKey: "lite.station.enabled") as? Bool ?? true
        urlText = d.string(forKey: "lite.station.url") ?? ""
        shareLocation = d.bool(forKey: "lite.station.sharelocation")
        pushedIDs = Set(d.stringArray(forKey: "lite.station.pushed") ?? [])
    }

    var baseURL: URL? {
        let typed = urlText.trimmingCharacters(in: .whitespacesAndNewlines)
        let t = (typed.isEmpty ? (discoveredURL ?? "") : typed).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let u = URL(string: t), let s = u.scheme, s == "http" || s == "https", u.host != nil else { return nil }
        return u
    }
    var configured: Bool { baseURL != nil }

    func start(_ m: AppModel) {
        model = m
        if shareLocation { m.telemetry.enableLocation() }
        discover()
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 8, repeats: true) { [weak self] _ in self?.syncNow() }
        syncNow()
    }

    /// Browses for `_relaystation._tcp`, keeps only stations whose TXT `ws` matches this phone's workspace, resolves an IPv4 address.
    func discover() {
        guard browser == nil else { return }
        let b = NWBrowser(for: .bonjourWithTXTRecord(type: "_relaystation._tcp", domain: nil), using: .tcp)
        b.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self, let ws = self.model?.node?.trust?.workspaceID.hex.prefix(16) else { return }
            for r in results {
                guard case .bonjour(let txt) = r.metadata, txt["ws"] == String(ws) else { continue }
                self.resolve(r.endpoint)
                return
            }
            DispatchQueue.main.async { self.discoveredURL = nil }
        }
        b.start(queue: .main)
        browser = b
    }

    private func resolve(_ endpoint: NWEndpoint) {
        let params = NWParameters.tcp
        (params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
        let c = NWConnection(to: endpoint, using: params)
        c.stateUpdateHandler = { [weak self, weak c] st in
            guard let c else { return }
            if case .ready = st {
                if case .hostPort(let host, let port)? = c.currentPath?.remoteEndpoint {
                    var h = "\(host)"; if let pct = h.firstIndex(of: "%") { h = String(h[..<pct]) }
                    DispatchQueue.main.async { self?.discoveredURL = "http://\(h):\(port.rawValue)"; self?.syncNow() }
                }
                c.cancel()
            } else if case .failed = st { c.cancel() }
        }
        c.start(queue: .global())
    }

    /// Plain-language state of position sharing, shown on the Station screen.
    func positionStatus(_ t: DeviceTelemetry) -> String {
        guard shareLocation else { return "not shared (switch is off)" }
        switch t.locationAuth {
        case .notDetermined: return "waiting for your permission"
        case .denied, .restricted: return "blocked: allow Location for RELAY Lite in iOS Settings"
        default:
            if let l = t.location, l.horizontalAccuracy >= 0 { return "sharing, accuracy ±\(Int(l.horizontalAccuracy)) m" }
            return "waiting for a GPS fix (try near a window or outdoors)"
        }
    }

    func syncNow() {
        guard enabled, configured, !busy else {
            if !enabled { status = "Station link is off"; detail = "" } else if !configured { status = "Looking for a station"; detail = "Open RELAY Station on a Mac on this Wi-Fi, or type its address below." }
            return
        }
        Task { await run() }
    }

    // MARK: signed requests (X-Relay-Auth = deviceId.unixSeconds.ES256(sha256("RELAY-STATION-v1\nMETHOD\ntarget\nts\nsha256hex(body)")))

    private func request(_ target: String, method: String, body: Data = Data()) throws -> URLRequest {
        guard let base = baseURL, let node = model?.node, let url = URL(string: base.absoluteString + target) else { throw StationError.notReady }
        var r = URLRequest(url: url); r.httpMethod = method; r.timeoutInterval = 20
        let ts = Int(Date().timeIntervalSince1970)
        let bodyHash = Hash.sha256(body).map { String(format: "%02x", $0) }.joined()
        let message = Data("RELAY-STATION-v1\n\(method)\n\(target)\n\(ts)\n\(bodyHash)".utf8)
        let sig = try node.identity.signDigest(Hash.sha256(message))
        r.setValue("\(node.deviceID.hex).\(ts).\(sig.hex)", forHTTPHeaderField: "X-Relay-Auth")
        if !body.isEmpty { r.httpBody = body; r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        return r
    }

    private enum StationError: Error, LocalizedError {
        case notReady, http(Int, String), wrongTeam
        var errorDescription: String? {
            switch self {
            case .notReady: return "Phone is not set up yet."
            case .wrongTeam: return "This station belongs to a different team."
            case .http(let c, let m):
                switch c {
                case 401: return "Station refused the request (\(m)). Check the phone and station clocks."
                case 403: return "This phone is not enrolled at the station. Ask the station operator to enroll it, or send the team invite."
                default: return "Station error \(c): \(m)"
                }
            }
        }
    }

    private func send(_ r: URLRequest) async throws -> [String: Any] {
        let (d, resp) = try await URLSession.shared.data(for: r)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let j = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:]
        guard code == 200 else { throw StationError.http(code, (j["error"] as? String) ?? "") }
        return j
    }

    // MARK: sync

    private func run() async {
        guard let m = model, let node = m.node, let base = baseURL else { return }
        await MainActor.run { busy = true; lastError = nil }
        do {
            var infoReq = URLRequest(url: base.appendingPathComponent("v1/info")); infoReq.timeoutInterval = 10
            let (d, _) = try await URLSession.shared.data(for: infoReq)
            guard let info = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any], let ws = info["workspaceId"] as? String else { throw StationError.http(0, "not a RELAY station") }
            guard ws == node.trust?.workspaceID.hex else { throw StationError.wrongTeam }
            try await push(node)
            try await pull(node, stationID: info["stationId"] as? String ?? ws, feedHead: (info["feedHead"] as? NSNumber)?.intValue ?? 0)
            try await report(m)
            await MainActor.run { status = "Connected to station"; detail = base.host ?? ""; busy = false }
        } catch {
            await MainActor.run { status = "Station not reachable"; detail = base.host ?? ""; lastError = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription; busy = false }
        }
    }

    /// Team updates first (the station must know this phone's enrollment before it can verify its messages), then messages.
    private func push(_ node: RelayNode) async throws {
        let ws = node.trust?.workspaceID
        // Only this team's objects: leftovers from an old demo workspace would be rejected (1103) on every cycle.
        let infos = node.store.infos().filter { ($0.type == MessageType.message.rawValue || $0.type == MessageType.workspaceUpdate.rawValue) && $0.workspace == ws && !pushedIDs.contains($0.id.hex) && !rejectedForGood.contains($0.id.hex) }
            .sorted { ($0.type == MessageType.workspaceUpdate.rawValue ? 0 : 1) < ($1.type == MessageType.workspaceUpdate.rawValue ? 0 : 1) }
        var sent = 0
        for batch in stride(from: 0, to: infos.count, by: 32).map({ Array(infos[$0..<min($0 + 32, infos.count)]) }) {
            let recs = batch.compactMap { node.store.record(for: $0.id) }
            let body = try JSONSerialization.data(withJSONObject: ["records": recs.map { $0.hex }])
            let j = try await send(try request("/v1/records", method: "POST", body: body))
            let results = (j["results"] as? [[String: Any]]) ?? []
            for (i, res) in results.enumerated() where i < batch.count {
                let s = res["status"] as? String
                if s == "stored" || s == "duplicate" { pushedIDs.insert(batch[i].id.hex); if s == "stored" { sent += 1 } }
                // A rejection that can never succeed (wrong team, bad signature/format) is not retried; others (e.g. unknown signer) are,
                // since a later enrollment can fix them. The reason is in the station's ingest log either way.
                if s == "rejected", let code = res["code"] as? Int, [1002, 1101, 1103, 1201, 1205].contains(code) { rejectedForGood.insert(batch[i].id.hex) }
            }
        }
        UserDefaults.standard.set(Array(pushedIDs), forKey: "lite.station.pushed")
        await MainActor.run { totalPushed += sent; if !infos.isEmpty { lastPush = Date() } }
    }

    private func pull(_ node: RelayNode, stationID: String, feedHead: Int) async throws {
        let key = "lite.station.cursor.\(stationID)"
        var cursor = UserDefaults.standard.integer(forKey: key)
        if cursor > feedHead { cursor = 0 }   // station data was reset
        var got = 0, pages = 0, more = true
        while more && pages < 10 {
            let j = try await send(try request("/v1/records?after=\(cursor)&limit=100", method: "GET"))
            for item in (j["records"] as? [[String: Any]]) ?? [] {
                guard let hex = item["record"] as? String, let rec = Data(hex: hex), let oid = (item["objectId"] as? String).flatMap({ Data(hex: $0) }) else { continue }
                if node.store.contains(oid) { pushedIDs.insert(oid.hex); continue }
                if (try? node.accept(record: rec, expectedObjectID: oid, source: .imported)) != nil { got += 1; pushedIDs.insert(oid.hex) }
            }
            cursor = (j["next"] as? NSNumber)?.intValue ?? cursor
            more = (j["more"] as? Bool) ?? false; pages += 1
        }
        UserDefaults.standard.set(cursor, forKey: key)
        let m = model
        await MainActor.run {
            totalPulled += got; lastPull = Date()
            if got > 0 { m?.note("Received \(got) item(s) from the station. Nearby devices will get them over Bluetooth.", icon: "laptopcomputer.and.arrow.down", tone: .signal); m?.refresh() }
        }
    }

    /// Device report: battery always, position only with explicit consent and a real fix. Nothing is invented.
    private func report(_ m: AppModel) async throws {
        guard Date().timeIntervalSince(lastReportTry) >= 30 else { return }
        lastReportTry = Date()
        let t = m.telemetry
        if shareLocation { await MainActor.run { t.enableLocation() } }   // idempotent: asks permission once, then keeps GPS running
        var o: [String: Any] = ["v": 1, "ts": Int(Date().timeIntervalSince1970 * 1000), "platform": "ios", "app": "RELAY Lite", "location": NSNull()]
        if t.batteryLevel >= 0 { o["battery"] = Int((t.batteryLevel * 100).rounded()) }
        if shareLocation, let l = t.location, l.horizontalAccuracy >= 0 {
            o["location"] = ["lat": l.coordinate.latitude, "lon": l.coordinate.longitude, "accuracy": l.horizontalAccuracy, "altitude": l.altitude, "fixTs": Int(l.timestamp.timeIntervalSince1970 * 1000)]
        }
        _ = try await send(try request("/v1/telemetry", method: "POST", body: try JSONSerialization.data(withJSONObject: o)))
        await MainActor.run { lastReport = Date() }
    }
}
