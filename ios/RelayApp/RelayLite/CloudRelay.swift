import SwiftUI
import Foundation
import RelayProtocol
import RelayKit
import RelayStore

/// Cloud bridge for RELAY Lite (Firestore REST, project from GoogleService-Info.plist).
/// The cloud is just another UNTRUSTED transport: every item is a signed record, and a device accepts it only through the same checks
/// as a Bluetooth transfer (team membership, signature, role). Flow requested for disaster response:
///   mesh alone (no other device in range) -> push our signed messages to the cloud;
///   any device that is online -> pull what is in the cloud and store it locally;
///   normal Bluetooth sessions then pass those items on to nearby devices that have no internet.
final class CloudRelay: ObservableObject {
    @Published var enabled: Bool { didSet { UserDefaults.standard.set(enabled, forKey: "lite.cloud.enabled") } }
    @Published var status = "Waiting"
    @Published var detail = ""
    @Published var lastPush: Date?
    @Published var lastPull: Date?
    @Published var totalPushed = 0
    @Published var totalPulled = 0
    @Published var lastError: String?
    @Published var busy = false
    @Published var meshAlone = false

    private weak var model: AppModel?
    private var timer: Timer?
    private var aloneSince: Date?
    private var lastPullTry = Date.distantPast
    private var pushedIDs: Set<String>
    private var projectID = "", apiKey = ""

    init() {
        enabled = UserDefaults.standard.object(forKey: "lite.cloud.enabled") as? Bool ?? true
        pushedIDs = Set(UserDefaults.standard.stringArray(forKey: "lite.cloud.pushed") ?? [])
        if let url = Bundle.main.url(forResource: "GoogleService-Info", withExtension: "plist"), let d = NSDictionary(contentsOf: url) as? [String: Any] {
            projectID = d["PROJECT_ID"] as? String ?? ""; apiKey = d["API_KEY"] as? String ?? ""
        }
    }

    var configured: Bool { !projectID.isEmpty && !apiKey.isEmpty }
    var online: Bool { let c = model?.telemetry.connectivity ?? "Offline"; return c != "Offline" && c != "checking" }

    func start(_ m: AppModel) {
        model = m
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 6, repeats: true) { [weak self] _ in self?.tick() }
    }

    private func tick() {
        guard let m = model else { return }
        let now = Date()
        let nearby = m.peers.contains { now.timeIntervalSince($0.lastSeen) < 20 }
        meshAlone = !m.sessionState.isLive && !nearby
        if meshAlone { aloneSince = aloneSince ?? now } else { aloneSince = nil }
        guard enabled else { status = "Cloud relay is off"; detail = ""; return }
        guard configured else { status = "Cloud not set up"; detail = "Add GoogleService-Info.plist and enable Firestore."; return }
        guard online else { status = meshAlone ? "No devices nearby and no internet" : "Mesh only (no internet)"; detail = meshAlone ? "Messages stay on this phone until a device or the internet is reachable." : "Sharing over Bluetooth."; return }
        if busy { return }
        if let a = aloneSince, now.timeIntervalSince(a) >= 12 {
            status = "Mesh alone: backing up to the cloud"; detail = "No other device nearby, so this phone is using the internet."
            Task { await push() }
        } else if meshAlone {
            status = "Looking for devices nearby…"; detail = "If none appear, messages will be backed up to the cloud."
        } else { status = "Mesh is working"; detail = "Messages move over Bluetooth." }
        if now.timeIntervalSince(lastPullTry) >= 20 { lastPullTry = now; Task { await pull() } }
    }

    func syncNow() { Task { await push(); await pull() } }

    // MARK: Firestore REST
    private func base() -> String { "https://firestore.googleapis.com/v1/projects/\(projectID)/databases/(default)/documents/relay_items" }
    private func request(_ url: URL, method: String, body: Data? = nil) -> URLRequest {
        var r = URLRequest(url: url); r.httpMethod = method; r.timeoutInterval = 25
        r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let b = Bundle.main.bundleIdentifier { r.setValue(b, forHTTPHeaderField: "X-Ios-Bundle-Identifier") }
        r.httpBody = body; return r
    }

    @MainActor private func fail(_ e: String) { lastError = e; busy = false }

    /// Push every signed message / team update this phone holds that the cloud has not seen yet.
    func push() async {
        guard let m = model, let node = m.node, configured, online else { return }
        await MainActor.run { busy = true; lastError = nil }
        let items = node.store.infos().filter { ($0.type == MessageType.message.rawValue || $0.type == MessageType.workspaceUpdate.rawValue) && !pushedIDs.contains($0.id.hex) }
        var sent = 0
        for it in items {
            guard let rec = node.store.record(for: it.id), let url = URL(string: base() + "?documentId=\(it.id.hex)&key=\(apiKey)") else { continue }
            let fields: [String: Any] = ["record": ["stringValue": rec.hex], "ws": ["stringValue": it.workspace.hex], "type": ["integerValue": "\(it.type)"], "ts": ["integerValue": "\(Int(Date().timeIntervalSince1970))"]]
            do {
                let (d, resp) = try await URLSession.shared.data(for: request(url, method: "POST", body: try JSONSerialization.data(withJSONObject: ["fields": fields])))
                let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                if code == 200 || code == 409 { pushedIDs.insert(it.id.hex); if code == 200 { sent += 1 } }
                else { await fail(cloudError(code, d)); return }
            } catch { await fail("Cloud unreachable: \(error.localizedDescription)"); return }
        }
        UserDefaults.standard.set(Array(pushedIDs), forKey: "lite.cloud.pushed")
        await MainActor.run { totalPushed += sent; if !items.isEmpty { lastPush = Date() }; busy = false }
    }

    /// Fetch cloud items, store the ones that pass the normal trust checks.
    func pull() async {
        guard let m = model, let node = m.node, configured, online else { return }
        await MainActor.run { busy = true; lastError = nil }
        var token: String? = nil, got = 0, pages = 0
        repeat {
            var u = base() + "?pageSize=100&key=\(apiKey)"; if let t = token { u += "&pageToken=\(t)" }
            guard let url = URL(string: u) else { break }
            do {
                let (d, resp) = try await URLSession.shared.data(for: request(url, method: "GET"))
                let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                guard code == 200 else { await fail(cloudError(code, d)); return }
                let j = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:]
                for doc in (j["documents"] as? [[String: Any]]) ?? [] {
                    guard let name = doc["name"] as? String, let id = Data(hex: String(name.split(separator: "/").last ?? "")),
                          let f = doc["fields"] as? [String: Any], let hex = (f["record"] as? [String: Any])?["stringValue"] as? String, let rec = Data(hex: hex) else { continue }
                    if node.store.contains(id) { pushedIDs.insert(id.hex); continue }
                    if (try? node.accept(record: rec, expectedObjectID: id, source: .imported)) != nil { got += 1; pushedIDs.insert(id.hex) }
                }
                token = j["nextPageToken"] as? String; pages += 1
            } catch { await fail("Cloud unreachable: \(error.localizedDescription)"); return }
        } while token != nil && pages < 5
        await MainActor.run { totalPulled += got; lastPull = Date(); busy = false; if got > 0 { m.note("Received \(got) item(s) from the cloud. Nearby devices will get them over Bluetooth.", icon: "icloud.and.arrow.down.fill", tone: .signal); m.refresh() } }
    }

    private func cloudError(_ code: Int, _ d: Data) -> String {
        let msg = ((try? JSONSerialization.jsonObject(with: d)) as? [String: Any]).flatMap { ($0["error"] as? [String: Any])?["message"] as? String } ?? ""
        if code == 403 || code == 401 { return "Cloud refused access (\(code)). In the Firebase console create a Firestore database and allow read/write for relay_items. \(msg.prefix(120))" }
        if code == 404 { return "Cloud database not found. Create a Firestore database in the Firebase console." }
        return "Cloud error \(code). \(msg.prefix(140))"
    }
}
