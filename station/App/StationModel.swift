import SwiftUI
import AppKit
import StationCore
import RelayKit

struct Snapshot {
    var messages: [MessageRow] = []
    var nodes: [NodeRow] = [], records: [RecordRow] = [], telemetry: [TelemetryRow] = [], log: [LogRow] = [], api: [ApiLogRow] = [], points: [MapPoint] = []
    var status = StationStatus()
}

enum Selection: Hashable { case node(String), message(Int64), record(Int64), telemetry(Int64), log(Int64), api(Int64) }

@MainActor
final class StationModel: ObservableObject {
    @Published var snapshot = Snapshot()
    @Published var selection: Selection?
    @Published var tunnel: CloudflareTunnel.State = .starting
    @Published var listenStatus = "starting"
    @Published var port: UInt16 = 0
    @Published var fatal: String?
    @Published var now = Date()
    @Published var lanAddresses: [String] = []
    /// Device id (hex) the Send window should address as a direct message when opened from a node.
    var composeRecipient: String?

    private(set) var engine: StationEngine?
    private var server: HTTPServer?
    private let tunnelProc = CloudflareTunnel(pidFile: StationEngine.defaultDirectory.deletingLastPathComponent().appendingPathComponent("RELAY Station tunnel.pid"))
    private var signalSources: [DispatchSourceSignal] = []
    private var dirty = false
    private var timer: Timer?
    private let work = DispatchQueue(label: "station.snapshot", qos: .userInitiated)

    /// RELAY_STATION_DIR overrides the data folder (testing only).
    func boot(directory: URL = ProcessInfo.processInfo.environment["RELAY_STATION_DIR"].map { URL(fileURLWithPath: $0) } ?? StationEngine.defaultDirectory) {
        shutdown()
        do {
            let e = try StationEngine.open(dir: directory)
            engine = e
            e.onChange = { [weak self] in DispatchQueue.main.async { self?.dirty = true } }
            let api = StationAPI(engine: e)
            let s = HTTPServer { api.handle($0) }
            s.onState = { [weak self] st in DispatchQueue.main.async { self?.listenStatus = st } }
            do { try s.start(port: 8787, advertiseWorkspace: e.workspaceID) } catch { try s.start(port: 0, advertiseWorkspace: e.workspaceID) }   // fall back to a free port if 8787 is taken
            server = s; port = s.port
            tunnelProc.onState = { [weak self] st in DispatchQueue.main.async { self?.tunnel = st } }
            tunnelProc.start(localPort: s.port)         // Cloudflare runs by default; the station also works without it
            lanAddresses = Self.lanIPv4()
            installSignalHandlers()
            fatal = nil
            refresh()
            timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.now = Date()
                    if self.dirty { self.dirty = false; self.refresh() }
                }
            }
        } catch { fatal = "Could not open the station database: \(error)" }
    }

    /// SIGTERM/SIGINT: stop the tunnel before exiting so no cloudflared is left running.
    private func installSignalHandlers() {
        guard signalSources.isEmpty else { return }
        for sig in [SIGTERM, SIGINT] {
            signal(sig, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            src.setEventHandler { [weak self] in self?.shutdown(); exit(0) }
            src.resume(); signalSources.append(src)
        }
    }

    func shutdown() { timer?.invalidate(); tunnelProc.stop(); server?.stop(); server = nil }

    func refresh() {
        guard let e = engine else { return }
        work.async { [weak self] in
            let s = Snapshot(messages: e.messages(limit: 2000), nodes: e.nodes(), records: e.records(limit: 2000), telemetry: e.telemetry(limit: 2000), log: e.ingestLog(limit: 2000), api: e.apiLog(limit: 2000),
                             points: e.mapPoints(), status: e.status())
            DispatchQueue.main.async { self?.snapshot = s }
        }
    }

    var tunnelURL: String? { if case .running(let u) = tunnel { return u }; return nil }
    var localURL: String { "http://127.0.0.1:\(port)" }

    func copy(_ s: String) { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(s, forType: .string) }

    // MARK: actions

    func enroll(keyHex: String, roles: UInt32) -> Result<String, Error> {
        guard let e = engine else { return .failure(NSError(domain: "station", code: 1)) }
        return Result { try e.enroll(coseKeyHex: keyHex, roles: roles) }
    }

    func revoke(_ id: String) -> String? {
        do { try engine?.revoke(deviceHex: id); return nil } catch { return "\(error)" }
    }

    func send(kind: RL1.Kind, text: String, recipient: String?) -> Result<Void, Error> {
        guard let e = engine else { return .failure(NSError(domain: "station", code: 1)) }
        return Result { try e.send(kind: kind, text: text, recipient: recipient.flatMap { Data(hexString: $0) }); refresh() }
    }

    func export(_ table: String) {
        guard let e = engine else { return }
        let p = NSSavePanel(); p.nameFieldStringValue = "relay-station-\(table).csv"; p.allowedContentTypes = [.commaSeparatedText]
        if p.runModal() == .OK, let url = p.url { try? e.exportCSV(table).write(to: url, atomically: true, encoding: .utf8) }
    }

    /// Replaces the station's authority with an existing relay-tool directory (authority.key + workspace.hex [+ sequence.txt]).
    /// The current station data is moved aside, never deleted.
    func importAuthority(from src: URL) -> String? {
        let fm = FileManager.default
        let dir = StationEngine.defaultDirectory
        let key = src.appendingPathComponent("authority.key"), ws = src.appendingPathComponent("workspace.hex")
        guard fm.fileExists(atPath: key.path), fm.fileExists(atPath: ws.path) else { return "That folder has no authority.key and workspace.hex." }
        shutdown(); engine = nil
        do {
            if fm.fileExists(atPath: dir.path) {
                let stamp = ISO8601DateFormatter().string(from: Date()).replacingOccurrences(of: ":", with: "-")
                try fm.moveItem(at: dir, to: dir.deletingLastPathComponent().appendingPathComponent("RELAY Station backup \(stamp)"))
            }
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try fm.copyItem(at: key, to: dir.appendingPathComponent("authority.key"))
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dir.appendingPathComponent("authority.key").path)
            try fm.copyItem(at: ws, to: dir.appendingPathComponent("workspace.hex"))
            if let seq = try? String(contentsOf: src.appendingPathComponent("sequence.txt"), encoding: .utf8) { try seq.write(to: dir.appendingPathComponent("sequence.floor"), atomically: true, encoding: .utf8) }
        } catch { boot(); return "Import failed: \(error.localizedDescription)" }
        boot()
        // Devices enrolled earlier with relay-tool: their ENROLLs live in the *.blob.hex files next to the authority key.
        engine?.importEnrollments(fromFolder: src)
        refresh()
        return nil
    }

    func importEnrollments(from folder: URL) -> String {
        guard let r = engine?.importEnrollments(fromFolder: folder) else { return "Station is not running." }
        refresh()
        return "Imported \(r.imported) enrollment(s), skipped \(r.skipped) (other workspace or invalid)."
    }

    static func lanIPv4() -> [String] {
        var out: [String] = []; var ifa: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifa) == 0, let first = ifa else { return [] }
        defer { freeifaddrs(ifa) }
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let f = p.pointee
            guard f.ifa_addr.pointee.sa_family == UInt8(AF_INET), (f.ifa_flags & UInt32(IFF_LOOPBACK)) == 0, (f.ifa_flags & UInt32(IFF_UP)) != 0 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            getnameinfo(f.ifa_addr, socklen_t(f.ifa_addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
            out.append(String(cString: host))
        }
        return out
    }
}
