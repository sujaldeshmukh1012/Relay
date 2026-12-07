import Foundation

/// Runs `cloudflared` (free quick tunnel, no account) so devices outside the LAN can reach the station.
/// The public URL changes every run; the app shows the current one. The station works fully without it.
public final class CloudflareTunnel: @unchecked Sendable {
    public enum State: Equatable, Sendable { case off, starting, running(url: String), failed(String), notInstalled }

    public private(set) var state: State = .off { didSet { if state != oldValue { onState?(state) } } }
    public var onState: (@Sendable (State) -> Void)?
    private let executable: String?
    private let pidFile: URL?
    private var process: Process?
    private var wanted = false
    private var port: UInt16 = 0
    private var restarts = 0
    private var buffer = ""
    private let lock = NSLock()
    public var log: [String] { lock.withLock { Array(lines.suffix(200)) } }
    private var lines: [String] = []

    /// `executable` overrides discovery (tests). `pidFile` lets a later launch reap a tunnel orphaned by a crash or SIGKILL.
    public init(executable: String? = nil, pidFile: URL? = nil) { self.executable = executable; self.pidFile = pidFile }

    private func reapStale() {
        guard let f = pidFile, let s = try? String(contentsOf: f, encoding: .utf8), let pid = Int32(s.trimmingCharacters(in: .whitespacesAndNewlines)), pid > 1 else { return }
        defer { try? FileManager.default.removeItem(at: f) }
        // Only kill it if that pid is still a cloudflared quick tunnel (pids are reused).
        let ps = Process(); ps.executableURL = URL(fileURLWithPath: "/bin/ps"); ps.arguments = ["-p", "\(pid)", "-o", "command="]
        let out = Pipe(); ps.standardOutput = out; ps.standardError = Pipe()
        guard (try? ps.run()) != nil else { return }
        ps.waitUntilExit()
        let cmd = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        if cmd.contains("cloudflared"), cmd.contains("tunnel") { kill(pid, SIGTERM) }
    }

    public static func findExecutable() -> String? {
        let fm = FileManager.default
        var candidates = ["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", "/usr/bin/cloudflared"]
        candidates += (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map { "\($0)/cloudflared" }
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }

    public static func parseURL(_ text: String) -> String? {
        // cloudflared also prints its own API endpoint (api.trycloudflare.com); the quick-tunnel URL is the first other host.
        var from = text.startIndex
        while let r = text.range(of: "https://[a-z0-9-]+\\.trycloudflare\\.com", options: .regularExpression, range: from..<text.endIndex) {
            let url = String(text[r])
            if url != "https://api.trycloudflare.com" { return url }
            from = r.upperBound
        }
        return nil
    }

    public func start(localPort: UInt16) {
        lock.withLock { wanted = true; port = localPort; restarts = 0 }
        reapStale()
        launch()
    }

    public func stop() {
        lock.withLock { wanted = false }
        process?.terminationHandler = nil
        process?.terminate()
        process = nil
        if let f = pidFile { try? FileManager.default.removeItem(at: f) }
        state = .off
    }

    private func launch() {
        guard let exe = executable ?? Self.findExecutable() else { state = .notInstalled; return }
        state = .starting
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = ["tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:\(port)"]
        let pipe = Pipe()
        p.standardError = pipe; p.standardOutput = pipe
        pipe.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            guard !d.isEmpty, let self, let s = String(data: d, encoding: .utf8) else { return }
            self.consume(s)
        }
        p.terminationHandler = { [weak self] proc in
            pipe.fileHandleForReading.readabilityHandler = nil
            guard let self else { return }
            let again = self.lock.withLock { () -> Bool in
                guard self.wanted, self.restarts < 5 else { return false }
                self.restarts += 1; return true
            }
            if again { self.state = .starting; DispatchQueue.global().asyncAfter(deadline: .now() + 3) { [weak self] in self?.launch() } }
            else if self.lock.withLock({ self.wanted }) { self.state = .failed("cloudflared exited (status \(proc.terminationStatus))") }
        }
        do {
            try p.run(); process = p
            if let f = pidFile { try? "\(p.processIdentifier)".write(to: f, atomically: true, encoding: .utf8) }
        } catch { state = .failed("\(error.localizedDescription)") }
    }

    private func consume(_ s: String) {
        lock.withLock {
            buffer += s
            lines.append(contentsOf: s.split(whereSeparator: \.isNewline).map(String.init))
            if buffer.count > 8192 { buffer = String(buffer.suffix(4096)) }
        }
        if let url = Self.parseURL(s), state != .running(url: url) { state = .running(url: url) }
    }
}
