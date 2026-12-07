import Foundation
import Network

public struct HTTPRequest: Sendable {
    public let method: String, target: String, headers: [String: String], body: Data, remote: String
    public var path: String { String(target.split(separator: "?", maxSplits: 1).first ?? "") }
    public var query: [String: String] {
        guard let q = target.split(separator: "?", maxSplits: 1).dropFirst().first else { return [:] }
        var out: [String: String] = [:]
        for kv in q.split(separator: "&") { let p = kv.split(separator: "=", maxSplits: 1); out[String(p[0])] = p.count > 1 ? String(p[1]).removingPercentEncoding : "" }
        return out
    }
}

public struct HTTPResponse: Sendable {
    public var status: Int, body: Data, contentType: String
    public init(status: Int, body: Data = Data(), contentType: String = "application/json") { self.status = status; self.body = body; self.contentType = contentType }
    public static func json(_ status: Int, _ obj: Any) -> HTTPResponse {
        HTTPResponse(status: status, body: (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data("{}".utf8))
    }
}

/// Minimal HTTP/1.1 server (one request per connection). Bodies <= 4 MiB, headers <= 16 KiB. Authentication is done by the handler.
public final class HTTPServer: @unchecked Sendable {
    public typealias Handler = @Sendable (HTTPRequest) -> HTTPResponse
    private let handler: Handler
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "relay.station.http")
    public private(set) var port: UInt16 = 0
    public var onState: (@Sendable (String) -> Void)?
    static let maxBody = 4 << 20, maxHeader = 16 << 10

    public init(handler: @escaping Handler) { self.handler = handler }

    /// `port` 0 picks a free port. Binds all interfaces so phones on the LAN can reach the station directly.
    /// Bonjour type devices browse for (RELAY Lite uses the same constant). TXT keys: `ws` = first 16 hex of the workspace id, `v` = API version.
    public static let bonjourType = "_relaystation._tcp"

    /// `advertiseWorkspace`: when set, announces the station on the local network so phones find it without typing an address.
    public func start(port: UInt16, advertiseWorkspace: Data? = nil) throws {
        let l = try NWListener(using: .tcp, on: port == 0 ? .any : NWEndpoint.Port(rawValue: port)!)
        if let ws = advertiseWorkspace {
            var txt = NWTXTRecord(); txt["ws"] = String(ws.hexString.prefix(16)); txt["v"] = "1"
            l.service = NWListener.Service(name: "RELAY Station", type: Self.bonjourType, txtRecord: txt)
        }
        let ready = DispatchSemaphore(value: 0)
        l.stateUpdateHandler = { [weak self, weak l] st in
            switch st {
            case .ready: self?.port = l?.port?.rawValue ?? 0; self?.onState?("listening on :\(self?.port ?? 0)"); ready.signal()
            case .failed(let e): self?.onState?("failed: \(e)"); ready.signal()
            default: break
            }
        }
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        l.start(queue: queue)
        listener = l
        _ = ready.wait(timeout: .now() + 5)
        if self.port == 0 { throw NSError(domain: "HTTPServer", code: 1, userInfo: [NSLocalizedDescriptionKey: "could not bind port \(port)"]) }
    }

    public func stop() { listener?.cancel(); listener = nil }

    private func accept(_ c: NWConnection) {
        c.start(queue: queue)
        let remote = "\(c.endpoint)"
        read(c, Data(), remote)
    }

    private func read(_ c: NWConnection, _ buf: Data, _ remote: String) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 64 << 10) { [weak self] data, _, done, err in
            guard let self else { return }
            var b = buf; if let data { b.append(data) }
            if err != nil || (done && data == nil) { c.cancel(); return }
            switch Self.parse(b) {
            case .needMore:
                if b.count > Self.maxHeader + Self.maxBody { self.send(c, HTTPResponse.json(413, ["error": "too large"])); return }
                self.read(c, b, remote)
            case .bad(let why): self.send(c, HTTPResponse.json(400, ["error": why]))
            case .tooLarge: self.send(c, HTTPResponse.json(413, ["error": "too large"]))
            case .request(let method, let target, let headers, let body):
                let req = HTTPRequest(method: method, target: target, headers: headers, body: body, remote: remote)
                DispatchQueue.global(qos: .userInitiated).async { self.send(c, self.handler(req)) }
            }
        }
    }

    enum Parsed { case needMore, bad(String), tooLarge, request(String, String, [String: String], Data) }

    static func parse(_ b: Data) -> Parsed {
        guard let end = b.range(of: Data("\r\n\r\n".utf8)) else { return b.count > maxHeader ? .bad("headers too large") : .needMore }
        guard end.lowerBound <= maxHeader, let head = String(data: b[b.startIndex..<end.lowerBound], encoding: .utf8) else { return .bad("bad headers") }
        var lines = head.components(separatedBy: "\r\n")
        let first = lines.removeFirst().split(separator: " ")
        guard first.count == 3, first[2].hasPrefix("HTTP/1.") else { return .bad("bad request line") }
        var headers: [String: String] = [:]
        for l in lines {
            guard let i = l.firstIndex(of: ":") else { return .bad("bad header") }
            headers[l[..<i].lowercased()] = l[l.index(after: i)...].trimmingCharacters(in: .whitespaces)
        }
        guard headers["transfer-encoding"] == nil else { return .bad("chunked bodies unsupported") }
        let len = Int(headers["content-length"] ?? "0") ?? -1
        guard len >= 0 else { return .bad("bad content-length") }
        guard len <= maxBody else { return .tooLarge }
        let bodyStart = end.upperBound
        guard b.count - bodyStart >= len else { return .needMore }
        return .request(String(first[0]), String(first[1]), headers, Data(b[bodyStart..<(bodyStart + len)]))
    }

    private func send(_ c: NWConnection, _ r: HTTPResponse) {
        let reason = [200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 413: "Payload Too Large", 500: "Internal Server Error"][r.status] ?? "Status"
        var head = "HTTP/1.1 \(r.status) \(reason)\r\nContent-Type: \(r.contentType)\r\nContent-Length: \(r.body.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8); out.append(r.body); head = ""
        c.send(content: out, completion: .contentProcessed { _ in c.cancel() })
    }
}
