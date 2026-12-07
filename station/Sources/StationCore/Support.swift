import Foundation
import RelayProtocol

extension Data {
    public var hexString: String { map { String(format: "%02x", $0) }.joined() }
    public init?(hexString s: String) {
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2); var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let b = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(b); idx = next
        }
        self = out
    }
}

public func hexString(_ d: Data) -> String { d.hexString }
public func dataFromHex(_ s: String) -> Data? { Data(hexString: s) }

/// RL1 message codec used by the RELAY Lite app inside signed MESSAGE bodies:
///   RL1|B|epoch|text  broadcast   RL1|A|epoch|text  alert   RL1|D|epoch|text  direct   RL1|H|epoch|need=..;people=..;lat=..;lon=..;acc=..;bat=..;note=..  help
public struct RL1 {
    public enum Kind: String { case broadcast = "B", alert = "A", direct = "D", help = "H" }
    public let kind: Kind, epoch: Int, text: String
    public static func parse(_ body: String) -> RL1? {
        let p = body.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false)
        guard p.count == 4, p[0] == "RL1", let k = Kind(rawValue: String(p[1])), let e = Int(p[2]) else { return nil }
        return RL1(kind: k, epoch: e, text: String(p[3]))
    }
    public struct Help { public var needs: [String] = [], people = 1, note = ""; public var lat: Double?, lon: Double?, acc: Double?, battery: Int? }
    public var help: Help? {
        guard kind == .help else { return nil }
        var h = Help()
        let noteRange = text.range(of: "note=")
        if let r = noteRange { h.note = String(text[r.upperBound...]) }
        let head = noteRange.map { String(text[..<$0.lowerBound]) } ?? text
        for part in head.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false); guard kv.count == 2 else { continue }
            let v = String(kv[1])
            switch kv[0] {
            case "need": h.needs = v.split(separator: ",").map(String.init)
            case "people": h.people = max(1, Int(v) ?? 1)
            case "lat": h.lat = Double(v); case "lon": h.lon = Double(v); case "acc": h.acc = Double(v); case "bat": h.battery = Int(v)
            default: break
            }
        }
        if let la = h.lat, let lo = h.lon, !(abs(la) <= 90 && abs(lo) <= 180) { h.lat = nil; h.lon = nil } // never plot impossible coordinates
        if (h.lat == nil) != (h.lon == nil) { h.lat = nil; h.lon = nil }
        return h
    }
}

public func isoUTC(_ ms: Int64) -> String {
    let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]; f.timeZone = TimeZone(identifier: "UTC")
    return f.string(from: Date(timeIntervalSince1970: Double(ms) / 1000))
}
