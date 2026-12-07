import SwiftUI
import StationCore

/// Research-instrument styling: system colours, one semantic accent per meaning, monospaced data. No gradients, no decoration.
enum Style {
    static let mono = Font.system(size: 11, design: .monospaced)
    static let monoSmall = Font.system(size: 10, design: .monospaced)
    static let label = Font.system(size: 11, weight: .medium)
    static let heading = Font.system(size: 11, weight: .semibold)

    static let ok = Color.green, warn = Color.orange, bad = Color.red, node = Color.blue, incident = Color.red
}

struct StatusDot: View {
    let color: Color
    var body: some View { Circle().fill(color).frame(width: 7, height: 7) }
}

struct KV: View {
    let k: String, v: String
    init(_ k: String, _ v: String) { self.k = k; self.v = v }
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(k).font(Style.label).foregroundStyle(.secondary).frame(width: 96, alignment: .leading)
            Text(v.isEmpty ? "-" : v).font(Style.mono).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

func shortID(_ d: Data) -> String { String(d.hexString.prefix(8)) }
func fmtCoord(_ v: Double?) -> String { v.map { String(format: "%.6f", $0) } ?? "" }
func fmtTime(_ ms: Int64?) -> String { ms.map { isoUTC($0) } ?? "" }
func age(_ ms: Int64?, now: Date) -> String {
    guard let ms else { return "" }
    let s = max(0, Int(now.timeIntervalSince1970) - Int(ms / 1000))
    if s < 90 { return "\(s)s" }; if s < 5400 { return "\(s / 60)m" }; if s < 129_600 { return "\(s / 3600)h" }; return "\(s / 86400)d"
}
