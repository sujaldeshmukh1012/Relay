import SwiftUI
import StationCore

struct InspectorPane: View {
    @EnvironmentObject var model: StationModel
    @State private var revokeError: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                Text("INSPECTOR").font(Style.heading).foregroundStyle(.secondary)
                switch model.selection {
                case .node(let id)?: if let n = model.snapshot.nodes.first(where: { $0.id == id }) { node(n) } else { empty }
                case .message(let seq)?: if let m = model.snapshot.messages.first(where: { $0.seq == seq }) { message(m) } else { empty }
                case .record(let seq)?: if let r = model.snapshot.records.first(where: { $0.seq == seq }) { record(r) } else { empty }
                case .telemetry(let seq)?: if let t = model.snapshot.telemetry.first(where: { $0.seq == seq }) { telemetry(t) } else { empty }
                case .log(let seq)?: if let l = model.snapshot.log.first(where: { $0.seq == seq }) { logRow(l) } else { empty }
                case .api(let seq)?: if let a = model.snapshot.api.first(where: { $0.seq == seq }) { apiRow(a) } else { empty }
                case nil: empty
                }
            }.padding(12).frame(maxWidth: .infinity, alignment: .leading)
        }.background(Color(nsColor: .textBackgroundColor))
    }

    private var empty: some View {
        Text("Select a node, record, telemetry report or log row. Every value shown is stored data with its source; nothing is estimated.")
            .font(Style.mono).foregroundStyle(.secondary)
    }

    private func block(_ title: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack { Text(title).font(Style.heading).foregroundStyle(.secondary); Spacer(); Button("Copy") { model.copy(text) }.controlSize(.mini) }
            Text(text).font(Style.monoSmall).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(6)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 3))
        }
    }

    private func pretty(_ raw: String) -> String {
        guard let d = raw.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d), let p = try? JSONSerialization.data(withJSONObject: o, options: [.prettyPrinted, .sortedKeys]) else { return raw }
        return String(data: p, encoding: .utf8) ?? raw
    }

    private func message(_ m: MessageRow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            KV("kind", m.kind); KV("from", m.originHex); KV("to", m.audience.map { $0.map { $0.hexString }.joined(separator: " ") } ?? "everyone")
            KV("received", fmtTime(m.receivedMs)); KV("sender clock", m.senderEpoch.map { $0 == 0 ? "none (device has no clock)" : fmtTime(Int64($0) * 1000) } ?? "")
            KV("via", m.via); KV("object id", m.objectID.hexString)
            KV("latitude", fmtCoord(m.lat)); KV("longitude", fmtCoord(m.lon))
            block("message", m.text)
            HStack {
                Button("Reply to sender…") { model.composeRecipient = m.originHex; openCompose() }.controlSize(.small)
                Button("Select sender") { model.selection = .node(m.originHex) }.controlSize(.small)
            }
        }
    }

    /// Latest messages from one device, newest first.
    private func recentMessages(_ n: NodeRow) -> some View {
        let rows = model.snapshot.messages.filter { $0.origin == n.deviceID }.prefix(8)
        return VStack(alignment: .leading, spacing: 4) {
            Text("LATEST MESSAGES FROM THIS DEVICE").font(Style.heading).foregroundStyle(.secondary)
            if rows.isEmpty { Text("none received").font(Style.monoSmall).foregroundStyle(.secondary) }
            ForEach(Array(rows)) { m in
                Button { model.selection = .message(m.seq) } label: {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(age(m.receivedMs, now: model.now)) ago · \(m.kind)\(m.audience == nil ? "" : " (restricted)")").font(Style.monoSmall).foregroundStyle(m.kind == "alert" ? Style.bad : .secondary)
                        Text(m.text.replacingOccurrences(of: "\n", with: " ")).font(Style.mono).lineLimit(2).frame(maxWidth: .infinity, alignment: .leading)
                    }.padding(5).background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 3))
                }.buttonStyle(.plain)
            }
        }
    }

    private func openCompose() { NotificationCenter.default.post(name: .openCompose, object: nil) }

    private func node(_ n: NodeRow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            KV("device id", n.id); KV("trust", n.trust.rawValue); KV("roles", String(format: "0x%02x", n.roles)); KV("platform", n.platform)
            KV("last seen", fmtTime(n.lastSeenMs)); KV("last source", n.lastSource)
            Divider()
            KV("latitude", fmtCoord(n.lat)); KV("longitude", fmtCoord(n.lon)); KV("accuracy m", n.acc.map { String(format: "%.1f", $0) } ?? "")
            KV("fix time", fmtTime(n.fixMs)); KV("fix age", age(n.fixMs, now: model.now)); KV("battery", n.battery.map { "\($0)%" } ?? "")
            KV("records", "\(n.records)"); KV("reports", "\(n.telemetryReports)")
            if n.lat == nil { Text("No position: this node has not reported a fix.").font(Style.monoSmall).foregroundStyle(.secondary) }
            HStack {
                Button("Copy device id") { model.copy(n.id) }.controlSize(.small)
                Button("Message this device…") { model.composeRecipient = n.id; openCompose() }.controlSize(.small)
                if n.trust == .member { Button("Revoke…") { confirmRevoke(n) }.controlSize(.small) }
            }
            if let revokeError { Text(revokeError).font(Style.monoSmall).foregroundStyle(Style.bad) }
            Divider()
            recentMessages(n)
            if let t = model.snapshot.telemetry.first(where: { $0.device == n.deviceID }) { block("latest report (raw JSON, as received)", pretty(t.raw)) }
        }
    }

    private func confirmRevoke(_ n: NodeRow) {
        let a = NSAlert(); a.messageText = "Revoke \(String(n.id.prefix(8)))?"
        a.informativeText = "The station signs a REVOKE as workspace authority and rejects this device from now on. Other devices learn of it only when they receive the update."
        a.addButton(withTitle: "Revoke"); a.addButton(withTitle: "Cancel"); a.alertStyle = .warning
        if a.runModal() == .alertFirstButtonReturn { revokeError = model.revoke(n.id) }
    }

    private func record(_ r: RecordRow) -> some View {
        let raw = model.engine?.rawRecord(objectID: r.objectID)
        return VStack(alignment: .leading, spacing: 6) {
            KV("object id", r.objectID.hexString); KV("type", "\(r.typeName) (\(r.type))"); KV("origin", r.origin.hexString); KV("workspace", r.workspace.hexString)
            KV("sequence", "\(r.sequence)"); KV("bytes", "\(r.size)"); KV("received", fmtTime(r.receivedMs)); KV("via", r.via); KV("remote", r.remote)
            KV("verification", "passed (signature, workspace, role, schema, replay) before storage")
            Divider()
            KV("latitude", fmtCoord(r.lat)); KV("longitude", fmtCoord(r.lon)); KV("accuracy m", r.acc.map { String(format: "%.0f", $0) } ?? "")
            block("content", r.summary)
            if let raw { block("transfer record (hex)", raw.hexString) }
        }
    }

    private func telemetry(_ t: TelemetryRow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            KV("device id", t.device.hexString); KV("received", fmtTime(t.receivedMs)); KV("device clock", fmtTime(t.reportedMs))
            KV("clock offset", "\(t.receivedMs - t.reportedMs) ms (received - reported)"); KV("platform", t.platform); KV("remote", t.remote)
            KV("latitude", fmtCoord(t.lat)); KV("longitude", fmtCoord(t.lon)); KV("accuracy m", t.acc.map { String(format: "%.1f", $0) } ?? ""); KV("altitude m", t.alt.map { String(format: "%.1f", $0) } ?? "")
            KV("fix time", fmtTime(t.fixMs)); KV("battery", t.battery.map { "\($0)%" } ?? "")
            KV("authentication", "request signed by device key (ES256), checked against workspace trust")
            block("raw JSON", pretty(t.raw))
        }
    }

    private func logRow(_ l: LogRow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            KV("time", fmtTime(l.atMs)); KV("result", l.result); KV("code", l.code.map(String.init) ?? ""); KV("object id", l.objectID?.hexString ?? "")
            KV("via", l.via); KV("remote", l.remote); KV("bytes", "\(l.bytes)"); block("detail", l.detail)
        }
    }

    private func apiRow(_ a: ApiLogRow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            KV("time", fmtTime(a.atMs)); KV("method", a.method); KV("path", a.path); KV("status", "\(a.status)"); KV("device", a.device?.hexString ?? "")
            KV("remote", a.remote); block("detail", a.detail)
        }
    }
}
