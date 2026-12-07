import SwiftUI
import StationCore

struct DashboardView: View {
    @EnvironmentObject var model: StationModel
    @Binding var sheet: StationApp.Sheet?
    @State private var tab: Tab = .nodes
    @State private var filter = ""

    enum Tab: String, CaseIterable, Identifiable { case nodes = "Nodes", messages = "Messages", records = "Records", telemetry = "Telemetry", log = "Ingest log", api = "API log"; var id: String { rawValue } }

    var body: some View {
        if let f = model.fatal {
            VStack(spacing: 8) { Text("Station could not start").font(.headline); Text(f).font(Style.mono).textSelection(.enabled) }.padding(40)
        } else {
            VStack(spacing: 0) {
                HeaderBar(sheet: $sheet)
                Divider()
                VSplitView {
                    HSplitView {
                        MapPane().frame(minWidth: 520)
                        InspectorPane().frame(minWidth: 320, idealWidth: 380, maxWidth: 560)
                    }.frame(minHeight: 260)
                    VStack(spacing: 0) {
                        HStack(spacing: 12) {
                            Picker("", selection: $tab) { ForEach(Tab.allCases) { Text($0.rawValue).tag($0) } }.pickerStyle(.segmented).labelsHidden().frame(maxWidth: 460)
                            TextField("Filter rows", text: $filter).textFieldStyle(.roundedBorder).font(Style.mono).frame(maxWidth: 260)
                            Spacer()
                            Text("\(rowCount) rows").font(Style.monoSmall).foregroundStyle(.secondary)
                            if let t = exportTable { Button("Export CSV…") { model.export(t) }.controlSize(.small) }
                        }.padding(.horizontal, 10).padding(.vertical, 6)
                        Divider()
                        TablesPane(tab: tab, filter: filter)
                    }.frame(minHeight: 200)
                }
            }
        }
    }

    private var exportTable: String? { switch tab { case .messages: "messages"; case .records: "records"; case .telemetry: "telemetry"; case .log: "log"; default: nil } }
    private var rowCount: Int {
        let s = model.snapshot
        switch tab { case .nodes: return s.nodes.count; case .messages: return s.messages.count; case .records: return s.records.count; case .telemetry: return s.telemetry.count; case .log: return s.log.count; case .api: return s.api.count }
    }
}

struct HeaderBar: View {
    @EnvironmentObject var model: StationModel
    @Binding var sheet: StationApp.Sheet?

    var body: some View {
        let s = model.snapshot.status
        let located = model.snapshot.nodes.filter { $0.lat != nil }.count
        HStack(spacing: 18) {
            Text("RELAY STATION").font(.system(size: 12, weight: .bold, design: .monospaced))
            if let e = model.engine {
                item("workspace", String(e.workspaceID.hexString.prefix(12)))
                item("station", String(e.stationID.hexString.prefix(12)))
            }
            HStack(spacing: 5) { StatusDot(color: model.listenStatus.hasPrefix("listening") ? Style.ok : Style.warn); item("api", model.port == 0 ? model.listenStatus : ":\(model.port)") }
            tunnelView
            Spacer()
            item("nodes", "\(s.nodes) (\(located) located)")
            item("records", "\(s.records)"); item("telemetry", "\(s.telemetry)"); item("rejected", "\(s.rejected)")
            item("utc", String(isoUTC(Int64(model.now.timeIntervalSince1970 * 1000)).dropFirst(11).prefix(8)))
            Button("Send…") { model.composeRecipient = nil; sheet = .compose }.controlSize(.small).keyboardShortcut("n")
            Button("Connect…") { sheet = .connect }.controlSize(.small)
            Button("Enroll…") { sheet = .enroll }.controlSize(.small)
        }.padding(.horizontal, 12).padding(.vertical, 7)
    }

    @ViewBuilder private var tunnelView: some View {
        HStack(spacing: 5) {
            switch model.tunnel {
            case .running(let u):
                StatusDot(color: Style.ok); item("tunnel", u.replacingOccurrences(of: "https://", with: ""))
                Button("Copy") { model.copy(u) }.controlSize(.mini)
            case .starting: StatusDot(color: Style.warn); item("tunnel", "starting")
            case .notInstalled: StatusDot(color: Style.bad); item("tunnel", "cloudflared not installed")
            case .failed(let why): StatusDot(color: Style.bad); item("tunnel", why)
            case .off: StatusDot(color: .gray); item("tunnel", "off")
            }
        }
    }

    private func item(_ k: String, _ v: String) -> some View {
        HStack(spacing: 4) { Text(k).font(Style.monoSmall).foregroundStyle(.secondary); Text(v).font(Style.mono).textSelection(.enabled) }
    }
}
