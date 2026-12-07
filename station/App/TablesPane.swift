import SwiftUI
import StationCore

struct TablesPane: View {
    @EnvironmentObject var model: StationModel
    let tab: DashboardView.Tab
    let filter: String
    @State private var nodeSort = [KeyPathComparator(\NodeRow.seenSort, order: .reverse)]
    @State private var messageSort = [KeyPathComparator(\MessageRow.seq, order: .reverse)]
    @State private var recordSort = [KeyPathComparator(\RecordRow.seq, order: .reverse)]
    @State private var telemetrySort = [KeyPathComparator(\TelemetryRow.seq, order: .reverse)]
    @State private var logSort = [KeyPathComparator(\LogRow.seq, order: .reverse)]
    @State private var apiSort = [KeyPathComparator(\ApiLogRow.seq, order: .reverse)]

    private func match(_ fields: String...) -> Bool { filter.isEmpty || fields.joined(separator: " ").localizedCaseInsensitiveContains(filter) }

    var body: some View {
        switch tab {
        case .nodes: nodes
        case .messages: messages
        case .records: records
        case .telemetry: telemetry
        case .log: log
        case .api: api
        }
    }

    private func bind<T: Hashable>(_ wrap: @escaping (T) -> Selection, _ unwrap: @escaping (Selection) -> T?) -> Binding<T?> {
        Binding(get: { model.selection.flatMap(unwrap) }, set: { model.selection = $0.map(wrap) })
    }

    private var nodes: some View {
        let rows = model.snapshot.nodes.filter { match($0.id, $0.platform, $0.trust.rawValue, $0.lastSource) }.sorted(using: nodeSort)
        return Table(rows, selection: bind({ .node($0) }, { if case .node(let v) = $0 { v } else { nil } }), sortOrder: $nodeSort) {
            TableColumn("Device", sortUsing: KeyPathComparator(\NodeRow.id)) { Text(shortID($0.deviceID)).font(Style.mono) }.width(min: 80, ideal: 90)
            TableColumn("Trust", sortUsing: KeyPathComparator(\NodeRow.trustName)) { Text($0.trust.rawValue).font(Style.mono).foregroundStyle($0.trust == .revoked ? Style.bad : ($0.trust == .unknown ? Style.warn : .primary)) }.width(min: 56, ideal: 64)
            TableColumn("Platform", sortUsing: KeyPathComparator(\NodeRow.platform)) { Text($0.platform).font(Style.mono) }.width(min: 80, ideal: 110)
            TableColumn("Seen", sortUsing: KeyPathComparator(\NodeRow.seenSort)) { Text(age($0.lastSeenMs, now: model.now)).font(Style.mono) }.width(min: 40, ideal: 50)
            TableColumn("Via", sortUsing: KeyPathComparator(\NodeRow.lastSource)) { Text($0.lastSource).font(Style.mono) }.width(min: 60, ideal: 80)
            TableColumn("Position", sortUsing: KeyPathComparator(\NodeRow.latSort)) { n in Text(n.lat.map { String(format: "%.5f, %.5f", $0, n.lon ?? 0) } ?? "").font(Style.mono) }.width(min: 130, ideal: 150)
            TableColumn("±m", sortUsing: KeyPathComparator(\NodeRow.accSort)) { Text($0.acc.map { String(format: "%.0f", $0) } ?? "").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Bat", sortUsing: KeyPathComparator(\NodeRow.batterySort)) { Text($0.battery.map { "\($0)%" } ?? "").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Rec/Rpt", sortUsing: KeyPathComparator(\NodeRow.records)) { Text("\($0.records)/\($0.telemetryReports)").font(Style.mono) }.width(min: 56, ideal: 70)
            TableColumn("Latest message", sortUsing: KeyPathComparator(\NodeRow.messageSort)) { n in Text(n.lastMessageMs.map { "\(age($0, now: model.now)) · \(n.lastMessage)" } ?? "").font(Style.mono).lineLimit(1) }
        }
    }

    private var messages: some View {
        let platform = Dictionary(uniqueKeysWithValues: model.snapshot.nodes.map { ($0.deviceID, $0.platform) })
        let rows = model.snapshot.messages.filter { match($0.originHex, $0.kind, $0.text, platform[$0.origin] ?? "") }.sorted(using: messageSort)
        return Table(rows, selection: bind({ .message($0) }, { if case .message(let v) = $0 { v } else { nil } }), sortOrder: $messageSort) {
            TableColumn("Received (UTC)", sortUsing: KeyPathComparator(\MessageRow.receivedMs)) { Text(fmtTime($0.receivedMs)).font(Style.mono) }.width(min: 150, ideal: 180)
            TableColumn("From", sortUsing: KeyPathComparator(\MessageRow.originHex)) { m in Text("\(shortID(m.origin)) \(platform[m.origin] ?? "")").font(Style.mono) }.width(min: 110, ideal: 150)
            TableColumn("Kind", sortUsing: KeyPathComparator(\MessageRow.kind)) { Text($0.kind).font(Style.mono).foregroundStyle($0.kind == "alert" ? Style.bad : .primary) }.width(min: 60, ideal: 70)
            TableColumn("To") { m in Text(m.audience.map { $0.map(shortID).joined(separator: " ") } ?? "everyone").font(Style.mono) }.width(min: 70, ideal: 100)
            TableColumn("Position") { m in Text(m.lat.flatMap { la in m.lon.map { String(format: "%.5f, %.5f", la, $0) } } ?? "").font(Style.mono) }.width(min: 130, ideal: 150)
            TableColumn("Message", sortUsing: KeyPathComparator(\MessageRow.text)) { Text($0.text.replacingOccurrences(of: "\n", with: " ")).font(Style.mono).lineLimit(1) }
        }
    }

    private var records: some View {
        let rows = model.snapshot.records.filter { match($0.objectID.hexString, $0.typeName, $0.origin.hexString, $0.via, $0.remote, $0.summary) }.sorted(using: recordSort)
        return Table(rows, selection: bind({ .record($0) }, { if case .record(let v) = $0 { v } else { nil } }), sortOrder: $recordSort) {
            TableColumn("#", sortUsing: KeyPathComparator(\RecordRow.seq)) { Text("\($0.seq)").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Received (UTC)", sortUsing: KeyPathComparator(\RecordRow.receivedMs)) { Text(fmtTime($0.receivedMs)).font(Style.mono) }.width(min: 150, ideal: 180)
            TableColumn("Type", sortUsing: KeyPathComparator(\RecordRow.typeName)) { Text($0.typeName).font(Style.mono) }.width(min: 80, ideal: 110)
            TableColumn("Origin", sortUsing: KeyPathComparator(\RecordRow.originHex)) { Text(shortID($0.origin)).font(Style.mono) }.width(min: 70, ideal: 80)
            TableColumn("Seq", sortUsing: KeyPathComparator(\RecordRow.sequence)) { Text("\($0.sequence)").font(Style.mono) }.width(min: 30, ideal: 40)
            TableColumn("Bytes", sortUsing: KeyPathComparator(\RecordRow.size)) { Text("\($0.size)").font(Style.mono) }.width(min: 40, ideal: 50)
            TableColumn("Via", sortUsing: KeyPathComparator(\RecordRow.via)) { Text($0.via).font(Style.mono) }.width(min: 40, ideal: 50)
            TableColumn("Content", sortUsing: KeyPathComparator(\RecordRow.summary)) { Text($0.summary).font(Style.mono).lineLimit(1) }
        }
    }

    private var telemetry: some View {
        let rows = model.snapshot.telemetry.filter { match($0.device.hexString, $0.platform, $0.remote) }.sorted(using: telemetrySort)
        return Table(rows, selection: bind({ .telemetry($0) }, { if case .telemetry(let v) = $0 { v } else { nil } }), sortOrder: $telemetrySort) {
            TableColumn("#", sortUsing: KeyPathComparator(\TelemetryRow.seq)) { Text("\($0.seq)").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Received (UTC)", sortUsing: KeyPathComparator(\TelemetryRow.receivedMs)) { Text(fmtTime($0.receivedMs)).font(Style.mono) }.width(min: 150, ideal: 180)
            TableColumn("Device", sortUsing: KeyPathComparator(\TelemetryRow.deviceHex)) { Text(shortID($0.device)).font(Style.mono) }.width(min: 70, ideal: 80)
            TableColumn("Platform", sortUsing: KeyPathComparator(\TelemetryRow.platform)) { Text($0.platform).font(Style.mono) }.width(min: 70, ideal: 100)
            TableColumn("Lat", sortUsing: KeyPathComparator(\TelemetryRow.latSort)) { Text(fmtCoord($0.lat)).font(Style.mono) }.width(min: 80, ideal: 100)
            TableColumn("Lon") { Text(fmtCoord($0.lon)).font(Style.mono) }.width(min: 80, ideal: 100)
            TableColumn("±m") { Text($0.acc.map { String(format: "%.0f", $0) } ?? "").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Bat", sortUsing: KeyPathComparator(\TelemetryRow.batterySort)) { Text($0.battery.map { "\($0)%" } ?? "").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Remote", sortUsing: KeyPathComparator(\TelemetryRow.remote)) { Text($0.remote).font(Style.mono) }
        }
    }

    private var log: some View {
        let rows = model.snapshot.log.filter { match($0.result, $0.detail, $0.remote, $0.objectID?.hexString ?? "", $0.via) }.sorted(using: logSort)
        return Table(rows, selection: bind({ .log($0) }, { if case .log(let v) = $0 { v } else { nil } }), sortOrder: $logSort) {
            TableColumn("#", sortUsing: KeyPathComparator(\LogRow.seq)) { Text("\($0.seq)").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Time (UTC)", sortUsing: KeyPathComparator(\LogRow.atMs)) { Text(fmtTime($0.atMs)).font(Style.mono) }.width(min: 150, ideal: 180)
            TableColumn("Result", sortUsing: KeyPathComparator(\LogRow.result)) { Text($0.result).font(Style.mono).foregroundStyle($0.result == "rejected" ? Style.bad : .primary) }.width(min: 60, ideal: 70)
            TableColumn("Code", sortUsing: KeyPathComparator(\LogRow.codeSort)) { Text($0.code.map(String.init) ?? "").font(Style.mono) }.width(min: 40, ideal: 50)
            TableColumn("Object") { Text($0.objectID.map(shortID) ?? "").font(Style.mono) }.width(min: 70, ideal: 80)
            TableColumn("Bytes", sortUsing: KeyPathComparator(\LogRow.bytes)) { Text("\($0.bytes)").font(Style.mono) }.width(min: 40, ideal: 50)
            TableColumn("Via", sortUsing: KeyPathComparator(\LogRow.via)) { Text($0.via).font(Style.mono) }.width(min: 40, ideal: 50)
            TableColumn("Remote", sortUsing: KeyPathComparator(\LogRow.remote)) { Text($0.remote).font(Style.mono) }.width(min: 100, ideal: 140)
            TableColumn("Detail", sortUsing: KeyPathComparator(\LogRow.detail)) { Text($0.detail).font(Style.mono).lineLimit(1) }
        }
    }

    private var api: some View {
        let rows = model.snapshot.api.filter { match($0.path, $0.method, $0.detail, $0.remote, "\($0.status)") }.sorted(using: apiSort)
        return Table(rows, selection: bind({ .api($0) }, { if case .api(let v) = $0 { v } else { nil } }), sortOrder: $apiSort) {
            TableColumn("#", sortUsing: KeyPathComparator(\ApiLogRow.seq)) { Text("\($0.seq)").font(Style.mono) }.width(min: 36, ideal: 44)
            TableColumn("Time (UTC)", sortUsing: KeyPathComparator(\ApiLogRow.atMs)) { Text(fmtTime($0.atMs)).font(Style.mono) }.width(min: 150, ideal: 180)
            TableColumn("Method", sortUsing: KeyPathComparator(\ApiLogRow.method)) { Text($0.method).font(Style.mono) }.width(min: 44, ideal: 54)
            TableColumn("Path", sortUsing: KeyPathComparator(\ApiLogRow.path)) { Text($0.path).font(Style.mono) }.width(min: 90, ideal: 120)
            TableColumn("Status", sortUsing: KeyPathComparator(\ApiLogRow.status)) { Text("\($0.status)").font(Style.mono).foregroundStyle($0.status >= 400 ? Style.bad : .primary) }.width(min: 44, ideal: 50)
            TableColumn("Device") { Text($0.device.map(shortID) ?? "").font(Style.mono) }.width(min: 70, ideal: 80)
            TableColumn("Remote", sortUsing: KeyPathComparator(\ApiLogRow.remote)) { Text($0.remote).font(Style.mono) }.width(min: 100, ideal: 140)
            TableColumn("Detail", sortUsing: KeyPathComparator(\ApiLogRow.detail)) { Text($0.detail).font(Style.mono).lineLimit(1) }
        }
    }
}
