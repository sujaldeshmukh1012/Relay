import SwiftUI
import RelayFabric
import RelayKit
import RelayBLE

/// Mesh viewpoint: this phone and every RELAY device it has really observed or authenticated.
/// Not a routing map: MIP-1 devices carry and forward objects when they meet (store-carry-forward); edges show real links only.
struct MeshView: View {
    enum LinkState { case live, inRange, known }
    struct Vertex: Identifiable { let id: String; let node: KnownNode; let state: LinkState }

    @EnvironmentObject var model: AppModel
    @State private var selected: String?
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var vertices: [Vertex] {
        let live = model.sessionState.isLive ? model.connectedBLE : nil
        let seen = Set(model.peers.filter { now.timeIntervalSince($0.lastSeen) < 20 }.map { $0.id.uuidString })
        let list = model.mesh.nodes.map { n -> Vertex in
            let st: LinkState = (n.bleUUID != nil && n.bleUUID == live) ? .live : (n.bleUUID.map { seen.contains($0) } ?? false) ? .inRange : .known
            return Vertex(id: n.id, node: n, state: st)
        }
        func rank(_ s: LinkState) -> Int { s == .live ? 0 : s == .inRange ? 1 : 2 }
        return list.sorted { (rank($0.state), $1.node.lastSeen) < (rank($1.state), $0.node.lastSeen) }
    }

    var body: some View {
        let v = vertices
        Screen(title: "Mesh") {
            summary(v)
            graphCard(v)
            if !v.isEmpty { nodeList(v) }
            carryCard
            explainer
        }
        .onReceive(timer) { now = $0 }
        .sheet(item: Binding(get: { selected.flatMap { id in v.first { $0.id == id } } }, set: { selected = $0?.id })) { vx in
            NodeDetailSheet(vertex: vx, now: now).environmentObject(model)
        }
    }

    // MARK: summary
    private func summary(_ v: [Vertex]) -> some View {
        HStack(spacing: 12) {
            MetricTile(value: "\(v.filter { $0.state == .live }.count)", label: "linked", icon: "link", tint: Theme.signal)
            MetricTile(value: "\(v.filter { $0.state == .inRange }.count)", label: "in range", icon: "dot.radiowaves.left.and.right", tint: Theme.accent)
            MetricTile(value: "\(v.count)", label: "known", icon: "point.3.connected.trianglepath.dotted", tint: Theme.info)
        }
    }

    // MARK: graph
    private func graphCard(_ v: [Vertex]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "Your mesh", trailing: model.scanning ? "scanning" : nil)
            Card(padding: 0) {
                VStack(spacing: 0) {
                    GeometryReader { geo in
                        let c = CGPoint(x: geo.size.width / 2, y: geo.size.height / 2)
                        let shown = Array(v.filter { $0.node.bleUUID != nil }.prefix(8))   // members never seen over Bluetooth stay in the list below, not on the graph
                        let r = min(geo.size.width, geo.size.height) / 2 - 52
                        let pts: [CGPoint] = shown.indices.map { i in
                            let a = -Double.pi / 2 + 2 * Double.pi * Double(i) / Double(max(shown.count, 1))
                            return CGPoint(x: c.x + CGFloat(cos(a)) * r, y: c.y + CGFloat(sin(a)) * r)
                        }
                        ZStack {
                            ForEach(Array(shown.enumerated()), id: \.element.id) { i, vx in
                                Path { p in p.move(to: c); p.addLine(to: pts[i]) }
                                    .stroke(edgeColor(vx.state), style: edgeStyle(vx.state))
                            }
                            // this phone
                            VStack(spacing: 4) {
                                ZStack {
                                    Circle().fill(Theme.hero).frame(width: 64, height: 64)
                                    Circle().stroke(Theme.signal, lineWidth: model.sessionState.isLive ? 3 : 1.5).frame(width: 72, height: 72)
                                    Image(systemName: "iphone").font(.system(size: 26)).foregroundColor(.white)
                                }
                                Text("This phone").font(.system(size: 11, weight: .semibold)).foregroundColor(Theme.textPrimary).padding(.horizontal, 6).padding(.vertical, 1).background(Theme.surface)
                            }.position(c)
                            ForEach(Array(shown.enumerated()), id: \.element.id) { i, vx in
                                Button { selected = vx.id } label: { nodeBadge(vx) }.buttonStyle(.plain).position(pts[i])
                            }
                            if shown.isEmpty {
                                Text(model.scanning ? "Scanning for RELAY devices…" : "No devices yet.\nStart a scan from Home.")
                                    .multilineTextAlignment(.center).font(.system(size: 13)).foregroundColor(Theme.textMuted).position(x: c.x, y: c.y + 78)
                            }
                        }
                    }.frame(height: 330)
                    Hairline()
                    HStack(spacing: 14) { legend("Live link", .live); legend("In range", .inRange); legend("Seen before", .known); Spacer() }.padding(12)
                }
            }
        }
    }

    private func edgeColor(_ s: LinkState) -> Color { s == .live ? Theme.signal : s == .inRange ? Theme.accent : Theme.textMuted.opacity(0.6) }
    private func edgeStyle(_ s: LinkState) -> StrokeStyle {
        s == .live ? StrokeStyle(lineWidth: 3.5, lineCap: .round) : s == .inRange ? StrokeStyle(lineWidth: 1.8, lineCap: .round, dash: [7, 6]) : StrokeStyle(lineWidth: 1.4, lineCap: .round, dash: [1.5, 6])
    }
    private func legend(_ t: String, _ s: LinkState) -> some View {
        HStack(spacing: 6) {
            Path { p in p.move(to: CGPoint(x: 0, y: 5)); p.addLine(to: CGPoint(x: 24, y: 5)) }.stroke(edgeColor(s), style: edgeStyle(s)).frame(width: 24, height: 10)
            Text(t).font(.system(size: 11)).foregroundColor(Theme.textSecondary)
        }
    }
    private func nodeBadge(_ vx: Vertex) -> some View {
        let tint = vx.state == .live ? Theme.signal : vx.state == .inRange ? Theme.accent : Theme.textMuted
        return VStack(spacing: 3) {
            ZStack {
                Circle().fill(Theme.surface).frame(width: 52, height: 52)
                Circle().stroke(tint, lineWidth: vx.state == .live ? 3 : 1.6).frame(width: 52, height: 52)
                Image(systemName: vx.node.bleUUID == nil ? "person.crop.circle" : "cpu").font(.system(size: 20)).foregroundColor(tint)
            }
            VStack(spacing: 1) {
                Text(title(vx.node)).font(.system(size: 11, weight: .semibold)).foregroundColor(Theme.textPrimary).lineLimit(1)
                Text(subtitle(vx)).font(.system(size: 10)).foregroundColor(Theme.textMuted).lineLimit(1)
            }.padding(.horizontal, 8).padding(.vertical, 3).background(Theme.surface).clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
    }
    private func title(_ n: KnownNode) -> String { n.name ?? (n.bleUUID == nil ? "Member \(n.shortID)" : "Device \(n.shortID)") }
    private func subtitle(_ vx: Vertex) -> String {
        switch vx.state {
        case .live: return "linked"
        case .inRange: return vx.node.lastRSSI.map { "\($0) dBm" } ?? "in range"
        case .known: return vx.node.lastSeen == .distantPast ? "not seen yet" : Friendly.ago(vx.node.lastSeen, now: now)
        }
    }

    // MARK: node list
    private func nodeList(_ v: [Vertex]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "Devices")
            Card(padding: 0) {
                VStack(spacing: 0) {
                    ForEach(Array(v.enumerated()), id: \.element.id) { i, vx in
                        Button { selected = vx.id } label: {
                            HStack(spacing: 12) {
                                Image(systemName: vx.node.bleUUID == nil ? "person.crop.circle" : "cpu").font(.system(size: 17)).foregroundColor(.white)
                                    .frame(width: 40, height: 40).background(vx.state == .live ? Theme.signal : vx.state == .inRange ? Theme.accent : Theme.textMuted).clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(title(vx.node)).font(.system(size: 16, weight: .semibold)).foregroundColor(Theme.textPrimary)
                                    HStack(spacing: 6) {
                                        Pill(text: vx.state == .live ? "Linked" : vx.state == .inRange ? "In range" : "Not in range", icon: nil, tint: vx.state == .live ? Theme.signal : vx.state == .inRange ? Theme.accent : Theme.info)
                                        if vx.node.deviceIDHex != nil { Pill(text: "Verified", icon: "checkmark.seal.fill", tint: Theme.supported) }
                                    }
                                }
                                Spacer()
                                if vx.state != .known { SignalBars(bars: Friendly.signal(vx.node.lastRSSI).bars) }
                                Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundColor(Theme.textMuted)
                            }.padding(14).contentShape(Rectangle())
                        }.buttonStyle(.plain)
                        if i < v.count - 1 { Hairline().padding(.leading, 66) }
                    }
                }
            }
        }
    }

    // MARK: carry-forward
    private var carryCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "Carried by this phone")
            Card {
                VStack(spacing: 0) {
                    KV(key: "Signed objects stored", value: "\(model.infra.storage?.objectCount ?? 0)")
                    Hairline()
                    KV(key: "Waiting for a peer", value: "\(model.infra.pendingTransfers)", note: "Objects this phone still has to hand over when it next meets a trusted device.")
                    Hairline()
                    KV(key: "Partly received", value: "\(model.infra.storage?.partialCount ?? 0)", note: "Interrupted transfers resume from where they stopped.")
                    Hairline()
                    KV(key: "Storage used", value: model.infra.storage.map { "\(Friendly.bytes($0.usedBytes)) of \(Friendly.bytes($0.maxBytes))" } ?? "unknown")
                    Hairline()
                    KV(key: "Totals across all sessions", value: "\(model.mesh.nodes.reduce(0) { $0 + $1.objectsSent }) sent · \(model.mesh.nodes.reduce(0) { $0 + $1.objectsStored }) received")
                }
            }
        }
    }
    private var explainer: some View {
        Text("How this works: RELAY devices carry signed data between each other whenever they meet. A phone can hand objects to a device, walk away, and another phone collects them later. Lines show real Bluetooth links this phone has seen. RELAY does not route messages across several hops.")
            .font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
    }
}

// MARK: - node detail

struct NodeDetailSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) var dismiss
    let vertex: MeshView.Vertex
    let now: Date
    private var n: KnownNode { model.mesh.nodes.first { $0.id == vertex.id } ?? vertex.node }
    private var peer: RelayBLECentral.DiscoveredPeer? { model.peers.first { $0.id.uuidString == n.bleUUID } }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HeroCard {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(vertex.state == .live ? "LINKED NOW" : vertex.state == .inRange ? "IN RANGE" : "NOT IN RANGE").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                            Text(n.name ?? (n.bleUUID == nil ? "Workspace member \(n.shortID)" : "RELAY device \(n.shortID)")).font(.system(size: 24, weight: .bold)).foregroundColor(.white)
                            if vertex.state == .live { let f = model.sessionState.friendly; Text("\(f.title). \(f.detail)").font(.system(size: 14)).foregroundColor(Theme.heroMuted); SessionStepper(stage: model.sessionState.stage).padding(.top, 6) }
                        }
                    }
                    Card {
                        VStack(spacing: 0) {
                            KV(key: "Trust", value: n.deviceIDHex != nil && n.authenticatedSessions > 0 ? "Verified workspace member" : n.bleUUID == nil ? "Member (credential on file)" : "Not verified yet", tint: n.authenticatedSessions > 0 ? Theme.supported : Theme.attention,
                               note: n.authenticatedSessions > 0 ? nil : "Trust is only established after a session verifies the device's signature and credential.")
                            if n.roles != nil { Hairline(); KV(key: "Roles", value: roleText(n.roles ?? 0)) }
                            Hairline()
                            KV(key: "Signal", value: vertex.state == .known ? "not in range" : "\(Friendly.signal(n.lastRSSI).label) · \(n.lastRSSI.map(String.init) ?? "?") dBm", note: "Signal strength, not distance.")
                            Hairline()
                            KV(key: "Last seen", value: n.lastSeen == .distantPast ? "never over Bluetooth" : Friendly.ago(n.lastSeen, now: now))
                            Hairline()
                            KV(key: "First seen", value: n.lastSeen == .distantPast ? "n/a" : n.firstSeen.formatted(date: .abbreviated, time: .shortened))
                        }
                    }
                    Card {
                        VStack(spacing: 0) {
                            KV(key: "Sessions", value: "\(n.sessions) (\(n.authenticatedSessions) verified)")
                            Hairline(); KV(key: "Objects sent to it", value: "\(n.objectsSent)")
                            Hairline(); KV(key: "Objects received from it", value: "\(n.objectsStored)")
                            Hairline(); KV(key: "Objects it refused", value: "\(n.objectsRejected)", tint: n.objectsRejected > 0 ? Theme.attention : nil)
                            Hairline(); KV(key: "Bytes sent / received", value: "\(Friendly.bytes(n.bytesSent)) / \(Friendly.bytes(n.bytesReceived))")
                            Hairline(); KV(key: "Last session ended", value: n.lastSessionEnd.map { Friendly.ago($0, now: now) } ?? "n/a", note: n.lastCloseReason.map { "Close code \($0)" })
                        }
                    }
                    if vertex.state == .live, let caps = model.peerCapabilitiesText.isEmpty ? nil : model.peerCapabilitiesText {
                        Card { VStack(alignment: .leading, spacing: 6) { Text("Capabilities negotiated").font(.system(size: 14, weight: .semibold)).foregroundColor(Theme.textPrimary); Text(caps).font(.system(size: 12, design: .monospaced)).foregroundColor(Theme.textSecondary) } }
                    }
                    Card {
                        VStack(spacing: 0) {
                            KV(key: "Device ID", value: n.deviceIDHex ?? "unknown until verified", mono: true)
                            Hairline(); KV(key: "Bluetooth ID (this phone only)", value: n.bleUUID ?? "none", mono: true)
                            if let t = n.tempIDHex { Hairline(); KV(key: "Advertised temp ID", value: t, mono: true, note: "Rotating and unauthenticated. Never used as identity.") }
                            if let c = n.capsLow16 { Hairline(); KV(key: "Advertised capability bits", value: String(format: "0x%04X", c), mono: true) }
                        }
                    }
                    actions
                }.padding(16)
            }
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle("Device").navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }

    @ViewBuilder private var actions: some View {
        if vertex.state == .live {
            Button("Disconnect") { model.disconnect(); dismiss() }.buttonStyle(SecondaryButtonStyle())
        } else if vertex.state == .inRange, let p = peer {
            Button("Connect and sync") { model.connect(p); dismiss() }.buttonStyle(PrimaryButtonStyle())
        } else {
            Button("Forget this device") { model.mesh.forget(n.id); dismiss() }.buttonStyle(SecondaryButtonStyle())
        }
    }
    private func roleText(_ r: UInt32) -> String {
        var t: [String] = []
        if r & 0x01 != 0 { t.append("Carry data") }; if r & 0x02 != 0 { t.append("Verify") }; if r & 0x04 != 0 { t.append("Workspace authority") }
        if r & 0x08 != 0 { t.append("Approve missions") }; if r & 0x10 != 0 { t.append("Provide evidence") }; if r & 0x20 != 0 { t.append("AI provider") }
        if r & 0x40 != 0 { t.append("Time authority") }; if r & 0x80 != 0 { t.append("Gateway") }
        return t.isEmpty ? "none" : t.joined(separator: ", ")
    }
}
