import SwiftUI
import RelayProtocol
import RelayKit

// MARK: - message codec (text rides inside the normal signed MESSAGE object; ASCII, at most 1024 bytes)

struct LiteMessage {
    enum Kind: String { case broadcast = "B", direct = "D", alert = "A" }
    let kind: Kind, ts: Int, text: String
    static func ascii(_ s: String) -> String { String(s.unicodeScalars.map { ($0.value >= 0x20 && $0.value <= 0x7e) || $0.value == 0x0a ? Character($0) : "?" }) }
    static func encode(_ kind: Kind, _ text: String) -> String { "RL1|\(kind.rawValue)|\(Int(Date().timeIntervalSince1970))|\(String(ascii(text).prefix(800)))" }
    static func parse(_ body: String) -> LiteMessage? {
        let p = body.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false)
        guard p.count == 4, p[0] == "RL1", let k = Kind(rawValue: String(p[1])), let ts = Int(p[2]) else { return nil }
        return LiteMessage(kind: k, ts: ts, text: String(p[3]))
    }
}

struct ChatItem: Identifiable {
    let id: Data, origin: Data, mine: Bool, audience: [Data]?, msg: LiteMessage, official: Bool, status: String
    var senderLabel: String { mine ? "You" : "Team member \(origin.hex.prefix(6).uppercased())" }
}

struct LiteMessagesView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var cloud: CloudRelay
    @AppStorage("lite.mode") private var mode = "general"
    @State private var tab = 0
    @State private var text = ""
    @State private var asAlert = true
    @State private var recipient: String?
    @State private var confirmAdmin = false
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    private var isAdmin: Bool { mode == "admin" }

    private func items() -> [ChatItem] {
        guard let node = model.node else { return [] }
        let st = Dictionary(model.messages.map { ($0.id, $0.status) }, uniquingKeysWith: { a, _ in a })
        return node.objects(ofType: .message).compactMap { o -> ChatItem? in
            guard let p = try? MessagePayload(payload: o.payload) else { return nil }
            let m = LiteMessage.parse(p.body) ?? LiteMessage(kind: .broadcast, ts: 0, text: p.body)
            let official = ((node.trust?.roles(of: o.origin) ?? 0) & 0x08) != 0 || (node.trust?.isAuthority(o.origin) ?? false)
            return ChatItem(id: o.objectID, origin: o.origin, mine: o.origin == node.deviceID, audience: o.envelope.audience, msg: m, official: official, status: st[o.objectID] ?? "")
        }.sorted { ($0.msg.ts, $0.id.hex) < ($1.msg.ts, $1.id.hex) }
    }
    private var recipients: [(id: String, label: String)] {
        model.mesh.nodes.compactMap { n in n.deviceIDHex.map { ($0, "Device \(n.shortID)" + (n.authenticatedSessions > 0 ? " (verified)" : "")) } }
    }

    var body: some View {
        let all = items()
        Screen(title: "Messages") {
            header
            Picker("", selection: $tab) { Text("Broadcast").tag(0); Text("Direct").tag(1) }.pickerStyle(.segmented)
            if tab == 0 { broadcast(all) } else { direct(all) }
        }
        .onReceive(timer) { now = $0 }
        .confirmationDialog("Switch to Admin mode?", isPresented: $confirmAdmin, titleVisibility: .visible) {
            Button("Yes, I am an admin") { mode = "admin"; asAlert = true }
            Button("Cancel", role: .cancel) {}
        } message: { Text("Admin mode lets you send IMPORTANT alerts to everyone. Other devices only show an alert as OFFICIAL if your team invite allows it.") }
    }

    // MARK: header
    private var header: some View {
        HeroCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text(isAdmin ? "ADMIN MODE" : "GENERAL MODE").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(isAdmin ? Color(hex: 0xFFD28B) : Theme.heroSignal)
                    Spacer()
                    Menu {
                        Button("General (everyone)") { mode = "general" }
                        Button("Admin (send important alerts)") { confirmAdmin = true }
                    } label: { Label("Mode", systemImage: "person.badge.key.fill").font(.footnote.weight(.semibold)).foregroundColor(Theme.heroAction) }
                }
                Text(model.sessionState.isLive ? "Connected: \(model.sessionState.friendly.title)" : model.peers.isEmpty ? "No devices nearby" : "\(model.peers.count) device\(model.peers.count == 1 ? "" : "s") nearby").font(.system(size: 22, weight: .bold)).foregroundColor(.white)
                Text(cloud.enabled ? cloud.status : "Cloud relay is off").font(.system(size: 13)).foregroundColor(Theme.heroMuted)
                if model.onDemoTeam { Text("This phone is not on your team yet. Open the Team tab and add your team invite first, otherwise nearby team devices will refuse it.").font(.system(size: 13, weight: .semibold)).foregroundColor(Color(hex: 0xFFD28B)) }
                HStack(spacing: 10) {
                    if model.onDemoTeam { EmptyView() } else if let p = model.peers.max(by: { $0.rssi < $1.rssi }), !model.sessionState.isLive {
                        Button("Connect and share") { model.connect(p) }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction))
                    } else if model.sessionState.isLive {
                        Button("Disconnect") { model.disconnect() }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction))
                    } else {
                        Button(model.scanning ? "Stop searching" : "Search for devices") { model.scanning ? model.stopScan() : model.startScan() }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction))
                    }
                }
            }
        }
    }

    // MARK: broadcast
    @ViewBuilder private func broadcast(_ all: [ChatItem]) -> some View {
        let bc = all.filter { $0.audience == nil }
        let alerts = bc.filter { $0.msg.kind == .alert }.reversed()
        let chat = bc.filter { $0.msg.kind != .alert }
        if !alerts.isEmpty {
            SectionTitle(text: "Important alerts", trailing: "\(alerts.count)")
            ForEach(Array(alerts)) { a in alertCard(a) }
        }
        composer(title: isAdmin ? "Send to everyone" : "Message everyone", placeholder: "Write a message for the whole team", kind: .broadcast, audience: nil, canAlert: isAdmin)
        SectionTitle(text: "Team messages", trailing: "\(chat.count)")
        if chat.isEmpty { Card { Text("No messages yet. Messages you send reach every team device you meet, and are passed on from phone to phone.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
        ForEach(chat.reversed()) { bubble($0) }
        note("Broadcast messages are not encrypted. Every team device that carries one can read it.")
    }
    private func alertCard(_ a: ChatItem) -> some View {
        Card {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundColor(a.official ? Theme.danger : Theme.attention)
                    Text(a.official ? "OFFICIAL ALERT" : "ALERT (sender not verified as admin)").font(.system(size: 12, weight: .heavy)).tracking(0.6).foregroundColor(a.official ? Theme.danger : Theme.attention)
                    Spacer(); Text(timeText(a.msg.ts)).font(.system(size: 11)).foregroundColor(Theme.textMuted)
                }
                Text(a.msg.text).font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary)
                Text("\(a.senderLabel)\(a.status.isEmpty ? "" : " · " + a.status)").font(.system(size: 11)).foregroundColor(Theme.textMuted)
            }
        }
    }

    // MARK: direct
    @ViewBuilder private func direct(_ all: [ChatItem]) -> some View {
        let me = model.node?.deviceID
        if recipients.isEmpty {
            Card { Text("No team devices known yet. Connect to a nearby device first. Once it is verified you can message it directly.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) }
        } else {
            Card {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Send to").font(.system(size: 13)).foregroundColor(Theme.textMuted)
                    Picker("Recipient", selection: Binding(get: { recipient ?? recipients.first?.id ?? "" }, set: { recipient = $0 })) { ForEach(recipients, id: \.id) { Text($0.label).tag($0.id) } }.pickerStyle(.menu)
                }
            }
            let rid = recipient ?? recipients.first?.id ?? ""
            let rdata = Data(hex: rid)
            composer(title: "Direct message", placeholder: "Write a private-addressed message", kind: .direct, audience: rdata.map { [$0] }, canAlert: false)
            let thread = all.filter { i in
                guard let aud = i.audience, let rdata else { return false }
                return (i.mine && aud.contains(rdata)) || (i.origin == rdata && me.map { aud.contains($0) } == true)
            }
            SectionTitle(text: "Conversation", trailing: "\(thread.count)")
            if thread.isEmpty { Card { Text("No messages with this device yet.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
            ForEach(thread.reversed()) { bubble($0) }
            note("Direct messages are addressed to one device and only that device shows them. Other team devices may still carry them, and they are not encrypted.")
        }
    }

    // MARK: pieces
    private func composer(title: String, placeholder: String, kind: LiteMessage.Kind, audience: [Data]?, canAlert: Bool) -> some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Text(title).font(.system(size: 16, weight: .semibold)).foregroundColor(Theme.textPrimary)
                TextField(placeholder, text: $text, axis: .vertical).lineLimit(1...4).textFieldStyle(.roundedBorder)
                if canAlert { Toggle("Send as IMPORTANT alert", isOn: $asAlert).tint(Theme.danger).font(.system(size: 14)) }
                Button { send(kind: (canAlert && asAlert) ? .alert : kind, audience: audience) } label: { Label((canAlert && asAlert) ? "Send alert" : "Send", systemImage: "paperplane.fill").frame(maxWidth: .infinity) }
                    .buttonStyle(PrimaryButtonStyle(tint: (canAlert && asAlert) ? Theme.danger : Theme.accent, fg: .white)).disabled(text.trimmingCharacters(in: .whitespaces).isEmpty).opacity(text.trimmingCharacters(in: .whitespaces).isEmpty ? 0.5 : 1)
            }
        }
    }
    private func bubble(_ i: ChatItem) -> some View {
        VStack(alignment: i.mine ? .trailing : .leading, spacing: 3) {
            Text(i.msg.text).font(.system(size: 16)).foregroundColor(i.mine ? Theme.onAccent : Theme.textPrimary).padding(.horizontal, 14).padding(.vertical, 10)
                .background(i.mine ? Theme.accent : Theme.surface).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).stroke(i.mine ? .clear : Theme.divider, lineWidth: 1))
            Text("\(i.senderLabel) · \(timeText(i.msg.ts))\(i.mine && !i.status.isEmpty ? " · " + i.status : "")").font(.system(size: 11)).foregroundColor(Theme.textMuted).multilineTextAlignment(i.mine ? .trailing : .leading)
        }.frame(maxWidth: .infinity, alignment: i.mine ? .trailing : .leading)
    }
    private func note(_ t: String) -> some View { Text(t).font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4) }
    private func timeText(_ ts: Int) -> String { ts == 0 ? "time unknown" : Friendly.ago(Date(timeIntervalSince1970: TimeInterval(ts)), now: now) }

    private func send(kind: LiteMessage.Kind, audience: [Data]?) {
        guard let node = model.node, node.trust != nil else { model.banner = "Join a team first: Team tab > Add team invite."; return }
        let body = text.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            _ = try node.createMessage(LiteMessage.encode(kind, body), audience: audience)
            model.note(kind == .alert ? "Sent an important alert" : audience == nil ? "Sent a message to everyone" : "Sent a direct message", icon: "paperplane.fill", tone: .signal)
            text = ""; model.refresh()
        } catch { model.banner = "\(error)" }
    }
}

// MARK: - Cloud relay screen

struct LiteCloudView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var cloud: CloudRelay
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    var body: some View {
        Screen(title: "Cloud relay") {
            HeroCard {
                VStack(alignment: .leading, spacing: 8) {
                    Text(cloud.meshAlone ? "MESH ALONE" : "MESH ACTIVE").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                    Text(cloud.enabled ? cloud.status : "Cloud relay is off").font(.system(size: 22, weight: .bold)).foregroundColor(.white)
                    Text(cloud.detail).font(.system(size: 14)).foregroundColor(Theme.heroMuted)
                    HStack(spacing: 8) { Pill(text: cloud.online ? "Internet on" : "No internet", icon: cloud.online ? "wifi" : "wifi.slash", tint: cloud.online ? Theme.heroSignal : Theme.heroMuted); if cloud.busy { Pill(text: "Working…", icon: "arrow.triangle.2.circlepath", tint: Theme.heroSignal) } }
                    Button("Sync with cloud now") { cloud.syncNow() }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction)).disabled(!cloud.online || !cloud.configured)
                }
            }
            HStack(spacing: 12) {
                MetricTile(value: "\(cloud.totalPushed)", label: "sent to cloud", icon: "icloud.and.arrow.up.fill", tint: Theme.signal)
                MetricTile(value: "\(cloud.totalPulled)", label: "from cloud", icon: "icloud.and.arrow.down.fill", tint: Theme.accent)
            }
            Card {
                VStack(alignment: .leading, spacing: 0) {
                    Toggle("Use the cloud when the mesh is not enough", isOn: $cloud.enabled).tint(Theme.signal).padding(.vertical, 6)
                    Hairline(); KV(key: "Last sent", value: cloud.lastPush.map { Friendly.ago($0, now: now) } ?? "never")
                    Hairline(); KV(key: "Last checked", value: cloud.lastPull.map { Friendly.ago($0, now: now) } ?? "never")
                    Hairline(); KV(key: "Cloud project", value: cloud.configured ? "Firebase (Firestore)" : "not set up", tint: cloud.configured ? nil : Theme.attention)
                }
            }
            if let e = cloud.lastError { Card { Text(e).font(.system(size: 13)).foregroundColor(Theme.danger) } }
            SectionTitle(text: "How it works")
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    step("1", "The mesh comes first.", "Phones pass messages to each other over Bluetooth. No internet needed.")
                    step("2", "No other device nearby?", "After a few seconds alone, this phone backs its messages up to the cloud.")
                    step("3", "Far away but online?", "A phone with internet fetches everything from the cloud and stores it.")
                    step("4", "Then Bluetooth takes over.", "That phone passes the messages on to devices around it that have no internet.")
                }
            }
            Text("The cloud is only a courier. Every item is signed, so a phone accepts it only from your team, exactly as over Bluetooth. Messages are not encrypted.").font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
        }
        .onReceive(timer) { now = $0 }
    }
    private func step(_ n: String, _ t: String, _ d: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(n).font(.system(size: 14, weight: .bold)).foregroundColor(.white).frame(width: 26, height: 26).background(Theme.signal).clipShape(Circle())
            VStack(alignment: .leading, spacing: 2) { Text(t).font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary); Text(d).font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
        }
    }
}
