import SwiftUI
import RelayProtocol
import RelayKit

// MARK: - message codec (rides inside the normal signed MESSAGE object; ASCII, at most 1024 bytes)
//   RL1|B|epoch|text   broadcast        RL1|A|epoch|text   important alert (admins)
//   RL1|D|epoch|text   direct reply     RL1|H|epoch|need=a,b;people=n;lat=..;lon=..;acc=..;bat=..;note=...   help request

struct LiteMessage {
    enum Kind: String { case broadcast = "B", alert = "A", direct = "D", help = "H" }
    let kind: Kind, ts: Int, text: String
    static func ascii(_ s: String) -> String { String(s.unicodeScalars.map { ($0.value >= 0x20 && $0.value <= 0x7e) || $0.value == 0x0a ? Character($0) : "?" }) }
    static func encode(_ kind: Kind, _ text: String) -> String { "RL1|\(kind.rawValue)|\(Int(Date().timeIntervalSince1970))|\(String(ascii(text).prefix(800)))" }
    static func parse(_ body: String) -> LiteMessage? {
        let p = body.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false)
        guard p.count == 4, p[0] == "RL1", let k = Kind(rawValue: String(p[1])), let ts = Int(p[2]) else { return nil }
        return LiteMessage(kind: k, ts: ts, text: String(p[3]))
    }
}

struct HelpRequest {
    var needs: [String] = [], people = 1, lat: Double?, lon: Double?, acc: Double?, battery: Int?, note = ""
    var encoded: String {
        var f = ["need=" + needs.joined(separator: ","), "people=\(people)"]
        if let lat, let lon { f.append(String(format: "lat=%.5f", lat)); f.append(String(format: "lon=%.5f", lon)) }
        if let acc { f.append(String(format: "acc=%.0f", acc)) }
        if let battery { f.append("bat=\(battery)") }
        f.append("note=" + note.replacingOccurrences(of: "\n", with: " "))
        return f.joined(separator: ";")
    }
    static func parse(_ t: String) -> HelpRequest {
        var h = HelpRequest()
        let noteRange = t.range(of: "note="); if let r = noteRange { h.note = String(t[r.upperBound...]) }
        let head = noteRange.map { String(t[..<$0.lowerBound]) } ?? t
        for part in head.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false); guard kv.count == 2 else { continue }
            let v = String(kv[1])
            switch kv[0] { case "need": h.needs = v.split(separator: ",").map(String.init); case "people": h.people = Int(v) ?? 1
            case "lat": h.lat = Double(v); case "lon": h.lon = Double(v); case "acc": h.acc = Double(v); case "bat": h.battery = Int(v); default: break }
        }
        return h
    }
}

struct ChatItem: Identifiable {
    let id: Data, origin: Data, mine: Bool, audience: [Data]?, msg: LiteMessage, fromAdmin: Bool, status: String
    var senderLabel: String { mine ? "You" : "\(fromAdmin ? "Admin" : "Team member") \(origin.hex.prefix(6).uppercased())" }
}

struct LiteMessagesView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var station: StationLink
    @EnvironmentObject var mesh: AutoMesh
    @State private var tab = 0
    @State private var text = ""
    @State private var asAlert = true
    @State private var attachLocation = false
    @State private var needs: Set<String> = []
    @State private var people = 1
    @State private var includeLocation = false
    @State private var replyText: [Data: String] = [:]
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    private static let needChoices = ["Medical", "Water", "Food", "Shelter", "Rescue"]

    // MARK: roles
    private var trust: WorkspaceTrust? { model.node?.trust }
    private func isAdmin(_ id: Data) -> Bool { guard let t = trust else { return false }; return t.isAuthority(id) || (t.roles(of: id) & 0x08) != 0 }
    private var meAdmin: Bool { model.node.map { isAdmin($0.deviceID) } ?? false }
    private var adminIDs: [Data] {
        guard let t = trust, let me = model.node?.deviceID else { return [] }
        var s = Set(t.authorities.keys); for (id, m) in t.members where (m.roles & 0x08) != 0 { s.insert(id) }
        s.remove(me); return Array(s)
    }

    private func items() -> [ChatItem] {
        guard let node = model.node else { return [] }
        let st = Dictionary(model.messages.map { ($0.id, $0.status) }, uniquingKeysWith: { a, _ in a })
        let me = node.deviceID
        return node.objects(ofType: .message).compactMap { o -> ChatItem? in
            guard let p = try? MessagePayload(payload: o.payload), let m = LiteMessage.parse(p.body) else { return nil }
            let fromAdmin = isAdmin(o.origin)
            let aud = o.envelope.audience
            let mine = o.origin == me
            // what a device is allowed to show: broadcasts and alerts only from admins; direct messages only if an admin is on one end
            if aud == nil { guard fromAdmin else { return nil } }
            else if !mine { guard aud?.contains(me) == true, fromAdmin || meAdmin else { return nil } }
            return ChatItem(id: o.objectID, origin: o.origin, mine: mine, audience: aud, msg: m, fromAdmin: fromAdmin, status: st[o.objectID] ?? "")
        }.sorted { ($0.msg.ts, $0.id.hex) < ($1.msg.ts, $1.id.hex) }
    }

    var body: some View {
        let all = items()
        Screen(title: "Messages") {
            header
            Picker("", selection: $tab) { Text("Alerts").tag(0); Text(meAdmin ? "Help requests" : "Ask for help").tag(1) }.pickerStyle(.segmented)
            if tab == 0 { updates(all) } else if meAdmin { inbox(all) } else { help(all) }
        }
        .onReceive(timer) { now = $0 }
    }

    // MARK: header
    private var header: some View {
        HeroCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text(meAdmin ? "YOU ARE AN ADMIN" : "YOU ARE A TEAM MEMBER").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(meAdmin ? Color(hex: 0xFFD28B) : Theme.heroSignal)
                    Spacer()
                    Pill(text: model.sessionState.isLive ? "Sharing" : "\(model.peers.count) nearby", icon: "dot.radiowaves.left.and.right", tint: Theme.heroSignal)
                }
                Text(mesh.enabled ? mesh.status : "Mesh sharing is off").font(.system(size: 20, weight: .bold)).foregroundColor(.white)
                Text(station.enabled ? station.status : "Station link is off").font(.system(size: 13)).foregroundColor(Theme.heroMuted)
                Toggle(isOn: $mesh.enabled) { Text("Share with nearby devices").font(.system(size: 14, weight: .semibold)).foregroundColor(.white) }.tint(Theme.heroSignal)
                Text("Voluntary. While this is on, your phone passes messages to and from nearby team devices on its own. Turn it off any time.").font(.system(size: 12)).foregroundColor(Theme.heroMuted)
                if model.onDemoTeam { Text("Not on your team yet. Open the Team tab and add your invite.").font(.system(size: 13, weight: .semibold)).foregroundColor(Color(hex: 0xFFD28B)) }
                Button("Share now") { mesh.syncSoon(); station.syncNow() }.font(.footnote.weight(.semibold)).foregroundColor(Theme.heroAction)
            }
        }
    }

    // MARK: alerts and broadcasts
    @ViewBuilder private func updates(_ all: [ChatItem]) -> some View {
        let bc = all.filter { $0.audience == nil }
        let alerts = bc.filter { $0.msg.kind == .alert }.reversed()
        let chat = bc.filter { $0.msg.kind != .alert }
        if meAdmin {
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Broadcast to everyone").font(.system(size: 16, weight: .semibold)).foregroundColor(Theme.textPrimary)
                    TextField("Write an update or instruction", text: $text, axis: .vertical).lineLimit(1...4).textFieldStyle(.roundedBorder)
                    VoiceBar(text: $text)
                    Toggle("IMPORTANT alert", isOn: $asAlert).tint(Theme.danger).font(.system(size: 14))
                    Toggle("Include my location", isOn: $attachLocation).tint(Theme.signal).font(.system(size: 14))
                        .onChange(of: attachLocation) { on in if on { model.telemetry.enableLocation() } }
                    Button { sendBroadcast() } label: { Label(asAlert ? "Send alert" : "Send broadcast", systemImage: "megaphone.fill").frame(maxWidth: .infinity) }
                        .buttonStyle(PrimaryButtonStyle(tint: asAlert ? Theme.danger : Theme.accent, fg: .white)).disabled(text.trimmingCharacters(in: .whitespaces).isEmpty).opacity(text.trimmingCharacters(in: .whitespaces).isEmpty ? 0.5 : 1)
                    Text("Only admins can broadcast. Every team device that meets this one will pass it on, and other admins can broadcast too.").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                }
            }
        } else {
            Card { Text("Only admins can broadcast alerts and instructions. You will receive them here automatically as your phone meets other team devices.").font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
        }
        if !alerts.isEmpty { SectionTitle(text: "Important alerts", trailing: "\(alerts.count)"); ForEach(Array(alerts)) { alertCard($0) } }
        SectionTitle(text: "Updates from admins", trailing: "\(chat.count)")
        if chat.isEmpty { Card { Text("Nothing yet.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
        ForEach(chat.reversed()) { bubble($0) }
        note("Messages are signed so you know which admin sent them, but they are not encrypted.")
    }
    private func alertCard(_ a: ChatItem) -> some View {
        Card {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundColor(Theme.danger)
                    Text("OFFICIAL ALERT").font(.system(size: 12, weight: .heavy)).tracking(0.6).foregroundColor(Theme.danger)
                    Spacer(); Text(timeText(a.msg.ts)).font(.system(size: 11)).foregroundColor(Theme.textMuted)
                }
                Text(a.msg.text).font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary)
                Text("\(a.senderLabel)\(a.status.isEmpty ? "" : " · " + a.status)").font(.system(size: 11)).foregroundColor(Theme.textMuted)
            }
        }
    }

    // MARK: member: ask for help
    @ViewBuilder private func help(_ all: [ChatItem]) -> some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Text("Ask an admin for help").font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary)
                Text("Only admins receive this. It is passed along from device to device until it reaches them.").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                Text("What do you need?").font(.system(size: 13)).foregroundColor(Theme.textMuted)
                FlowChips(items: Self.needChoices, selected: $needs)
                Stepper("People with you: \(people)", value: $people, in: 1...200)
                TextField("Anything else the admin should know", text: $text, axis: .vertical).lineLimit(1...4).textFieldStyle(.roundedBorder)
                VoiceBar(text: $text)
                Toggle("Include my location", isOn: $includeLocation).tint(Theme.signal)
                    .onChange(of: includeLocation) { on in if on { model.telemetry.enableLocation() } }
                if includeLocation, let l = model.telemetry.location { Text(String(format: "Will share %.5f, %.5f (about %.0f m accuracy)", l.coordinate.latitude, l.coordinate.longitude, l.horizontalAccuracy)).font(.system(size: 12)).foregroundColor(Theme.textMuted) }
                else if includeLocation { Text("Waiting for a location fix. Allow location when asked.").font(.system(size: 12)).foregroundColor(Theme.attention) }
                Button { sendHelp() } label: { Label("Send help request", systemImage: "cross.case.fill").frame(maxWidth: .infinity) }
                    .buttonStyle(PrimaryButtonStyle(tint: Theme.danger, fg: .white)).disabled(needs.isEmpty).opacity(needs.isEmpty ? 0.5 : 1)
            }
        }
        let thread = all.filter { $0.audience != nil }
        SectionTitle(text: "Your requests and replies", trailing: "\(thread.count)")
        if thread.isEmpty { Card { Text("No requests yet.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
        ForEach(thread.reversed()) { i in
            if i.msg.kind == .help { helpCard(i, showReply: false) } else { bubble(i) }
        }
        note("Requests are addressed to admins only. Other devices may carry them onward but will not show them. They are not encrypted.")
    }

    // MARK: admin: help request inbox
    @ViewBuilder private func inbox(_ all: [ChatItem]) -> some View {
        let reqs = all.filter { $0.msg.kind == .help && !$0.mine }.reversed()
        SectionTitle(text: "Help requests", trailing: "\(reqs.count)")
        if reqs.isEmpty { Card { Text("No help requests yet. Requests from team members arrive here automatically as devices pass them along.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
        ForEach(Array(reqs)) { r in
            helpCard(r, showReply: true)
            ForEach(all.filter { $0.msg.kind == .direct && $0.mine && ($0.audience?.contains(r.origin) ?? false) }.suffix(3)) { bubble($0) }
        }
    }
    private func helpCard(_ i: ChatItem, showReply: Bool) -> some View {
        let h = HelpRequest.parse(i.msg.text)
        return Card {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label(i.mine ? "Your help request" : "Help request", systemImage: "cross.case.fill").font(.system(size: 14, weight: .bold)).foregroundColor(Theme.danger)
                    Spacer(); Text(timeText(i.msg.ts)).font(.system(size: 11)).foregroundColor(Theme.textMuted)
                }
                if !h.needs.isEmpty { HStack(spacing: 6) { ForEach(h.needs, id: \.self) { Pill(text: $0, tint: Theme.danger) } } }
                KV(key: "People", value: "\(h.people)")
                if let lat = h.lat, let lon = h.lon {
                    KV(key: "Location", value: String(format: "%.5f, %.5f", lat, lon), mono: true, note: h.acc.map { "About \(Int($0)) m accuracy" })
                    if let url = URL(string: "http://maps.apple.com/?ll=\(lat),\(lon)&q=Help%20request") { Link(destination: url) { Label("Open in Maps", systemImage: "map.fill").frame(maxWidth: .infinity) }.buttonStyle(SecondaryButtonStyle()) }
                } else { KV(key: "Location", value: "not shared") }
                if let b = h.battery { KV(key: "Their battery", value: "\(b)%", tint: b < 20 ? Theme.danger : nil) }
                if !h.note.isEmpty { Text(h.note).font(.system(size: 14)).foregroundColor(Theme.textPrimary) }
                Text("\(i.senderLabel)\(i.status.isEmpty ? "" : " · " + i.status)").font(.system(size: 11)).foregroundColor(Theme.textMuted)
                if showReply {
                    TextField("Reply to this person", text: Binding(get: { replyText[i.origin] ?? "" }, set: { replyText[i.origin] = $0 })).textFieldStyle(.roundedBorder)
                    Button("Send reply") { reply(to: i.origin) }.buttonStyle(SecondaryButtonStyle()).disabled((replyText[i.origin] ?? "").trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }

    // MARK: bits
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

    // MARK: sending
    private func create(_ kind: LiteMessage.Kind, _ body: String, audience: [Data]?, label: String) {
        guard let node = model.node, node.trust != nil, !model.onDemoTeam else { model.banner = "Add your team invite first: Team tab > Add team invite."; return }
        do {
            _ = try node.createMessage(LiteMessage.encode(kind, body), audience: audience)
            model.note(label, icon: "paperplane.fill", tone: .signal); mesh.syncSoon(); model.refresh()
        } catch { model.banner = "\(error)" }
    }
    private func sendBroadcast() {
        var body = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if attachLocation, let l = model.telemetry.location { body += String(format: "\nLocation: %.5f, %.5f", l.coordinate.latitude, l.coordinate.longitude) }
        create(asAlert ? .alert : .broadcast, body, audience: nil, label: asAlert ? "Sent an important alert to everyone" : "Sent a broadcast to everyone")
        text = ""
    }
    private func sendHelp() {
        guard !adminIDs.isEmpty else { model.banner = "No admin is known yet. Sync with a nearby device or the station first."; return }
        var h = HelpRequest(); h.needs = Self.needChoices.filter { needs.contains($0) }.map { $0.lowercased() }; h.people = people; h.note = text
        if includeLocation, let l = model.telemetry.location { h.lat = l.coordinate.latitude; h.lon = l.coordinate.longitude; h.acc = l.horizontalAccuracy }
        let b = model.telemetry.batteryLevel; if b >= 0 { h.battery = Int((b * 100).rounded()) }
        create(.help, h.encoded, audience: adminIDs, label: "Sent a help request to the admins")
        needs = []; text = ""; people = 1
    }
    private func reply(to origin: Data) {
        let t = (replyText[origin] ?? "").trimmingCharacters(in: .whitespacesAndNewlines); guard !t.isEmpty else { return }
        create(.direct, t, audience: [origin], label: "Replied to a help request"); replyText[origin] = ""
    }
}

/// Simple wrapping chip row for choosing needs.
struct FlowChips: View {
    let items: [String]; @Binding var selected: Set<String>
    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 92), spacing: 8)], alignment: .leading, spacing: 8) {
            ForEach(items, id: \.self) { n in
                Button { if selected.contains(n) { selected.remove(n) } else { selected.insert(n) } } label: {
                    Text(n).font(.system(size: 14, weight: .semibold)).frame(maxWidth: .infinity, minHeight: 38)
                        .foregroundColor(selected.contains(n) ? .white : Theme.accent).background(selected.contains(n) ? Theme.danger : Theme.accentSoft).clipShape(Capsule())
                }.buttonStyle(.plain)
            }
        }
    }
}
