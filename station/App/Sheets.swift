import SwiftUI
import StationCore
import RelayKit
import RelayProtocol

struct EnrollSheet: View {
    @EnvironmentObject var model: StationModel
    @Environment(\.dismiss) var dismiss
    @State private var keyHex = ""
    @State private var role = 0
    @State private var blob = ""
    @State private var error = ""

    private let roles: [(String, UInt32)] = [("Member (transport, verify, evidence)", 0x13), ("Admin (adds contract approver)", 0x1B), ("Relay only (transport, verify)", 0x03)]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Enroll a device").font(.headline)
            Text("Paste the device's public COSE_Key (hex). The station signs an ENROLL as workspace authority and produces a provisioning blob to import on the device.").font(Style.monoSmall).foregroundStyle(.secondary)
            TextEditor(text: $keyHex).font(Style.mono).frame(height: 70).border(Color.secondary.opacity(0.4))
            Picker("Role", selection: $role) { ForEach(roles.indices, id: \.self) { Text(roles[$0].0).tag($0) } }
            HStack {
                Button("Create provisioning blob") {
                    switch model.enroll(keyHex: keyHex, roles: roles[role].1) { case .success(let b): blob = b; error = ""; case .failure(let e): blob = ""; error = "\(e)" }
                }.disabled(keyHex.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                if !error.isEmpty { Text(error).font(Style.monoSmall).foregroundStyle(Style.bad) }
            }
            if !blob.isEmpty {
                Text("Provisioning blob (\(blob.count) hex chars)").font(Style.heading)
                Text(blob).font(Style.monoSmall).textSelection(.enabled).padding(6).frame(maxWidth: .infinity, alignment: .leading).background(Color(nsColor: .controlBackgroundColor))
                Button("Copy blob") { model.copy(blob) }
            }
            HStack { Spacer(); Button("Close") { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(16).frame(width: 640)
    }
}

struct ConnectSheet: View {
    @EnvironmentObject var model: StationModel
    @Environment(\.dismiss) var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("How devices reach this station").font(.headline)
            if let e = model.engine {
                KV("workspace id", e.workspaceID.hexString); KV("station id", e.stationID.hexString)
                KV("station key", e.authority.coseKey.encoded.hexString)
            }
            Divider()
            KV("this Mac", model.localURL)
            ForEach(model.lanAddresses, id: \.self) { KV("LAN", "http://\($0):\(model.port)") }
            KV("tunnel", model.tunnelURL ?? tunnelNote)
            if let u = model.tunnelURL { Button("Copy tunnel URL") { model.copy(u) }.controlSize(.small) }
            Divider()
            Text("Authentication: every request carries X-Relay-Auth, an ES256 signature by an enrolled device key. Records are verified before storage. The quick-tunnel URL changes each time the app starts; LAN and this-Mac URLs do not. Full contract: station/API.md.")
                .font(Style.monoSmall).foregroundStyle(.secondary)
            HStack { Spacer(); Button("Close") { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(16).frame(width: 680)
    }

    private var tunnelNote: String {
        switch model.tunnel { case .notInstalled: "cloudflared not installed (brew install cloudflared)"; case .failed(let w): w; case .starting: "starting"; default: "off" }
    }
}

struct ComposeSheet: View {
    @EnvironmentObject var model: StationModel
    @Environment(\.dismiss) var dismiss
    @State private var kind: RL1.Kind = .alert
    @State private var recipient = ""
    @State private var text = ""
    @State private var result = ""
    @State private var failed = false

    private var members: [NodeRow] { model.snapshot.nodes.filter { $0.trust == .member } }
    private var remaining: Int { 800 - text.count }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Send from the station").font(.headline)
            Text("Signed by the station as workspace authority, so devices show it as official. It is queued here: phones receive it on their next sync and pass it to beacons over Bluetooth. This screen cannot tell you it was delivered.")
                .font(Style.monoSmall).foregroundStyle(.secondary)
            Picker("Type", selection: $kind) {
                Text("Alert (everyone, important)").tag(RL1.Kind.alert)
                Text("Broadcast (everyone)").tag(RL1.Kind.broadcast)
                Text("Direct (one device)").tag(RL1.Kind.direct)
            }.pickerStyle(.segmented)
            if kind == .direct {
                Picker("To", selection: $recipient) {
                    Text("Choose a device").tag("")
                    ForEach(members) { n in Text("\(shortID(n.deviceID))  \(n.platform)  \(n.lastMessageMs == nil ? "" : "last msg " + age(n.lastMessageMs, now: model.now) + " ago")").tag(n.id) }
                }
            }
            TextEditor(text: $text).font(Style.mono).frame(height: 110).border(Color.secondary.opacity(0.4))
            HStack {
                Text("\(remaining) characters left. Plain ASCII only; other characters become '?'.").font(Style.monoSmall).foregroundStyle(remaining < 0 ? Style.bad : .secondary)
                Spacer()
            }
            if !result.isEmpty { Text(result).font(Style.monoSmall).foregroundStyle(failed ? Style.bad : Style.ok) }
            HStack {
                Spacer()
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Send") { send() }.keyboardShortcut(.defaultAction)
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || remaining < 0 || (kind == .direct && recipient.isEmpty))
            }
        }
        .padding(16).frame(width: 600)
        .onAppear { if let r = model.composeRecipient { recipient = r; kind = .direct } }
    }

    private func send() {
        switch model.send(kind: kind, text: text, recipient: kind == .direct ? recipient : nil) {
        case .success: failed = false; result = "Queued at the station. Devices get it on their next sync."; text = ""
        case .failure(let e): failed = true; result = "\(e)"
        }
    }
}
