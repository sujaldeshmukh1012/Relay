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
