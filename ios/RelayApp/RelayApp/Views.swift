import SwiftUI
import RelayProtocol
import RelayFabric
import RelayStore
import RelayProsp
import RelayKit
import RelayBLE
import RelayConformance

// MARK: - shared bits

struct BannerView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        if let b = model.banner {
            HStack { Image(systemName: "exclamationmark.triangle.fill"); Text(b).font(.footnote); Spacer(); Button("Dismiss") { model.banner = nil } }
                .padding(8).background(Color.orange.opacity(0.2))
        }
    }
}

func stateColor(_ s: ResultState) -> Color {
    switch s { case .supported: return .green; case .blocked: return .red; case .incomplete: return .orange; case .conflicted: return .purple; case .stale: return .yellow; case .unsupported, .invalid: return .gray }
}
func valueColor(_ v: VerificationValue) -> Color { stateColor(ResultState(v)) }

struct StatusIcon: View {
    let s: InitStep.Status
    var body: some View {
        switch s {
        case .ok: Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
        case .warning: Image(systemName: "exclamationmark.circle.fill").foregroundColor(.orange)
        case .failed: Image(systemName: "xmark.octagon.fill").foregroundColor(.red)
        case .running: ProgressView()
        case .skipped: Image(systemName: "minus.circle").foregroundColor(.gray)
        case .pending: Image(systemName: "circle").foregroundColor(.gray)
        }
    }
}

// MARK: - 1 Infrastructure

struct InfrastructureView: View {
    @EnvironmentObject var model: AppModel
    @State private var blob = ""
    @State private var showImport = false

    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                BannerView()
                List {
                    Section("State") {
                        row("Infrastructure", "\(model.infra.state)")
                        row("Protocol", model.infra.protocolVersion)
                        row("Device ID", String(model.infra.deviceID.prefix(24)) + (model.infra.deviceID.isEmpty ? "" : "…"))
                        row("Workspace", model.infra.workspaceTrusted ? String(model.infra.workspaceID.prefix(16)) + "… (policy epoch \(model.infra.policyEpoch))" : "none pinned")
                        row("Bluetooth", model.infra.bluetooth.rawValue)
                        row("Internet (informational)", model.infra.internet)
                        row("Storage", model.infra.storage.map { "\($0.objectCount) objects, \($0.usedBytes)/\($0.maxBytes) B" + ($0.constrained ? " (constrained)" : "") } ?? "unknown")
                        row("Verification capability", model.infra.verificationReady ? "ready" : "not ready")
                        row("AI availability", model.infra.ai)
                        row("Pending transfers", "\(model.infra.pendingTransfers)")
                    }
                    Section("Initialisation (automatic, offline)") {
                        ForEach(model.infra.steps) { s in
                            HStack(alignment: .top) { StatusIcon(s: s.status); VStack(alignment: .leading) { Text(s.title).font(.subheadline); if !s.detail.isEmpty { Text(s.detail).font(.caption).foregroundColor(.secondary) } } }
                        }
                    }
                    if !model.infra.errors.isEmpty { Section("Errors") { ForEach(model.infra.errors, id: \.self) { Text($0).font(.caption).foregroundColor(.red) } } }
                    Section("Workspace trust") {
                        Button("Import provisioning blob (pin authority + credential)") { showImport = true }
                        if let n = model.node, let t = n.trust {
                            Stepper("Workspace epoch: \(t.currentEpoch)", value: Binding(get: { Int(t.currentEpoch) }, set: { model.setEpoch(UInt64(max(0, $0))) }))
                        }
                        if let n = model.node {
                            VStack(alignment: .leading) { Text("Public COSE_Key (give this to the workspace authority tool)").font(.caption); Text(n.identity.coseKey.encoded.hex).font(.system(size: 10, design: .monospaced)).textSelection(.enabled) }
                        }
                    }
                    Section { Button("Re-run initialisation") { model.runInit() } }
                }
            }
            .navigationTitle("Infrastructure")
            .sheet(isPresented: $showImport) {
                NavigationView {
                    Form {
                        Text("Paste the hex printed by `relay-tool provision-blob`. Verify the workspace ID and authority fingerprint through your invitation channel before accepting.").font(.footnote)
                        TextEditor(text: $blob).font(.system(size: 11, design: .monospaced)).frame(minHeight: 160)
                        Button("Accept and pin") { model.importTrust(hex: blob.trimmingCharacters(in: .whitespacesAndNewlines)); showImport = false }
                    }.navigationTitle("Import trust").toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { showImport = false } } }
                }
            }
        }
    }
    func row(_ k: String, _ v: String) -> some View { HStack { Text(k).foregroundColor(.secondary); Spacer(); Text(v).multilineTextAlignment(.trailing).font(.footnote) } }
}

// MARK: - 2 Nearby devices

struct NearbyView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                BannerView()
                List {
                    Section("Session") {
                        HStack { Text("Link"); Spacer(); Text(model.linkState) }
                        HStack { Text("Session state"); Spacer(); Text("\(model.sessionState)") }
                        if let p = model.connectedPeerID { HStack { Text("Peer"); Spacer(); Text(p.prefix(16) + "…").font(.system(size: 11, design: .monospaced)) } }
                        HStack { Text("Peer trusted in workspace"); Spacer(); Text(model.connectedPeerTrusted ? "yes (credential verified)" : "no / unknown") }
                        if !model.peerCapabilitiesText.isEmpty { Text("Capabilities: " + model.peerCapabilitiesText).font(.caption) }
                        HStack {
                            Button(model.scanning ? "Stop scan" : "Scan for RELAY devices") { model.scanning ? model.stopScan() : model.startScan() }
                            Spacer()
                            Button("Disconnect") { model.disconnect() }.disabled(model.sessionState == .disconnected)
                        }
                    }
                    Section("Nearby (service UUID \(RelayConstants.serviceUUID.prefix(8))…)") {
                        if model.peers.isEmpty { Text(model.scanning ? "Scanning… (needs a physical RELAY peripheral; none are visible in the Simulator)" : "Not scanning").font(.footnote).foregroundColor(.secondary) }
                        ForEach(model.peers) { p in
                            VStack(alignment: .leading, spacing: 2) {
                                HStack { Text(p.name ?? "unnamed").bold(); Spacer(); Text("\(p.rssi) dBm").font(.caption) }
                                Text(p.id.uuidString).font(.system(size: 10, design: .monospaced))
                                if let h = p.hint { Text("hint (unauthenticated): major \(h.major), temp-id \(h.temporaryIDPrefix.hex), caps 0x\(String(h.capabilityLow16, radix: 16))").font(.caption2).foregroundColor(.secondary) }
                                else { Text("no service-data hint (not required to connect)").font(.caption2).foregroundColor(.secondary) }
                                Text("Trust: unknown until HELLO + AUTH complete").font(.caption2)
                                Button("Connect") { model.connect(p) }.buttonStyle(.bordered)
                            }
                        }
                    }
                }
            }.navigationTitle("Nearby devices")
        }
    }
}

// MARK: - 3 Communication

struct CommunicationView: View {
    @EnvironmentObject var model: AppModel
    @State private var text = ""
    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                BannerView()
                List {
                    Section("Send") {
                        HStack { TextField("ASCII message (max 1024 bytes)", text: $text); Button("Create") { model.sendMessage(text); text = "" }.disabled(text.isEmpty) }
                        Text("Messages are signed, stored durably, and offered to the next authenticated peer. A relay ACK means 'durably stored by that peer', never 'delivered to the destination'.").font(.caption2).foregroundColor(.secondary)
                    }
                    Section("Messages (sent and received)") {
                        if model.messages.isEmpty { Text("none").foregroundColor(.secondary) }
                        ForEach(model.messages) { m in
                            VStack(alignment: .leading) {
                                HStack { Text(m.mine ? "me" : m.origin).font(.caption.bold()); Spacer(); Text(m.id.hex.prefix(10) + "…").font(.system(size: 10, design: .monospaced)) }
                                Text(m.body)
                                Text(m.status).font(.caption2).foregroundColor(.secondary)
                            }
                        }
                    }
                    Section("Pending / recorded transfers") {
                        if model.transfers.isEmpty { Text("none").foregroundColor(.secondary) }
                        ForEach(model.transfers) { t in HStack { Text(t.object).font(.system(size: 11, design: .monospaced)); Spacer(); Text("\(t.peer)  \(t.state)").font(.caption) } }
                    }
                }
            }.navigationTitle("Communication")
        }
    }
}

// MARK: - 4 Missions

struct MissionsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                BannerView()
                List {
                    Section {
                        Button("Create demo contract  V = A ∧ B ∧ (C ∨ D)") { _ = model.createDemoContract() }
                        Text("A shelter capacity ≥ 50 · B water available · C generator operational · D alternate power. Predicates 1…4 are workspace-defined for this contract.").font(.caption2).foregroundColor(.secondary)
                    }
                    ForEach(model.contracts) { c in
                        Section(c.question) {
                            HStack { Text("State"); Spacer(); Text("\(c.state)").bold().foregroundColor(stateColor(c.state)) }
                            if let p = c.problem { Text("Invalid: \(p)").font(.caption).foregroundColor(.red) }
                            Text("Contract \(c.id.hex.prefix(16))…  admitted evidence: \(c.evidenceCount)").font(.caption2)
                            ForEach(c.nodes) { n in
                                HStack { Text(n.label).font(.footnote).padding(.leading, CGFloat(n.depth) * 12); Spacer(); Text("\(n.value)".uppercased()).font(.caption2.bold()).foregroundColor(valueColor(n.value)) }
                            }
                            if c.unresolved.isEmpty { Text("No unresolved obligations").font(.caption).foregroundColor(.secondary) }
                            else { Text("Unresolved obligations (witness requests, by priority)").font(.caption.bold()); ForEach(c.unresolved, id: \.self) { Text("• \($0)").font(.caption) } }
                            ForEach(c.capsules) { cap in
                                VStack(alignment: .leading) {
                                    Text("Proof capsule \(cap.id.hex.prefix(12))… \(cap.mine ? "(mine)" : "(received)") remaining \(cap.remaining), satisfied \(cap.satisfied), evidence \(cap.evidence)").font(.caption)
                                    HStack { Button("Reduce") { model.reduceCapsule(cap.id) }; Button("Copy .relay hex") { UIPasteboard.general.string = model.capsuleHex(cap.id) } }.buttonStyle(.bordered).font(.caption)
                                }
                            }
                            HStack { Button("New capsule") { model.createCapsule(c.id) }; Button("Merge") { model.mergeCapsules(c.id) }; Button("Result") { model.createResult(c.id) } }.buttonStyle(.bordered)
                        }
                    }
                }
            }.navigationTitle("Missions")
        }
    }
}

// MARK: - 5 Evidence capture

struct EvidenceView: View {
    @EnvironmentObject var model: AppModel
    @State private var draft = AppModel.EvidenceDraft()
    @State private var preview = ""
    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                BannerView()
                Form {
                    Section("Manual observation") {
                        Picker("Predicate", selection: $draft.predicate) { ForEach([UInt32(1), 2, 3, 4], id: \.self) { Text("\($0) · \(DemoContract.predicateNames[$0] ?? "")").tag($0) } }
                        if draft.predicate == 1 { Stepper("Capacity: \(draft.intValue)", value: $draft.intValue, in: 0...10000) } else { Toggle("Value is true", isOn: $draft.boolValue) }
                        Picker("Confirmation", selection: $draft.confirmation) {
                            Text("OBSERVED").tag(Confirmation.observed); Text("CONFIRMED").tag(Confirmation.confirmed); Text("CANDIDATE (cannot satisfy)").tag(Confirmation.candidate)
                        }
                        TextField("Observation note (ASCII)", text: $draft.note)
                        Button("Validate (dry run, stores nothing)") { if let c = model.contracts.first { preview = model.previewEvidence(draft, contract: c.id) } else { preview = "Create the demo contract first (Missions tab)." } }
                        if !preview.isEmpty { Text(preview).font(.footnote) }
                        Button("Record evidence atom") { model.recordEvidence(draft); preview = "" }.disabled(model.contracts.isEmpty)
                    }
                    Section("Reduce / exchange") {
                        if let c = model.contracts.first {
                            ForEach(c.capsules.filter { $0.mine }.prefix(3)) { cap in Button("Reduce capsule \(cap.id.hex.prefix(8))…") { model.reduceCapsule(cap.id) } }
                            Text("Exchange capsules and evidence by connecting to a peer on the Nearby tab; objects transfer automatically in priority order.").font(.caption2).foregroundColor(.secondary)
                        } else { Text("No contract yet").foregroundColor(.secondary) }
                    }
                    Section("Evidence atoms") {
                        if model.evidence.isEmpty { Text("none").foregroundColor(.secondary) }
                        ForEach(model.evidence) { e in
                            VStack(alignment: .leading) {
                                HStack { Text("P\(e.predicate) = \(e.value)").bold(); Spacer(); Text("\(e.confirmation)".uppercased()).font(.caption2) }
                                Text("\(e.id.hex.prefix(12))… \(e.mine ? "mine" : "received") · \(e.admitted ? "admissible" : e.note)").font(.caption2).foregroundColor(e.admitted ? .green : .secondary)
                                HStack {
                                    if e.confirmation == .candidate && e.mine { Button("Validate → new OBSERVED atom") { model.validateCandidate(e.id) } }
                                    Button("Invalidate") { model.invalidate(e.id) }
                                }.buttonStyle(.bordered).font(.caption)
                            }
                        }
                    }
                    Section("AI (optional)") {
                        Text("AI availability: \(model.infra.ai). AI output, when present, is stored only as CANDIDATE and never satisfies a contract until a person validates it into a new OBSERVED atom. Local-only data is never sent to a cloud service.").font(.caption)
                    }
                }
            }.navigationTitle("Evidence capture")
        }
    }
}

// MARK: - 6 Diagnostics

struct DiagnosticsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        NavigationView {
            VStack(spacing: 0) {
                BannerView()
                List {
                    Section("Session counters") {
                        kv("control bytes sent/received", "\(model.stats.controlBytesSent) / \(model.stats.controlBytesReceived)")
                        kv("data bytes sent/received", "\(model.stats.dataBytesSent) / \(model.stats.dataBytesReceived)")
                        kv("status bytes sent/received", "\(model.stats.statusBytesSent) / \(model.stats.statusBytesReceived)")
                        kv("frames sent/received", "\(model.stats.framesSent) / \(model.stats.framesReceived)")
                        kv("retransmitted frames/bytes", "\(model.stats.retransmittedFrames) / \(model.stats.retransmittedBytes)")
                        kv("bad frames / duplicates / flow violations", "\(model.stats.badFrames) / \(model.stats.duplicateFrames) / \(model.stats.flowViolations)")
                        kv("objects stored / sent / rejected", "\(model.stats.objectsStored) / \(model.stats.objectsSent) / \(model.stats.objectsRejected)")
                        kv("handshake duration (ms)", "\(model.stats.handshakeMs)")
                        kv("transfer duration (ms)", "\(model.stats.transferMs)")
                    }
                    Section("Object IDs") {
                        ForEach(model.stats.objectIDsReceived, id: \.self) { Text("recv " + $0.hex).font(.system(size: 9, design: .monospaced)) }
                        ForEach(model.stats.objectIDsSent, id: \.self) { Text("sent " + $0.hex).font(.system(size: 9, design: .monospaced)) }
                        if model.stats.objectIDsReceived.isEmpty && model.stats.objectIDsSent.isEmpty { Text("none this session").foregroundColor(.secondary) }
                    }
                    Section("Conformance (golden vectors bundled from core/)") {
                        Button("Run golden vectors") { model.runConformance() }
                        if !model.conformance.isEmpty {
                            let ok = model.conformance.filter { $0.passed }.count
                            Text("\(ok)/\(model.conformance.count) passed").bold().foregroundColor(ok == model.conformance.count ? .green : .red)
                            ForEach(model.conformance.filter { !$0.passed }) { Text("FAIL \($0.name): \($0.detail)").font(.caption).foregroundColor(.red) }
                        }
                        Text("This verifies the Swift implementation against static vectors only. It is not a cross-platform or physical result.").font(.caption2).foregroundColor(.secondary)
                    }
                    Section("Simulated transport (no radio)") {
                        Button("Run simulated two-node exchange") { model.runSimulatedExchange() }
                        if !model.simulatedReport.isEmpty { Text(model.simulatedReport).font(.caption) }
                    }
                    Section("Storage audit") { ForEach(model.storageAuditLines, id: \.self) { Text($0).font(.caption2) } }
                    Section("Event log (errors and transitions)") {
                        ForEach(Array(model.events.reversed().enumerated()), id: \.offset) { Text($0.element).font(.system(size: 10, design: .monospaced)) }
                    }
                }
            }.navigationTitle("Diagnostics")
        }
    }
    func kv(_ k: String, _ v: String) -> some View { HStack { Text(k).font(.footnote); Spacer(); Text(v).font(.footnote.monospaced()) } }
}
