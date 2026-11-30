import SwiftUI
import RelayProtocol
import RelayFabric
import RelayStore
import RelayProsp
import RelayKit
import RelayBLE
import RelayConformance

// MARK: - verdict styling (design.md s7: always text + icon + color)

struct Verdict { let label: String; let icon: String; let tint: Color; let meaning: String }
func verdict(_ s: ResultState) -> Verdict {
    switch s {
    case .supported: return Verdict(label: "Supported", icon: "checkmark.circle.fill", tint: Theme.supported, meaning: "Every requirement is met by admissible evidence.")
    case .incomplete: return Verdict(label: "Incomplete", icon: "questionmark.circle.fill", tint: Theme.attention, meaning: "Some required evidence is still missing.")
    case .blocked: return Verdict(label: "Blocked", icon: "xmark.octagon.fill", tint: Theme.danger, meaning: "A requirement failed or a blocking condition applies.")
    case .conflicted: return Verdict(label: "Conflicted", icon: "arrow.triangle.branch", tint: Theme.attention, meaning: "Trusted sources contradict each other.")
    case .stale: return Verdict(label: "Stale", icon: "clock.fill", tint: Theme.attention, meaning: "Evidence exists but is too old to count.")
    case .unsupported: return Verdict(label: "Unsupported", icon: "info.circle.fill", tint: Theme.info, meaning: "This device cannot evaluate part of the contract.")
    case .invalid: return Verdict(label: "Invalid", icon: "xmark.circle.fill", tint: Theme.danger, meaning: "The contract or data failed validation.")
    }
}
func valueStyle(_ v: VerificationValue) -> (label: String, icon: String, tint: Color) {
    switch "\(v)".lowercased() {
    case "true": return ("Met", "checkmark.circle.fill", Theme.supported)
    case "false": return ("Not met", "xmark.circle.fill", Theme.danger)
    case "unknown": return ("Missing", "circle.dashed", Theme.attention)
    case "conflict": return ("Conflict", "arrow.triangle.branch", Theme.attention)
    case "stale": return ("Stale", "clock.fill", Theme.attention)
    default: return ("n/a", "minus.circle", Theme.info)
    }
}

// MARK: - More (secondary destinations)

struct MoreView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    BannerView()
                    row("AI assistant", "Draft evidence from text or a photo (cloud, candidate-only)", "sparkles", Theme.signal) { AIPage(ai: model.ai) }
                    row("Add evidence", "Record a signed observation for a mission", "square.and.pencil", Theme.signal) { EvidencePage() }
                    row("System", "Identity, workspace trust, setup checks", "gearshape.2.fill", Theme.accent) { SystemPage() }
                    row("Lab", "Protocol counters, event log and conformance tests", "stethoscope", Theme.info) { LabPage() }
                    Text("RELAY works with no account and no internet. Offline-first verification across disconnected devices.").font(.footnote).foregroundColor(Theme.textMuted).padding(.horizontal, 4).padding(.top, 6)
                    Text("Core spec \(RelayConstants.specRelease) · MIP-1").font(.caption).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
                }.padding(16)
            }
            .background(Theme.bg.ignoresSafeArea()).navigationTitle("More").navigationBarTitleDisplayMode(.large)
        }
    }
    private func row<D: View>(_ t: String, _ sub: String, _ icon: String, _ tint: Color, @ViewBuilder _ dest: @escaping () -> D) -> some View {
        NavigationLink { dest() } label: {
            Card(padding: 14) {
                HStack(spacing: 14) {
                    Image(systemName: icon).font(.system(size: 18, weight: .semibold)).foregroundColor(.white).frame(width: 42, height: 42).background(tint).clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                    VStack(alignment: .leading, spacing: 2) { Text(t).font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary); Text(sub).font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
                    Spacer(); Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundColor(Theme.textMuted)
                }
            }
        }.buttonStyle(.plain)
    }
}

// MARK: - Missions

struct MissionsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Screen(title: "Missions") {
            if model.contracts.isEmpty {
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("No missions yet").font(.system(size: 18, weight: .semibold)).foregroundColor(Theme.textPrimary)
                        Text("A mission is a question that needs proof, for example \"Is the shelter ready?\". It lists what evidence is required. Missions can be created here or received from a nearby device.").font(.system(size: 14)).foregroundColor(Theme.textSecondary)
                        Button("Create the demo mission") { _ = model.createDemoContract() }.buttonStyle(PrimaryButtonStyle())
                        Text("Demo: shelter ready = capacity ≥ 50 AND water available AND (generator working OR alternate power).").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                    }
                }
            } else {
                ForEach(model.contracts) { c in missionCard(c) }
                Button("Create another demo mission") { _ = model.createDemoContract() }.buttonStyle(SecondaryButtonStyle())
            }
        }
    }

    private func missionCard(_ c: ContractRow) -> some View {
        let v = verdict(c.state)
        return VStack(alignment: .leading, spacing: 8) {
            Card {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(c.question).font(.system(size: 18, weight: .semibold)).foregroundColor(Theme.textPrimary)
                            Text("Mission \(c.id.hex.prefix(8).uppercased()) · \(c.evidenceCount) accepted evidence record\(c.evidenceCount == 1 ? "" : "s")").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        }
                        Spacer()
                    }
                    HStack(spacing: 10) {
                        Image(systemName: v.icon).font(.system(size: 22)).foregroundColor(v.tint)
                        VStack(alignment: .leading, spacing: 1) { Text(v.label).font(.system(size: 17, weight: .bold)).foregroundColor(v.tint); Text(v.meaning).font(.system(size: 12)).foregroundColor(Theme.textSecondary) }
                    }.padding(12).frame(maxWidth: .infinity, alignment: .leading).background(v.tint.opacity(0.10)).clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    if let p = c.problem { Text("Invalid: \(p)").font(.footnote).foregroundColor(Theme.danger) }
                    Text("PROOF PATH").font(.system(size: 11, weight: .heavy)).tracking(1.1).foregroundColor(Theme.textMuted)
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(c.nodes) { n in
                            let s = valueStyle(n.value)
                            HStack(spacing: 8) {
                                Image(systemName: s.icon).foregroundColor(s.tint).font(.system(size: 15))
                                Text(n.label).font(.system(size: 14)).foregroundColor(Theme.textPrimary)
                                Spacer()
                                Text(s.label).font(.system(size: 12, weight: .semibold)).foregroundColor(s.tint)
                            }.padding(.leading, CGFloat(n.depth) * 16).padding(.vertical, 6)
                        }
                    }
                    if c.unresolved.isEmpty { Text("Nothing is missing.").font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
                    else {
                        Text("STILL NEEDED").font(.system(size: 11, weight: .heavy)).tracking(1.1).foregroundColor(Theme.textMuted)
                        ForEach(c.unresolved, id: \.self) { Text("• \($0)").font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
                    }
                    NavigationLink { EvidencePage() } label: { Text("Add evidence").frame(maxWidth: .infinity) }.buttonStyle(PrimaryButtonStyle())
                }
            }
            if !c.capsules.isEmpty {
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Proof capsules").font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary)
                        Text("A capsule is the part of the proof that is still open. Another device can finish it and send it back.").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        ForEach(c.capsules) { cap in
                            VStack(alignment: .leading, spacing: 6) {
                                Text("\(cap.id.hex.prefix(8).uppercased()) · \(cap.mine ? "created here" : "received") · \(cap.remaining) open · \(cap.satisfied) done · \(cap.evidence) evidence").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                                HStack { Button("Reduce") { model.reduceCapsule(cap.id) }.buttonStyle(SecondaryButtonStyle()); Button("Copy file hex") { UIPasteboard.general.string = model.capsuleHex(cap.id) }.buttonStyle(SecondaryButtonStyle()) }
                            }
                        }
                    }
                }
            }
            HStack(spacing: 10) {
                Button("New capsule") { model.createCapsule(c.id) }.buttonStyle(SecondaryButtonStyle())
                Button("Merge") { model.mergeCapsules(c.id) }.buttonStyle(SecondaryButtonStyle())
                Button("Save result") { model.createResult(c.id) }.buttonStyle(SecondaryButtonStyle())
            }
        }
    }
}

// MARK: - Evidence

struct EvidencePage: View {
    @EnvironmentObject var model: AppModel
    @State private var draft = AppModel.EvidenceDraft()
    @State private var preview = ""
    var body: some View {
        Page(title: "Evidence") {
            Card {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Record an observation").font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary)
                    Text("Evidence is signed with this phone's key. Nothing changes the mission until it is saved and passes the checks.").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                    Picker("What did you observe?", selection: $draft.predicate) {
                        ForEach([UInt32(1), 2, 3, 4], id: \.self) { Text(DemoContract.predicateNames[$0] ?? "Item \($0)").tag($0) }
                    }.pickerStyle(.menu)
                    if draft.predicate == 1 { Stepper("Capacity: \(draft.intValue) people", value: $draft.intValue, in: 0...10000) } else { Toggle("Yes, this is true", isOn: $draft.boolValue).tint(Theme.signal) }
                    Picker("How sure are you?", selection: $draft.confirmation) {
                        Text("Observed").tag(Confirmation.observed); Text("Confirmed").tag(Confirmation.confirmed); Text("Candidate (cannot satisfy a mission)").tag(Confirmation.candidate)
                    }.pickerStyle(.menu)
                    TextField("Note (plain ASCII, optional)", text: $draft.note).textFieldStyle(.roundedBorder)
                    Button("Check without saving") { if let c = model.contracts.first { preview = model.previewEvidence(draft, contract: c.id) } else { preview = "Create the demo mission first (Missions tab)." } }.buttonStyle(SecondaryButtonStyle())
                    if !preview.isEmpty { Text(preview).font(.system(size: 13)).foregroundColor(Theme.textSecondary).padding(10).background(Theme.surfaceRaised).clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous)) }
                    Button("Save evidence") { model.recordEvidence(draft); preview = "" }.buttonStyle(PrimaryButtonStyle()).disabled(model.contracts.isEmpty).opacity(model.contracts.isEmpty ? 0.5 : 1)
                }
            }
            SectionTitle(text: "Saved evidence", trailing: "\(model.evidence.count)")
            if model.evidence.isEmpty { Card { Text("No evidence yet.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
            ForEach(model.evidence) { e in
                Card {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("\(DemoContract.predicateNames[e.predicate] ?? "Item \(e.predicate)"): \(e.value)").font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary)
                            Spacer(); Pill(text: "\(e.confirmation)".capitalized, tint: e.confirmation == .candidate ? Theme.attention : Theme.signal)
                        }
                        HStack(spacing: 8) {
                            Pill(text: e.admitted ? "Counts" : (e.note.isEmpty ? "Not counted" : e.note), icon: e.admitted ? "checkmark" : "minus", tint: e.admitted ? Theme.supported : Theme.info)
                            Text("\(e.mine ? "from this phone" : "received") · \(e.id.hex.prefix(8).uppercased())").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        }
                        HStack {
                            if e.confirmation == .candidate && e.mine { Button("Validate") { model.validateCandidate(e.id) }.buttonStyle(SecondaryButtonStyle()) }
                            Button("Retract") { model.invalidate(e.id) }.buttonStyle(SecondaryButtonStyle())
                        }
                    }
                }
            }
            Text("AI: \(model.infra.ai). AI output is only ever a candidate and never satisfies a mission until a person validates it into a new observation.").font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
        }
    }
}

// MARK: - Messages

struct CommunicationView: View {
    @EnvironmentObject var model: AppModel
    @State private var text = ""
    var body: some View {
        Screen(title: "Messages") {
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 10) {
                        TextField("Write a message (plain ASCII)", text: $text).textFieldStyle(.roundedBorder)
                        Button { model.sendMessage(text); text = "" } label: { Image(systemName: "paperplane.fill").frame(width: 44, height: 40) }.buttonStyle(PrimaryButtonStyle()).frame(width: 52).disabled(text.isEmpty).opacity(text.isEmpty ? 0.5 : 1)
                    }
                    Text("Messages are signed and saved on this phone, then handed to the next trusted device you meet. \"Saved by a device\" does not mean the recipient has read it.").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                }
            }
            if model.messages.isEmpty { Card { Text("No messages yet.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
            ForEach(model.messages) { m in
                VStack(alignment: m.mine ? .trailing : .leading, spacing: 4) {
                    Text(m.body).font(.system(size: 16)).foregroundColor(m.mine ? Theme.onAccent : Theme.textPrimary).padding(.horizontal, 14).padding(.vertical, 10)
                        .background(m.mine ? Theme.accent : Theme.surface).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).stroke(m.mine ? .clear : Theme.divider, lineWidth: 1))
                    Text("\(m.mine ? "You" : m.origin) · \(m.status)").font(.system(size: 11)).foregroundColor(Theme.textMuted)
                }.frame(maxWidth: .infinity, alignment: m.mine ? .trailing : .leading)
            }
            if !model.transfers.isEmpty {
                SectionTitle(text: "Transfers", trailing: "\(model.transfers.count)")
                Card(padding: 0) {
                    VStack(spacing: 0) {
                        ForEach(Array(model.transfers.enumerated()), id: \.element.id) { i, t in
                            HStack { Text(t.object).font(.system(size: 12, design: .monospaced)).foregroundColor(Theme.textPrimary); Spacer(); VStack(alignment: .trailing) { Text(t.state).font(.system(size: 12, weight: .semibold)).foregroundColor(Theme.signal); Text(t.peer).font(.system(size: 11)).foregroundColor(Theme.textMuted) } }.padding(12)
                            if i < model.transfers.count - 1 { Hairline() }
                        }
                    }
                }
            }
        }
    }
}

// MARK: - System

struct SystemPage: View {
    @EnvironmentObject var model: AppModel
    @State private var blob = ""
    @State private var showImport = false
    var body: some View {
        Page(title: "System") {
            Card {
                VStack(spacing: 0) {
                    KV(key: "Status", value: "\(model.infra.state)".capitalized)
                    Hairline(); KV(key: "Protocol", value: model.infra.protocolVersion)
                    Hairline(); KV(key: "Device ID", value: String(model.infra.deviceID.prefix(32)).uppercased(), mono: true)
                    Hairline(); KV(key: "Workspace", value: model.infra.workspaceTrusted ? String(model.infra.workspaceID.prefix(16)).uppercased() : "none", mono: true, tint: model.infra.workspaceTrusted ? nil : Theme.attention)
                    Hairline(); KV(key: "Workspace epoch", value: model.infra.workspaceTrusted ? "\(model.infra.policyEpoch)" : "n/a")
                    Hairline(); KV(key: "Bluetooth", value: model.infra.bluetooth == .poweredOn ? "On" : model.infra.bluetooth.rawValue, tint: model.infra.bluetooth == .poweredOn ? nil : Theme.danger)
                    Hairline(); KV(key: "Internet", value: model.infra.internet, note: "Informational only.")
                    Hairline(); KV(key: "Storage", value: model.infra.storage.map { "\($0.objectCount) objects · \(Friendly.bytes($0.usedBytes)) of \(Friendly.bytes($0.maxBytes))" } ?? "unknown", tint: (model.infra.storage?.constrained ?? false) ? Theme.attention : nil)
                    Hairline(); KV(key: "Verification", value: model.infra.verificationReady ? "Ready" : "Not ready", tint: model.infra.verificationReady ? Theme.supported : Theme.attention)
                    Hairline(); KV(key: "AI", value: model.infra.ai)
                }
            }
            SectionTitle(text: "Workspace trust")
            Card {
                VStack(alignment: .leading, spacing: 12) {
                    Text("To trust nearby devices this phone needs a workspace credential from the workspace authority.").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                    Button(model.infra.workspaceTrusted ? "Replace workspace credential" : "Import workspace credential") { showImport = true }.buttonStyle(PrimaryButtonStyle())
                    if let n = model.node {
                        Text("This phone's public key (give it to the workspace authority):").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        Text(n.identity.coseKey.encoded.hex).font(.system(size: 10, design: .monospaced)).foregroundColor(Theme.textSecondary).textSelection(.enabled)
                        ShareLink(item: n.identity.coseKey.encoded.hex) { Label("Share public key", systemImage: "square.and.arrow.up").frame(maxWidth: .infinity) }.buttonStyle(SecondaryButtonStyle())
                    }
                }
            }
            SectionTitle(text: "Startup checks")
            Card(padding: 0) {
                VStack(spacing: 0) {
                    ForEach(Array(model.infra.steps.enumerated()), id: \.element.id) { i, s in
                        HStack(alignment: .top, spacing: 12) {
                            stepIcon(s.status).frame(width: 22)
                            VStack(alignment: .leading, spacing: 2) { Text(s.title).font(.system(size: 14, weight: .medium)).foregroundColor(Theme.textPrimary); if !s.detail.isEmpty { Text(s.detail).font(.system(size: 12)).foregroundColor(Theme.textSecondary) } }
                            Spacer(minLength: 0)
                        }.padding(12)
                        if i < model.infra.steps.count - 1 { Hairline() }
                    }
                }
            }
            if !model.infra.errors.isEmpty { Card { VStack(alignment: .leading, spacing: 4) { ForEach(model.infra.errors, id: \.self) { Text($0).font(.footnote).foregroundColor(Theme.danger) } } } }
            Button("Run startup checks again") { model.runInit() }.buttonStyle(SecondaryButtonStyle())
        }
        .sheet(isPresented: $showImport) {
            NavigationStack {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Paste the credential hex produced by the workspace authority tool. Verify the workspace ID with the person who invited you before accepting.").font(.footnote).foregroundColor(Theme.textSecondary)
                    TextEditor(text: $blob).font(.system(size: 11, design: .monospaced)).frame(minHeight: 180).padding(6).background(Theme.surface).clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    Button("Accept and pin") { model.importTrust(hex: blob.trimmingCharacters(in: .whitespacesAndNewlines)); showImport = false }.buttonStyle(PrimaryButtonStyle())
                    Spacer()
                }.padding(16).background(Theme.bg.ignoresSafeArea())
                .navigationTitle("Import credential").navigationBarTitleDisplayMode(.inline)
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { showImport = false } } }
            }
        }
    }
    @ViewBuilder private func stepIcon(_ s: InitStep.Status) -> some View {
        switch s {
        case .ok: Image(systemName: "checkmark.circle.fill").foregroundColor(Theme.supported)
        case .warning: Image(systemName: "exclamationmark.circle.fill").foregroundColor(Theme.attention)
        case .failed: Image(systemName: "xmark.octagon.fill").foregroundColor(Theme.danger)
        case .running: ProgressView()
        case .skipped: Image(systemName: "minus.circle").foregroundColor(Theme.textMuted)
        case .pending: Image(systemName: "circle").foregroundColor(Theme.textMuted)
        }
    }
}

// MARK: - Lab (research diagnostics)

struct LabPage: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Page(title: "Lab") {
            Text("Technical view for researchers. Real protocol counters and events from this phone. Not a cross-platform result on its own.").font(.system(size: 13)).foregroundColor(Theme.textSecondary).padding(.horizontal, 4)
            SectionTitle(text: "Last session")
            Card {
                VStack(spacing: 0) {
                    KV(key: "Control bytes sent / received", value: "\(model.stats.controlBytesSent) / \(model.stats.controlBytesReceived)")
                    Hairline(); KV(key: "Data bytes sent / received", value: "\(model.stats.dataBytesSent) / \(model.stats.dataBytesReceived)")
                    Hairline(); KV(key: "Status bytes sent / received", value: "\(model.stats.statusBytesSent) / \(model.stats.statusBytesReceived)")
                    Hairline(); KV(key: "Frames sent / received", value: "\(model.stats.framesSent) / \(model.stats.framesReceived)")
                    Hairline(); KV(key: "Retransmitted frames / bytes", value: "\(model.stats.retransmittedFrames) / \(model.stats.retransmittedBytes)")
                    Hairline(); KV(key: "Bad frames / duplicates / flow violations", value: "\(model.stats.badFrames) / \(model.stats.duplicateFrames) / \(model.stats.flowViolations)")
                    Hairline(); KV(key: "Objects stored / sent / rejected", value: "\(model.stats.objectsStored) / \(model.stats.objectsSent) / \(model.stats.objectsRejected)")
                    Hairline(); KV(key: "Handshake (ms)", value: "\(model.stats.handshakeMs)")
                    Hairline(); KV(key: "Transfer (ms)", value: "\(model.stats.transferMs)")
                    Hairline(); KV(key: "Link ATT value length", value: "\(model.central.attValueLength) B")
                    Hairline(); KV(key: "Session state (protocol)", value: "\(model.sessionState)")
                }
            }
            SectionTitle(text: "Object IDs")
            Card {
                VStack(alignment: .leading, spacing: 4) {
                    if model.stats.objectIDsReceived.isEmpty && model.stats.objectIDsSent.isEmpty { Text("none this session").font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
                    ForEach(model.stats.objectIDsReceived, id: \.self) { Text("recv " + $0.hex).font(.system(size: 9, design: .monospaced)).foregroundColor(Theme.textSecondary) }
                    ForEach(model.stats.objectIDsSent, id: \.self) { Text("sent " + $0.hex).font(.system(size: 9, design: .monospaced)).foregroundColor(Theme.textSecondary) }
                }
            }
            SectionTitle(text: "Self-tests")
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    Button("Run golden vectors") { model.runConformance() }.buttonStyle(SecondaryButtonStyle())
                    if !model.conformance.isEmpty {
                        let ok = model.conformance.filter { $0.passed }.count
                        Text("\(ok)/\(model.conformance.count) passed").font(.system(size: 15, weight: .bold)).foregroundColor(ok == model.conformance.count ? Theme.supported : Theme.danger)
                        ForEach(model.conformance.filter { !$0.passed }) { Text("FAIL \($0.name): \($0.detail)").font(.caption).foregroundColor(Theme.danger) }
                    }
                    Button("Run simulated two-device exchange") { model.runSimulatedExchange() }.buttonStyle(SecondaryButtonStyle())
                    if !model.simulatedReport.isEmpty { Text(model.simulatedReport).font(.system(size: 12)).foregroundColor(Theme.textSecondary) }
                    Text("Static vectors and an in-memory link only. Not a physical or cross-platform result.").font(.system(size: 11)).foregroundColor(Theme.textMuted)
                }
            }
            SectionTitle(text: "Storage audit")
            Card { VStack(alignment: .leading, spacing: 3) { if model.storageAuditLines.isEmpty { Text("empty").font(.system(size: 12)).foregroundColor(Theme.textMuted) }; ForEach(model.storageAuditLines, id: \.self) { Text($0).font(.system(size: 10, design: .monospaced)).foregroundColor(Theme.textSecondary) } } }
            SectionTitle(text: "Event log", trailing: "\(model.events.count)")
            Card { VStack(alignment: .leading, spacing: 3) { ForEach(Array(model.events.reversed().prefix(120).enumerated()), id: \.offset) { Text($0.element).font(.system(size: 10, design: .monospaced)).foregroundColor(Theme.textSecondary) } } }
        }
    }
}
