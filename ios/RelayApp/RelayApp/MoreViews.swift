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
    case .supported: return Verdict(label: "Ready", icon: "checkmark.circle.fill", tint: Theme.supported, meaning: "Everything needed is confirmed by field reports.")
    case .incomplete: return Verdict(label: "Waiting for info", icon: "questionmark.circle.fill", tint: Theme.attention, meaning: "Some information is still missing.")
    case .blocked: return Verdict(label: "Not ready", icon: "xmark.octagon.fill", tint: Theme.danger, meaning: "Something needed is not OK.")
    case .conflicted: return Verdict(label: "Reports disagree", icon: "arrow.triangle.branch", tint: Theme.attention, meaning: "Trusted people reported different things.")
    case .stale: return Verdict(label: "Out of date", icon: "clock.fill", tint: Theme.attention, meaning: "The latest report is too old to rely on.")
    case .unsupported: return Verdict(label: "Can't check here", icon: "info.circle.fill", tint: Theme.info, meaning: "This device cannot check part of this.")
    case .invalid: return Verdict(label: "Problem with data", icon: "xmark.circle.fill", tint: Theme.danger, meaning: "The data did not pass its safety checks.")
    }
}
func valueStyle(_ v: VerificationValue) -> (label: String, icon: String, tint: Color) {
    switch "\(v)".lowercased() {
    case "true": return ("Done", "checkmark.circle.fill", Theme.supported)
    case "false": return ("Not OK", "xmark.circle.fill", Theme.danger)
    case "unknown": return ("Still needed", "circle.dashed", Theme.attention)
    case "conflict": return ("Disagree", "arrow.triangle.branch", Theme.attention)
    case "stale": return ("Out of date", "clock.fill", Theme.attention)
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
                    row("Smart report (AI)", "Turn a description or photo into a draft report. Needs internet.", "sparkles", Theme.signal) { AIPage(ai: model.ai) }
                    row("Add a field report", "Record what you see on site", "square.and.pencil", Theme.signal) { EvidencePage() }
                    row("Settings & team", "Your device ID, team invite and setup checks", "gearshape.2.fill", Theme.accent) { SystemPage() }
                    row("Technical details", "Counters, logs and self-tests for engineers", "stethoscope", Theme.info) { LabPage() }
                    Text("RELAY connects rescue phones and beacons directly over Bluetooth. No account, internet or mobile signal needed.").font(.footnote).foregroundColor(Theme.textMuted).padding(.horizontal, 4).padding(.top, 6)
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
        Screen(title: "Site checks") {
            if model.contracts.isEmpty {
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("No site checks yet").font(.system(size: 18, weight: .semibold)).foregroundColor(Theme.textPrimary)
                        Text("A site check answers one question rescuers need to know, such as \"Is the shelter ready?\". It lists what has to be confirmed. Create one here or receive it from a nearby device.").font(.system(size: 14)).foregroundColor(Theme.textSecondary)
                        Button("Create the demo shelter check") { _ = model.createDemoContract() }.buttonStyle(PrimaryButtonStyle())
                        Text("Demo: shelter ready = capacity ≥ 50 AND water available AND (generator working OR alternate power).").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                    }
                }
            } else {
                ForEach(model.contracts) { c in missionCard(c) }
                Button("Create another demo check") { _ = model.createDemoContract() }.buttonStyle(SecondaryButtonStyle())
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
                            Text("Check \(c.id.hex.prefix(8).uppercased()) · \(c.evidenceCount) field report\(c.evidenceCount == 1 ? "" : "s") counted").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        }
                        Spacer()
                    }
                    HStack(spacing: 10) {
                        Image(systemName: v.icon).font(.system(size: 22)).foregroundColor(v.tint)
                        VStack(alignment: .leading, spacing: 1) { Text(v.label).font(.system(size: 17, weight: .bold)).foregroundColor(v.tint); Text(v.meaning).font(.system(size: 12)).foregroundColor(Theme.textSecondary) }
                    }.padding(12).frame(maxWidth: .infinity, alignment: .leading).background(v.tint.opacity(0.10)).clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    if let p = c.problem { Text("Invalid: \(p)").font(.footnote).foregroundColor(Theme.danger) }
                    Text("WHAT IS NEEDED").font(.system(size: 11, weight: .heavy)).tracking(1.1).foregroundColor(Theme.textMuted)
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
                    if c.unresolved.isEmpty { Text("Nothing is missing. Everything is confirmed.").font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
                    else {
                        Text("STILL TO CONFIRM").font(.system(size: 11, weight: .heavy)).tracking(1.1).foregroundColor(Theme.textMuted)
                        ForEach(c.unresolved, id: \.self) { Text("• \($0)").font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
                    }
                    NavigationLink { EvidencePage() } label: { Text("Add a field report").frame(maxWidth: .infinity) }.buttonStyle(PrimaryButtonStyle())
                }
            }
            if !c.capsules.isEmpty {
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Partial checks").font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary)
                        Text("A partial check is the unfinished part of a site check. Another device can finish it and send it back.").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        ForEach(c.capsules) { cap in
                            VStack(alignment: .leading, spacing: 6) {
                                Text("\(cap.id.hex.prefix(8).uppercased()) · \(cap.mine ? "started here" : "received") · \(cap.remaining) open · \(cap.satisfied) done · \(cap.evidence) reports").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                                HStack { Button("Update") { model.reduceCapsule(cap.id) }.buttonStyle(SecondaryButtonStyle()); Button("Copy file") { UIPasteboard.general.string = model.capsuleHex(cap.id) }.buttonStyle(SecondaryButtonStyle()) }
                            }
                        }
                    }
                }
            }
            HStack(spacing: 10) {
                Button("Partial check") { model.createCapsule(c.id) }.buttonStyle(SecondaryButtonStyle())
                Button("Combine") { model.mergeCapsules(c.id) }.buttonStyle(SecondaryButtonStyle())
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
        Page(title: "Field reports") {
            Card {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Add a field report").font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary)
                    Text("Your report is signed by this phone so others can trust it. It only counts once you save it.").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                    Picker("What did you observe?", selection: $draft.predicate) {
                        ForEach([UInt32(1), 2, 3, 4], id: \.self) { Text(DemoContract.predicateNames[$0] ?? "Item \($0)").tag($0) }
                    }.pickerStyle(.menu)
                    if draft.predicate == 1 { Stepper("Capacity: \(draft.intValue) people", value: $draft.intValue, in: 0...10000) } else { Toggle("Yes, this is true", isOn: $draft.boolValue).tint(Theme.signal) }
                    Picker("How sure are you?", selection: $draft.confirmation) {
                        Text("Seen it myself").tag(Confirmation.observed); Text("Confirmed by someone else").tag(Confirmation.confirmed); Text("Suggestion (does not count yet)").tag(Confirmation.candidate)
                    }.pickerStyle(.menu)
                    TextField("Note (plain ASCII, optional)", text: $draft.note).textFieldStyle(.roundedBorder)
                    Button("Preview the effect") { if let c = model.contracts.first { preview = model.previewEvidence(draft, contract: c.id) } else { preview = "Create the demo shelter check first (Checks tab)." } }.buttonStyle(SecondaryButtonStyle())
                    if !preview.isEmpty { Text(preview).font(.system(size: 13)).foregroundColor(Theme.textSecondary).padding(10).background(Theme.surfaceRaised).clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous)) }
                    Button("Save report") { model.recordEvidence(draft); preview = "" }.buttonStyle(PrimaryButtonStyle()).disabled(model.contracts.isEmpty).opacity(model.contracts.isEmpty ? 0.5 : 1)
                }
            }
            SectionTitle(text: "Saved reports", trailing: "\(model.evidence.count)")
            if model.evidence.isEmpty { Card { Text("No reports yet.").font(.system(size: 14)).foregroundColor(Theme.textSecondary) } }
            ForEach(model.evidence) { e in
                Card {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("\(DemoContract.predicateNames[e.predicate] ?? "Item \(e.predicate)"): \(e.value)").font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary)
                            Spacer(); Pill(text: e.confirmation == .candidate ? "Suggestion" : e.confirmation == .confirmed ? "Confirmed" : "Seen on site", tint: e.confirmation == .candidate ? Theme.attention : Theme.signal)
                        }
                        Pill(text: e.admitted ? "Counts toward the check" : friendlyReason(e.note), icon: e.admitted ? "checkmark" : "minus", tint: e.admitted ? Theme.supported : Theme.info)
                        Text("\(e.mine ? "From this phone" : "Received from a team device") · \(e.id.hex.prefix(8).uppercased())").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        HStack {
                            if e.confirmation == .candidate && e.mine { Button("Confirm") { model.validateCandidate(e.id) }.buttonStyle(SecondaryButtonStyle()) }
                            Button("Withdraw") { model.invalidate(e.id) }.buttonStyle(SecondaryButtonStyle())
                        }
                    }
                }
            }
            Text("AI: \(model.infra.ai). AI suggestions never count by themselves. A person must confirm each one first.").font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
        }
    }
}

/// Core rejection reasons -> plain words.
func friendlyReason(_ r: String) -> String {
    let l = r.lowercased()
    if r.isEmpty { return "Does not count yet" }
    if l.contains("candidate") { return "A suggestion. It counts once you confirm it." }
    if l.contains("invalidated") || l.contains("retract") { return "Withdrawn" }
    if l.contains("fresh") || l.contains("stale") || l.contains("expired") { return "Too old to count" }
    if l.contains("source") || l.contains("role") || l.contains("authori") { return "The sender is not allowed to report this" }
    if l.contains("audience") { return "Not addressed to this device" }
    return "Does not count yet"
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
                    Text("Messages are saved on this phone and handed to the next trusted device you meet, which carries them onward. \"Handed to a device\" does not mean the recipient has read it yet.").font(.system(size: 12)).foregroundColor(Theme.textMuted)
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
                SectionTitle(text: "Sending status", trailing: "\(model.transfers.count)")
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
    @State private var importMsg = ""
    var body: some View {
        Page(title: "Settings & team") {
            Card {
                VStack(spacing: 0) {
                    KV(key: "Status", value: "\(model.infra.state)".capitalized)
                    Hairline(); KV(key: "Protocol", value: model.infra.protocolVersion)
                    Hairline(); KV(key: "Device ID", value: String(model.infra.deviceID.prefix(32)).uppercased(), mono: true)
                    Hairline(); KV(key: "Team", value: model.infra.workspaceTrusted ? String(model.infra.workspaceID.prefix(16)).uppercased() : "none", mono: true, tint: model.infra.workspaceTrusted ? nil : Theme.attention)
                    Hairline(); KV(key: "Team version", value: model.infra.workspaceTrusted ? "\(model.infra.policyEpoch)" : "n/a")
                    Hairline(); KV(key: "Bluetooth", value: model.infra.bluetooth == .poweredOn ? "On" : model.infra.bluetooth.rawValue, tint: model.infra.bluetooth == .poweredOn ? nil : Theme.danger)
                    Hairline(); KV(key: "Internet", value: model.infra.internet, note: "Informational only.")
                    Hairline(); KV(key: "Storage", value: model.infra.storage.map { "\($0.objectCount) items · \(Friendly.bytes($0.usedBytes)) of \(Friendly.bytes($0.maxBytes))" } ?? "unknown", tint: (model.infra.storage?.constrained ?? false) ? Theme.attention : nil)
                    Hairline(); KV(key: "Checking engine", value: model.infra.verificationReady ? "Ready" : "Not ready", tint: model.infra.verificationReady ? Theme.supported : Theme.attention)
                    Hairline(); KV(key: "AI", value: model.infra.ai)
                }
            }
            SectionTitle(text: "Your team")
            Card {
                VStack(alignment: .leading, spacing: 12) {
                    Text("To trust nearby devices, this phone needs an invite from your team organiser.").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                    Button(model.infra.workspaceTrusted ? "Replace team invite" : "Add team invite") { showImport = true }.buttonStyle(PrimaryButtonStyle())
                    if let n = model.node {
                        Text("This phone's public key (give it to your team organiser):").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                        Text(n.identity.coseKey.encoded.hex).font(.system(size: 10, design: .monospaced)).foregroundColor(Theme.textSecondary).textSelection(.enabled)
                        ShareLink(item: n.identity.coseKey.encoded.hex) { Label("Share public key", systemImage: "square.and.arrow.up").frame(maxWidth: .infinity) }.buttonStyle(SecondaryButtonStyle())
                    }
                }
            }
            SectionTitle(text: "Setup checks")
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
            Button("Run setup checks again") { model.runInit() }.buttonStyle(SecondaryButtonStyle())
        }
        .sheet(isPresented: $showImport) {
            NavigationStack {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Paste the invite your team organiser gave you. Check the team ID with them before accepting.").font(.footnote).foregroundColor(Theme.textSecondary)
                    TextEditor(text: $blob).font(.system(size: 11, design: .monospaced)).frame(minHeight: 180).padding(6).background(Theme.surface).clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    if !importMsg.isEmpty { Text(importMsg).font(.system(size: 14, weight: .semibold)).foregroundColor(Theme.danger) }
                    Button("Accept and pin") { let r = model.importTrust(hex: blob); if r.ok { importMsg = ""; blob = ""; showImport = false } else { importMsg = r.message } }.buttonStyle(PrimaryButtonStyle())
                    Text("This app's Device ID: \(String(model.infra.deviceID.prefix(16)).uppercased())").font(.system(size: 12, design: .monospaced)).foregroundColor(Theme.textMuted)
                    Spacer()
                }.padding(16).background(Theme.bg.ignoresSafeArea())
                .navigationTitle("Add team invite").navigationBarTitleDisplayMode(.inline)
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
        Page(title: "Technical details") {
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
