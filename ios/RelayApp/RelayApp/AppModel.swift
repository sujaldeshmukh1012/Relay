import SwiftUI
import Combine
import Network
import CoreBluetooth
import RelayProtocol
import RelayFabric
import RelayStore
import RelayProsp
import RelayKit
import RelayBLE
import RelayConformance

/// Identity store that prefers the Keychain and falls back to a protected file (e.g. if Keychain is unavailable).
struct FallbackIdentityStore: IdentityStore {
    let primary: IdentityStore, fallback: IdentityStore
    func loadOrCreate() throws -> (identity: DeviceIdentity, created: Bool) {
        do { return try primary.loadOrCreate() } catch { return try fallback.loadOrCreate() }
    }
}

final class IOSProbe: PlatformProbe {
    weak var model: AppModel?
    private let monitor = NWPathMonitor()
    private var online: Bool?
    init() {
        monitor.pathUpdateHandler = { [weak self] p in DispatchQueue.main.async { self?.online = (p.status == .satisfied); self?.model?.probesChanged() } }
        monitor.start(queue: DispatchQueue(label: "relay.net.monitor"))
    }
    func bluetooth() -> BluetoothAvailability {
        switch model?.central.bluetoothState ?? .unknown {
        case .poweredOn: return .poweredOn
        case .poweredOff: return .poweredOff
        case .unauthorized: return .unauthorized
        case .unsupported: return .unsupported
        case .resetting: return .resetting
        default: return .unknown
        }
    }
    func internetReachable() -> Bool? { online }
    func aiAvailability() -> String { model?.ai.statusText ?? "Firebase AI Logic not set up (manual evidence only)" }
    func permissionSummary() -> String { "Bluetooth authorization: \(CBCentralManager.authorization == .allowedAlways ? "granted" : "\(CBCentralManager.authorization.rawValue)")" }
}

struct MessageRow: Identifiable { let id: Data; let body: String; let origin: String; let mine: Bool; let status: String }
struct TransferRow: Identifiable { let id: String; let object: String; let peer: String; let state: String }
struct ContractRow: Identifiable {
    let id: Data; let question: String; let state: ResultState; let nodes: [NodeLine]; let unresolved: [String]; let capsules: [CapsuleRow]; let evidenceCount: Int; let problem: String?
    struct NodeLine: Identifiable { let id = UUID(); let label: String; let value: VerificationValue; let depth: Int }
}
struct CapsuleRow: Identifiable { let id: Data; let remaining: Int; let satisfied: Int; let evidence: Int; let mine: Bool }
struct EvidenceRow: Identifiable { let id: Data; let predicate: UInt32; let value: String; let confirmation: Confirmation; let mine: Bool; let admitted: Bool; let note: String }

final class AppModel: ObservableObject {
    // Infrastructure
    @Published var infra = InfrastructureSnapshot()
    @Published var bootstrapped = false
    // Nearby
    @Published var peers: [RelayBLECentral.DiscoveredPeer] = []
    @Published var linkState = "idle"
    @Published var sessionState: SessionState = .disconnected
    @Published var connectedPeerID: String?
    @Published var connectedPeerTrusted = false
    @Published var peerCapabilitiesText = ""
    @Published var scanning = false
    // Data
    @Published var messages: [MessageRow] = []
    @Published var transfers: [TransferRow] = []
    @Published var contracts: [ContractRow] = []
    @Published var evidence: [EvidenceRow] = []
    @Published var stats = SessionStats()
    @Published var events: [String] = []
    @Published var conformance: [ConformanceResult] = []
    @Published var simulatedReport = ""
    @Published var banner: String?
    @Published var storageAuditLines: [String] = []

    // UI-facing live data (real readings only)
    let telemetry = DeviceTelemetry()
    let ai = AIService()
    private var aiObserver: AnyCancellable?
    let mesh = MeshStore()
    @Published var activity: [ActivityItem] = []
    @Published var connectedBLE: String?
    /// Types this app asks peers for (nil = everything). RELAY Lite sets messages + team updates only.
    var wantedTypes: Set<UInt16>? = nil
    @Published var lastSyncAt: Date?
    private var sessionRecorded = false
    private var meshObserver: AnyCancellable?
    private var telemetryObserver: AnyCancellable?

    let central = RelayBLECentral(queue: .main)
    private let probe = IOSProbe()
    private(set) var manager: InfrastructureManager!
    var node: RelayNode? { manager?.node }
    private var session: Session?
    private var tickTimer: Timer?
    private var started = false

    init() {
        probe.model = self
        // forward child changes so views observing the model redraw when mesh/telemetry data changes
        meshObserver = mesh.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }
        telemetryObserver = telemetry.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }
        aiObserver = ai.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send(); self?.probesChanged() }
    }

    func note(_ text: String, icon: String = "circle.fill", tone: ActivityTone = .neutral) {
        activity.insert(ActivityItem(time: Date(), icon: icon, text: text, tone: tone), at: 0)
        if activity.count > 60 { activity.removeLast(activity.count - 60) }
    }

    // MARK: lifecycle

    /// Automatic infrastructure initialisation: no user action, no Internet.
    func bootstrap() {
        guard !started else { return }
        started = true
        let base = (try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)) ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("relay", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let ids = FallbackIdentityStore(primary: KeychainIdentityStore(), fallback: FileIdentityStore(url: dir.appendingPathComponent("device.key")))
        manager = InfrastructureManager(identityStore: ids, storePath: dir.appendingPathComponent("relay.sqlite").path, probe: probe)
        manager.onChange = { [weak self] s in DispatchQueue.main.async { self?.infra = s } }
        central.onBluetoothState = { [weak self] _ in self?.probesChanged() }
        central.onPeersChanged = { [weak self] p in
            guard let self else { return }
            self.peers = p
            for d in p { self.mesh.noteAdvert(uuid: d.id.uuidString, name: d.name, rssi: d.rssi, tempID: d.hint?.temporaryIDPrefix.hex, caps: d.hint?.capabilityLow16, at: d.lastSeen) }
        }
        central.onLinkState = { [weak self] s in self?.linkState = s.rawValue }
        runInit()
        tickTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in self?.tick() }
    }

    func runInit() {
        infra = manager.initialize()
        bootstrapped = true
        refresh()
    }

    func probesChanged() {
        guard manager != nil else { return }
        manager.refreshProbes(); infra = manager.snapshot
    }

    private func tick() {
        session?.tick()
        if session != nil { stats = session!.stats; refresh() }
    }

    func log(_ s: String) {
        let f = DateFormatter(); f.dateFormat = "HH:mm:ss"
        events.append("\(f.string(from: Date())) \(s)")
        if events.count > 300 { events.removeFirst(events.count - 300) }
    }

    // MARK: nearby / session

    func startScan() { scanning = true; central.startScan(); log("scan started (service UUID only)") }
    func stopScan() { scanning = false; central.stopScan() }

    func connect(_ p: RelayBLECentral.DiscoveredPeer) {
        guard node?.trust != nil else { banner = "Join a team first: More > Settings & team > Add team invite."; return }
        if onDemoTeam { banner = "This phone is on its own private demo team, so other team devices cannot trust it. Add your team invite first (Team or More > Settings & team)."; return }
        central.onReady = { [weak self] in self?.startSession() }
        log("connecting \(p.id.uuidString.prefix(8))")
        connectedBLE = p.id.uuidString; sessionRecorded = false; mesh.noteSessionStart(uuid: p.id.uuidString)
        note("Connecting to nearby device \(p.id.uuidString.prefix(4))…", icon: "link", tone: .signal)
        central.connect(peerID: p.id)
    }

    /// True when this phone has no real team invite and is running on its own private demo team (it cannot trust other devices).
    var onDemoTeam: Bool { guard let t = node?.trust, let me = node?.deviceID else { return false }; return t.authorities[me] != nil }

    func disconnect() { session?.close(reason: 0); central.disconnect() }

    private func startSession() {
        guard let node else { return }
        let tr = SegmentedTransport(link: central, role: .central)
        do {
            let (s, _) = try node.makeSession(role: .initiator, transport: tr)
            s.acceptedTypes = wantedTypes
            s.onEvent = { [weak self] e in self?.handle(e) }
            session = s; sessionState = .connected
            log("link ready (ATT value length \(central.attValueLength)); starting HELLO")
            s.start()
        } catch { log("session setup failed: \(error)"); banner = "\(error)" }
    }

    private func handle(_ e: SessionEvent) {
        guard let s = session else { return }
        sessionState = s.state
        switch e {
        case .stateChanged(let st): log("session -> \(st)")
        case .peerAuthenticated(let id, let epoch):
            connectedPeerID = id.hex; connectedPeerTrusted = true; log("peer authenticated \(id.hex.prefix(12)) policy epoch \(epoch)")
            if let u = connectedBLE { mesh.noteAuthenticated(uuid: u, deviceID: id.hex, roles: node?.trust?.members[id]?.roles) }
            note("Verified: device \(id.hex.prefix(8).uppercased()) is on your team", icon: "checkmark.seal.fill", tone: .ok)
        case .incompatible(let why): log("INCOMPATIBLE: \(why)"); banner = "Peer incompatible: \(why)"
        case .objectStored(let id, let t, _): log("stored \(id.hex.prefix(12)) type \(t) (durable) -> DURABLY_STORED ack sent")
            lastSyncAt = Date(); note("Received a new \(Self.typeName(t)) (\(id.hex.prefix(6)))", icon: "tray.and.arrow.down.fill", tone: .ok)
        case .relayAck(let id): log("relay ACK for \(id.hex.prefix(12)) (NOT destination delivery)")
            lastSyncAt = Date(); note("Handed item \(id.hex.prefix(6)) to a nearby device. It will carry it onward.", icon: "arrow.up.circle.fill", tone: .signal)
        case .destinationAck(let id): log("destination ACK for \(id.hex.prefix(12))")
        case .objectRejected(let id, let c): log("rejected \(id.hex.prefix(12)): \(c.symbol)")
            note("A nearby device refused item \(id.hex.prefix(6)) (\(c.symbol))", icon: "xmark.octagon.fill", tone: .bad)
        case .error(let err): log("error \(err)")
        case .closed(let r): log("session closed (reason \(r))"); connectedPeerTrusted = false
            if r == 1103 || r == 1104 { banner = "The other device refused this phone because it is on a different team. Add your team invite (Team or More > Settings & team), then try again." }
            recordSessionEnd(reason: r)
        case .frameDropped(let err): log("frame dropped: \(err.code.symbol)")
        default: break
        }
        if let caps = s.peerCapabilities, let l = s.limits {
            peerCapabilitiesText = "profiles \(caps.profileIDs), fragment \(l.maxFragmentPayload) B, record \(l.maxObjectRecord) B, transports 0x\(String(caps.supportedTransports, radix: 16)), roles 0x\(String(caps.connectionRoles, radix: 16)), caps 0x\(String(caps.optionalCapabilities, radix: 16))"
        }
        stats = s.stats
        refresh()
    }

    private func recordSessionEnd(reason: UInt16?) {
        guard !sessionRecorded, let u = connectedBLE, let s = session else { return }
        sessionRecorded = true
        let st = s.stats
        mesh.noteSessionEnd(uuid: u, sent: st.controlBytesSent + st.dataBytesSent + st.statusBytesSent, received: st.controlBytesReceived + st.dataBytesReceived + st.statusBytesReceived,
                            objSent: st.objectsSent, objStored: st.objectsStored, objRejected: st.objectsRejected, reason: reason)
        note("Connection closed. Shared \(st.objectsSent), received \(st.objectsStored).", icon: "link.badge.plus", tone: .neutral)
    }

    static func friendlyTransfer(_ s: String) -> String {
        let l = s.lowercased()
        if l.contains("durably") { return "Handed to a device" }
        if l.contains("destination") { return "Delivered" }
        if l.contains("rejected") { return "Refused" }
        if l.contains("queued") || l.contains("created") { return "Waiting" }
        if l.contains("transferring") { return "Sending" }
        return s.capitalized
    }

    static func typeName(_ t: UInt16) -> String {
        switch t {
        case MessageType.missionContract.rawValue: return "site check"
        case MessageType.evidenceAtom.rawValue: return "field report"
        case MessageType.message.rawValue: return "message"
        case MessageType.workspaceUpdate.rawValue: return "team update"
        case MessageType.proofCapsule.rawValue: return "partial check"
        case MessageType.verificationResult.rawValue: return "check result"
        default: return "item (type \(t))"
        }
    }

    // MARK: derived state

    func refresh() {
        guard let node, let t = node.trust else { return }
        let me = node.deviceID
        for (id, m) in t.members where id != me { mesh.noteMember(deviceID: id.hex, roles: m.roles) }
        let tstates = node.store.transferStates()
        func status(_ id: Data) -> String {
            let mine = tstates.filter { $0.object == id }
            if mine.isEmpty { return "Saved on this phone, waiting for a device to pass it to" }
            return mine.map { s -> String in
                switch s.state {
                case .durablyAckedRelay: return "Handed to device \(s.peer.hex.prefix(4).uppercased()), which will carry it onward"
                case .destinationAcked: return "Delivered to its destination (\(s.peer.hex.prefix(4).uppercased()))"
                case .rejected: return "Refused by device \(s.peer.hex.prefix(4).uppercased())"
                default: return "\(s.state) \(s.peer.hex.prefix(6))" }
            }.joined(separator: "; ")
        }
        messages = node.objects(ofType: .message).compactMap { o in
            (try? MessagePayload(payload: o.payload)).map { MessageRow(id: o.objectID, body: $0.body, origin: o.origin.hex.prefix(8) + "…", mine: o.origin == me, status: o.origin == me ? status(o.objectID) : "Received and saved on this phone") }
        }.sorted { $0.id.lexicographicallyPrecedes($1.id) }
        transfers = tstates.map { TransferRow(id: $0.object.hex + $0.peer.hex, object: $0.object.hex.prefix(12) + "…", peer: $0.peer.hex.prefix(8) + "…", state: Self.friendlyTransfer("\($0.state)")) }
            + node.store.partialIDs().map { TransferRow(id: "p" + $0.hex, object: $0.hex.prefix(12) + "…", peer: "-", state: "Partly received, will continue") }
        // missions
        let capsuleObjs = node.objects(ofType: .proofCapsule)
        contracts = node.objects(ofType: .missionContract).compactMap { co -> ContractRow? in
            guard let c = try? Contract(payload: co.payload, contractID: co.objectID), let e = node.evaluate(contractID: co.objectID) else { return nil }
            let names = DemoContract.leafNames(c)
            var lines: [ContractRow.NodeLine] = []
            func walk(_ x: Expr, _ d: Int) {
                let v = e.value(ofNode: x.nodeID) ?? .unknown
                lines.append(.init(label: names[x.nodeID] ?? "\(x.op.map { "\($0)" } ?? "op\(x.opRaw)")", value: v, depth: d))
                for ch in x.children { walk(ch, d + 1) }
            }
            walk(c.expression, 0)
            let wit = Witness.ordered(Witness.generate(contract: c, evaluation: e, trust: t)).map { w in
                w.predicateIDs.map { DemoContract.predicateNames[$0] ?? "predicate \($0)" }.joined(separator: ", ") + " [priority class \(w.baseClass)]" }
            let caps = capsuleObjs.compactMap { try? ProofCapsule(object: $0) }.filter { $0.contractID == co.objectID }.map {
                CapsuleRow(id: $0.objectID, remaining: $0.remainingNodeIDs.count, satisfied: $0.satisfiedNodeIDs.count, evidence: $0.evidenceIDs.count, mine: node.store.info(id: $0.objectID)?.origin == me) }
            return ContractRow(id: co.objectID, question: c.question, state: e.state, nodes: lines, unresolved: wit, capsules: caps, evidenceCount: e.admittedEvidence.count, problem: e.problem)
        }
        // evidence
        let primary = contracts.first?.id
        let ev = primary.flatMap { node.evaluate(contractID: $0) }
        evidence = node.objects(ofType: .evidenceAtom).compactMap { o in
            guard let a = try? EvidenceAtom(object: o) else { return nil }
            let admitted = ev?.admittedEvidence.contains(o.objectID) ?? false
            let reason = ev?.rejectedEvidence.first { $0.id == o.objectID }?.reason ?? (ev?.invalidatedIDs.contains(o.objectID) == true ? "invalidated" : "")
            return EvidenceRow(id: o.objectID, predicate: a.predicateID, value: Self.describe(a.value), confirmation: Confirmation(rawValue: a.confirmation) ?? .candidate, mine: o.origin == me, admitted: admitted, note: admitted ? "admissible" : reason)
        }
        if let h = Optional(node.store.health()) { infra.storage = h }
        storageAuditLines = node.store.auditLog(limit: 30).map { "\($0.kind): \($0.detail)" }
    }

    static func describe(_ v: TypedValue) -> String {
        switch v {
        case .bool(let b): return b ? "true" : "false"
        case .int(let i): return "\(i)"
        case .fixed(let c, let e): return "\(c)e\(e)"
        case .text(let s): return s
        case .bytes(let d): return d.hex
        }
    }

    // MARK: communication

    func sendMessage(_ text: String) {
        guard let node else { return }
        guard text.utf8.allSatisfy({ ($0 >= 0x20 && $0 <= 0x7e) || $0 == 0x0a }) else { banner = "MIP-1 text is ASCII (U+0020..U+007E and LF) only."; return }
        do { let o = try node.createMessage(text); log("message created \(o.objectID.hex.prefix(12)) (stored durably; sent on next session)") } catch { banner = "\(error)" }
        refresh()
    }

    // MARK: missions

    @discardableResult
    func createDemoContract() -> Data? {
        guard let node else { return nil }
        do { let (o, _) = try node.createContract(DemoContract.make()); log("demo contract created \(o.objectID.hex.prefix(12))"); refresh(); return o.objectID }
        catch { banner = "\(error)"; return nil }
    }
    func createCapsule(_ contract: Data) { do { let (o, e) = try node!.createCapsule(contractID: contract); log("capsule \(o.objectID.hex.prefix(12)) state \(e.state)") } catch { banner = "\(error)" }; refresh() }
    func reduceCapsule(_ capsule: Data) {
        do { let (r, c, e) = try node!.reduce(parentCapsuleID: capsule); log("reduction \(r.objectID.hex.prefix(12)) -> capsule \(c.objectID.hex.prefix(12)), state \(e.state)") }
        catch { banner = "\(error)" }
        refresh()
    }
    func mergeCapsules(_ contract: Data) {
        guard let node, let t = node.trust, let c = node.loadContract(contract) else { return }
        let caps = node.objects(ofType: .proofCapsule).compactMap { try? ProofCapsule(object: $0) }.filter { $0.contractID == contract }
        guard caps.count >= 2 else { banner = "Need at least two partial checks to combine."; return }
        do {
            let ctx = caps[0].context
            let same = caps.filter { $0.context.encoded == ctx.encoded }
            let r = try Merge.merge(contract: c, capsules: Array(same.prefix(16)), objects: node.allObjectMap(), invalidations: node.objects(ofType: .invalidation), trust: t)
            let cap = try node.create(.proofCapsule, payload: r.capsulePayload)
            _ = try node.create(.proofMerge, payload: try Merge.mergePayload(contract: c, context: ctx, result: r, resultingCapsuleID: cap.objectID))
            log("merged \(same.count) capsules (set union of \(r.unionEvidence.count) evidence ids) -> \(r.evaluation.state)")
        } catch { banner = "\(error)" }
        refresh()
    }
    func createResult(_ contract: Data) { do { let (o, e) = try node!.createResult(contractID: contract); log("VERIFICATION_RESULT \(o.objectID.hex.prefix(12)) \(e.state)") } catch { banner = "\(error)" }; refresh() }
    func capsuleHex(_ id: Data) -> String { node?.store.record(for: id)?.hex ?? "" }

    // MARK: evidence

    struct EvidenceDraft { var predicate: UInt32 = 1; var intValue = 60; var boolValue = true; var confirmation = Confirmation.observed; var note = "" }

    func typed(_ d: EvidenceDraft) -> (TypedValue, UInt16) {
        d.predicate == 1 ? (.int(Int64(d.intValue)), UnitID.count) : (.bool(d.boolValue), UnitID.boolean)
    }

    /// Dry run: sign a draft atom, evaluate with it added, store nothing.
    func previewEvidence(_ d: EvidenceDraft, contract: Data) -> String {
        guard let node else { return "not ready" }
        let (v, u) = typed(d)
        do {
            let draft = try node.draftEvidence(entity: DemoContract.entity, predicate: d.predicate, value: v, unit: u, confirmation: d.confirmation, observation: Data(d.note.utf8))
            guard let before = node.evaluate(contractID: contract), let after = node.evaluate(contractID: contract, adding: [draft]) else { return "contract not available" }
            if let rej = after.rejectedEvidence.first(where: { $0.id == draft.objectID }) { return "INADMISSIBLE: \(rej.reason). State stays \(before.state)." }
            return "Admissible. State would change \(before.state) -> \(after.state). Nothing was stored."
        } catch { return "\(error)" }
    }

    func recordEvidence(_ d: EvidenceDraft) {
        guard let node else { return }
        let (v, u) = typed(d)
        do { let o = try node.createEvidence(entity: DemoContract.entity, predicate: d.predicate, value: v, unit: u, confirmation: d.confirmation, observation: Data(d.note.utf8)); log("evidence \(o.objectID.hex.prefix(12)) \(d.confirmation)") }
        catch { banner = "\(error)" }
        refresh()
    }

    /// Candidate output (e.g. from AI) never mutates: an authorised validation creates a NEW OBSERVED atom.
    func validateCandidate(_ id: Data) {
        guard let node, let o = node.object(id), let a = try? EvidenceAtom(object: o) else { return }
        do { let n = try node.createEvidence(entity: a.entityID, predicate: a.predicateID, value: a.value, unit: a.unitID, confirmation: .observed, observation: Data("validated candidate \(id.hex.prefix(8))".utf8)); log("candidate \(id.hex.prefix(8)) validated -> new OBSERVED atom \(n.objectID.hex.prefix(12))") }
        catch { banner = "\(error)" }
        refresh()
    }

    /// AI output is ALWAYS stored as CANDIDATE (core spec: never authoritative). ASCII-only provenance note.
    func saveAICandidate(_ o: AIObservation, provenance: String) {
        guard let node else { return }
        let ascii = String((provenance + ": " + o.rationale).unicodeScalars.filter { $0.value >= 0x20 && $0.value <= 0x7e }.map(Character.init).prefix(200))
        let value: TypedValue = o.predicate == 1 ? .int(Int64(o.intValue ?? 0)) : .bool(o.boolValue ?? false)
        let unit = o.predicate == 1 ? UnitID.count : UnitID.boolean
        do {
            let ev = try node.createEvidence(entity: DemoContract.entity, predicate: o.predicate, value: value, unit: unit, confirmation: .candidate, observation: Data(ascii.utf8))
            log("AI candidate evidence \(ev.objectID.hex.prefix(12)) predicate \(o.predicate)")
            note("Saved an AI suggestion: \(DemoContract.predicateNames[o.predicate] ?? "item")", icon: "sparkles", tone: .signal)
        } catch { banner = "\(error)" }
        refresh()
    }

    func invalidate(_ id: Data) {
        guard let node else { return }
        do { _ = try node.create(.invalidation, payload: InvalidationRecord.payload(affected: [id], scope: DemoContract.scope, reason: 1, effective: Epoch(kind: .workspaceEpoch, value: node.trust?.currentEpoch ?? 0))); log("invalidated \(id.hex.prefix(12))") }
        catch { banner = "\(error)" }
        refresh()
    }

    // MARK: trust import

    /// Returns (ok, plain message). The caller shows the message inside the import sheet.
    @discardableResult
    func importTrust(hex: String) -> (ok: Bool, message: String) {
        guard let node else { return (false, "The app is still starting. Try again in a moment.") }
        let clean = hex.filter { !$0.isWhitespace }
        do {
            guard let d = Data(hex: clean) else { throw RelayError(.invalidObject, "that is not a valid invite (it should be letters a-f and digits only)") }
            try node.provision(blob: try ProvisioningBlob(encoded: d))
            log("workspace trust pinned from provisioning blob"); runInit()
            note("Joined team \(infra.workspaceID.prefix(8).uppercased())", icon: "person.3.fill", tone: .ok)
            return (true, "Joined team \(infra.workspaceID.prefix(8).uppercased())")
        } catch {
            let m = "\(error)"
            let friendly = m.contains("not an ENROLL for this device") ? "This invite was made for a different phone. This app's Device ID is \(String(infra.deviceID.prefix(16)).uppercased()). Ask your organiser for an invite for exactly that ID." : "The invite was not accepted: \(m)"
            return (false, friendly)
        }
    }

    // MARK: diagnostics

    func runConformance() {
        guard let v = Bundle.main.url(forResource: "vectors", withExtension: nil), let r = Bundle.main.url(forResource: "registry", withExtension: nil) else {
            banner = "Vectors are not bundled in this build."; return
        }
        conformance = GoldenVectorRunner(vectorsDirectory: v, registryDirectory: r).runAll()
        log("conformance: \(conformance.filter { $0.passed }.count)/\(conformance.count) passed")
    }

    /// SIMULATED: two in-memory nodes exchange objects over an in-memory attribute link. Not a BLE test.
    func runSimulatedExchange() {
        do {
            let w = SimulatedWorld(); let a = try w.makeNode(), b = try w.makeNode()
            _ = try a.createMessage("simulated A->B"); _ = try b.createMessage("simulated B->A")
            let pair = SimulatedLinkPair(attValueLength: 23)
            let ta = SegmentedTransport(link: pair.a, role: .central), tb = SegmentedTransport(link: pair.b, role: .peripheral)
            let clock: () -> UInt64 = { w.clockMs }
            let (sa, _) = try a.makeSession(role: .initiator, transport: ta, nowMs: clock), (sb, _) = try b.makeSession(role: .responder, transport: tb, nowMs: clock)
            sb.start(); sa.start()
            for _ in 0..<200 { pair.pump(); if pair.isIdle { w.clockMs += 600; sa.tick(); sb.tick(); if pair.isIdle { break } } }
            simulatedReport = "SIMULATED TRANSPORT (not BLE): states \(sa.state)/\(sb.state); A stored \(sa.stats.objectsStored), B stored \(sb.stats.objectsStored); ATT 23; values sent \(pair.valuesSent), bytes \(pair.bytesSent); frames \(sa.stats.framesSent + sb.stats.framesSent); retransmitted \(sa.stats.retransmittedFrames + sb.stats.retransmittedFrames)"
        } catch { simulatedReport = "failed: \(error)" }
    }
}


// MARK: - UI support types

enum ActivityTone { case neutral, signal, ok, warn, bad }
struct ActivityItem: Identifiable { let id = UUID(); let time: Date; let icon: String; let text: String; let tone: ActivityTone }

extension SessionState {
    /// Plain-language description of the link state (protocol names stay in Diagnostics).
    var friendly: (title: String, detail: String) {
        switch self {
        case .disconnected: return ("Not connected", "No active connection.")
        case .connected: return ("Connected", "Bluetooth connection is open.")
        case .helloExchanged, .versionSelected: return ("Saying hello", "The two devices are introducing themselves.")
        case .authenticating: return ("Checking who is who", "Each device proves it belongs to your team.")
        case .authenticated, .authorized: return ("Trusted device", "Both devices are on the same team.")
        case .capabilitiesExchanged, .limitsSelected: return ("Getting ready", "Agreeing how much each device can handle.")
        case .inventoryExchanged: return ("Checking what is new", "Working out which updates each side is missing.")
        case .transferring: return ("Sharing updates", "Updates are moving between the devices.")
        case .closing, .closed: return ("Connection closed", "The devices disconnected.")
        }
    }
    /// 0...5 progress through link -> identity -> trust -> limits -> contents -> exchange.
    var stage: Int {
        switch self {
        case .disconnected: return -1
        case .connected, .helloExchanged, .versionSelected: return 0
        case .authenticating: return 1
        case .authenticated, .authorized: return 2
        case .capabilitiesExchanged, .limitsSelected: return 3
        case .inventoryExchanged: return 4
        case .transferring: return 5
        case .closing, .closed: return -1
        }
    }
    var isLive: Bool { stage >= 0 }
}
