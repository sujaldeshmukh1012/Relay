import Foundation
import RelayProtocol
import RelayFabric
import RelayStore
import RelayProsp

/// Pinned workspace configuration persisted in the store's meta table.
public struct WorkspaceConfig: Sendable {
    public var workspaceID: Data
    public var authorityKeys: [COSEKey]
    public var currentEpoch: UInt64
    /// Own ENROLL credential as an outer transfer record.
    public var credentialRecord: Data

    var cbor: CBOR {
        .intMap([(0, .bytes(workspaceID)), (1, .array(authorityKeys.map { $0.cbor })), (2, .uint(currentEpoch)), (3, .bytes(credentialRecord))])
    }
    init(workspaceID: Data, authorityKeys: [COSEKey], currentEpoch: UInt64, credentialRecord: Data) {
        self.workspaceID = workspaceID; self.authorityKeys = authorityKeys; self.currentEpoch = currentEpoch; self.credentialRecord = credentialRecord
    }
    init(cbor v: CBOR) throws {
        workspaceID = try v.reqBytes(0); authorityKeys = try v.req(1).arrayValue!.map { try COSEKey(cbor: $0) }
        currentEpoch = try v.reqUInt(2); credentialRecord = try v.reqBytes(3)
    }
}

/// Result of creating a local demo workspace (a self-authority workspace, for demos and single-device use).
public struct DemoWorkspace {
    public let workspaceID: Data
    public let authority: DeviceIdentity
}

public enum AcceptSource: Sendable { case session(PeerContext), imported }

/// The RELAY participant: identity + store + workspace trust + object pipeline + PROSP services.
/// Single-writer: callers serialise mutating calls (the app uses one serial queue / @MainActor).
public final class RelayNode: @unchecked Sendable {
    public let identity: DeviceIdentity
    public let store: ObjectStore
    public private(set) var trust: WorkspaceTrust?
    public private(set) var config: WorkspaceConfig?
    public private(set) var ownCredential: SignedObject?
    public var nowMs: () -> UInt64
    public var knownPeerKeys: [Data: COSEKey] = [:]
    private let lock = NSRecursiveLock()

    public init(identity: DeviceIdentity, store: ObjectStore, nowMs: @escaping () -> UInt64 = { UInt64(Date().timeIntervalSince1970 * 1000) }) {
        self.identity = identity; self.store = store; self.nowMs = nowMs
        loadPeerKeys()
    }

    public var deviceID: Data { identity.deviceID }
    public var timeContext: TimeContext { TimeContext(workspaceEpoch: trust?.currentEpoch, trustedUnixMs: nil) }

    // MARK: workspace provisioning

    /// Load persisted workspace config and rebuild trust by replaying stored authority-signed updates.
    @discardableResult
    public func loadWorkspace() throws -> Bool {
        try lock.withLock {
            guard let d = store.meta("workspace") else { trust = nil; config = nil; return false }
            let cfg = try WorkspaceConfig(cbor: try CBORDecoder.decode(d, limits: CBORLimits(maxDepth: 20, maxItems: 128, maxBytes: 16384)))
            var t = WorkspaceTrust(workspaceID: cfg.workspaceID, authorityKeys: cfg.authorityKeys, currentEpoch: cfg.currentEpoch)
            for rec in store.records(ofType: MessageType.workspaceUpdate.rawValue) {
                if let o = try? SignedObject.parse(transferRecord: rec, keyResolver: { t.authorities[$0] }) { try? t.add(update: o) }
            }
            trust = t; config = cfg
            ownCredential = try? SignedObject.parse(transferRecord: cfg.credentialRecord, keyResolver: { t.authorities[$0] })
            return true
        }
    }

    /// Import pinned trust: workspace ID, authority key(s) and our own ENROLL credential (outer transfer record).
    /// The credential's subject MUST be this device. Explicit local acceptance is the caller's responsibility.
    public func provision(workspaceID: Data, authorityKeys: [COSEKey], credentialRecord: Data, currentEpoch: UInt64) throws {
        try lock.withLock {
            guard workspaceID.count == 32, workspaceID != RelayConstants.zeroWorkspace, !authorityKeys.isEmpty else { throw RelayError(.untrustedWorkspace, "bad workspace pin") }
            var t = WorkspaceTrust(workspaceID: workspaceID, authorityKeys: authorityKeys, currentEpoch: currentEpoch)
            let cred = try SignedObject.parse(transferRecord: credentialRecord, keyResolver: { t.authorities[$0] })
            let u = try WorkspaceUpdatePayload(payload: cred.payload)
            guard u.updateType == .enroll, u.subjectID == deviceID else { throw RelayError(.untrustedWorkspace, "credential is not an ENROLL for this device") }
            try t.add(update: cred)
            let cfg = WorkspaceConfig(workspaceID: workspaceID, authorityKeys: authorityKeys, currentEpoch: currentEpoch, credentialRecord: credentialRecord)
            try store.setMeta("workspace", CBOREncoder.encode(cfg.cbor))
            try store.commit(cred, status: .complete, dependencies: [], isProtected: true, priority: 0, nowMs: nowMs())
            self.trust = t; self.config = cfg; self.ownCredential = cred
        }
    }

    /// Authority-side helper: issue an ENROLL credential for `subject` (used by relay-tool, demo setup and tests).
    public static func issueEnrollment(authority: DeviceIdentity, workspaceID: Data, subject: COSEKey, roles: UInt32, policyEpoch: UInt64 = 1,
                                       validFrom: UInt64 = 0, validUntil: UInt64? = nil, sequence: UInt64) throws -> SignedObject {
        let p = WorkspaceUpdatePayload(type: .enroll, policyEpoch: policyEpoch, subjectID: subject.deviceID, roles: roles,
                                       validFrom: Epoch(kind: .workspaceEpoch, value: validFrom),
                                       validUntil: validUntil.map { Epoch(kind: .workspaceEpoch, value: $0) }, replacementKey: subject)
        return try SignedObject.create(Envelope(type: .workspaceUpdate, workspaceID: workspaceID, origin: authority.deviceID, sequence: sequence, payload: p.cbor), identity: authority)
    }

    public static let allRoles: UInt32 = Roles.transport | Roles.verify | Roles.contractApprover | Roles.evidenceAuthority

    /// Create a self-authority demo workspace on this device and enroll the device with all operational roles.
    public func createDemoWorkspace(authority: DeviceIdentity = .generate()) throws -> DemoWorkspace {
        let ws = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let cred = try Self.issueEnrollment(authority: authority, workspaceID: ws, subject: identity.coseKey, roles: Self.allRoles, sequence: 1)
        try provision(workspaceID: ws, authorityKeys: [authority.coseKey], credentialRecord: cred.transferRecord, currentEpoch: 1)
        return DemoWorkspace(workspaceID: ws, authority: authority)
    }

    public func setWorkspaceEpoch(_ e: UInt64) throws {
        try lock.withLock {
            guard var c = config, var t = trust else { return }
            c.currentEpoch = e; t.currentEpoch = e
            try store.setMeta("workspace", CBOREncoder.encode(c.cbor)); config = c; trust = t
        }
    }

    // MARK: key directory

    private func loadPeerKeys() {}
    public func learnPeerKey(_ k: COSEKey) { knownPeerKeys[k.deviceID] = k }
    public var keyResolver: (Data) -> COSEKey? {
        { [self] id in
            if id == identity.deviceID { return identity.coseKey }
            if let k = trust?.knownKeys[id] { return k }
            return knownPeerKeys[id]
        }
    }

    // MARK: creating local durable objects

    func nextSequence() throws -> UInt64 {
        guard let t = trust else { throw RelayError(.untrustedWorkspace, "no workspace") }
        return try store.allocateSequence(workspace: t.workspaceID, origin: deviceID)
    }

    /// Sign, store durably (own origin) and return a new durable object.
    @discardableResult
    public func create(_ type: MessageType, payload: CBOR, audience: [Data]? = nil, expires: Epoch? = nil) throws -> SignedObject {
        try lock.withLock {
            guard let t = trust else { throw RelayError(.untrustedWorkspace, "no workspace configured") }
            let env = Envelope(type: type, workspaceID: t.workspaceID, origin: deviceID, sequence: try nextSequence(), payload: payload, audience: audience, expires: expires)
            let obj = try SignedObject.create(env, identity: identity)
            _ = try ingest(obj, source: .imported, trustedLocalOrigin: true)
            return obj
        }
    }

    public func createMessage(_ body: String, replyTo: Data? = nil, audience: [Data]? = nil) throws -> SignedObject {
        try create(.message, payload: MessagePayload(body: body, replyTo: replyTo).cbor, audience: audience)
    }
    public func createContract(_ c: Contract) throws -> (SignedObject, Contract) {
        let o = try create(.missionContract, payload: c.payload)
        var c2 = c; c2.contractID = o.objectID
        return (o, c2)
    }
    public func createEvidence(entity: Data, predicate: UInt32, value: TypedValue, unit: UInt16, confirmation: Confirmation = .observed,
                               observation: Data = Data(), observed: Epoch? = nil) throws -> SignedObject {
        guard let t = trust else { throw RelayError(.untrustedWorkspace, "no workspace") }
        let seq = try nextSourceSequence()
        let p = EvidenceAtom.payload(entity: entity, predicate: predicate, value: value, unit: unit, source: deviceID, sourceSequence: seq,
                                     observed: observed ?? Epoch(kind: .workspaceEpoch, value: t.currentEpoch), confirmation: confirmation,
                                     observation: observation, authorization: ownCredential?.objectID ?? Data(repeating: 0, count: 32))
        return try create(.evidenceAtom, payload: p)
    }
    func nextSourceSequence() throws -> UInt64 {
        guard let t = trust else { throw RelayError(.untrustedWorkspace, "no workspace") }
        return try store.allocateSequence(workspace: t.workspaceID, origin: Hash.sha256(Data("relay-source-sequence".utf8), deviceID))
    }

    /// Build (sign, but do NOT store) an evidence atom for dry-run validation ("what would this do?").
    public func draftEvidence(entity: Data, predicate: UInt32, value: TypedValue, unit: UInt16, confirmation: Confirmation, observation: Data) throws -> SignedObject {
        guard let t = trust else { throw RelayError(.untrustedWorkspace, "no workspace") }
        let p = EvidenceAtom.payload(entity: entity, predicate: predicate, value: value, unit: unit, source: deviceID, sourceSequence: UInt64.max / 2,
                                     observed: Epoch(kind: .workspaceEpoch, value: t.currentEpoch), confirmation: confirmation, observation: observation,
                                     authorization: ownCredential?.objectID ?? Data(repeating: 0, count: 32))
        return try SignedObject.create(Envelope(type: .evidenceAtom, workspaceID: t.workspaceID, origin: deviceID, sequence: UInt64.max / 2, payload: p), identity: identity)
    }

    /// Evaluation over the store plus extra (unstored) objects, for previews.
    public func evaluate(contractID: Data, adding extra: [SignedObject]) -> Evaluation? {
        guard let t = trust, let c = loadContract(contractID) else { return nil }
        var all = allObjectMap().filter { store.info(id: $0.key)?.status == .complete }
        for o in extra { all[o.objectID] = o }
        return Evaluator.evaluate(EvaluationInput(contract: c, atoms: all.values.filter { $0.type == .evidenceAtom }, coverages: all.values.filter { $0.type == .coverageAttestation },
                                                  invalidations: all.values.filter { $0.type == .invalidation }, knownObjectIDs: Set(all.keys), trust: t, context: defaultContext(for: c)))
    }

    // MARK: acceptance pipeline (IMPLEMENTATION_GUIDE section 3)

    /// transport bounds -> parse (CBOR syntax, canonicality, header, key binding, schema, ID, low-S signature) -> time ->
    /// workspace trust -> role authorisation -> dependency state -> transactional commit. The caller ACKs only after return.
    public func accept(record: Data, expectedObjectID: Data? = nil, source: AcceptSource) throws -> AcceptOutcome {
        try lock.withLock {
            let obj = try SignedObject.parse(transferRecord: record, keyResolver: keyResolver)
            if let e = expectedObjectID, e != obj.objectID { throw RelayError(.invalidObject, "object id differs from transfer's declared id") }
            return try ingest(obj, source: source, trustedLocalOrigin: false)
        }
    }

    private func ingest(_ obj: SignedObject, source: AcceptSource, trustedLocalOrigin: Bool) throws -> AcceptOutcome {
        guard let t = trust else { throw RelayError(.untrustedWorkspace, "no workspace configured") }
        guard let type = obj.type, !type.isSessionControl else { throw RelayError(.invalidObject, "session control object is not durable") }
        if store.contains(obj.objectID) { return .duplicate(objectID: obj.objectID, type: obj.messageType) }
        guard obj.envelope.workspaceID == t.workspaceID else { throw RelayError(.untrustedWorkspace, "workspace mismatch") }
        switch timeContext.validity(of: obj.envelope) {
        case .expired: store.audit("expired", "reject \(obj.objectID.hex.prefix(8))", nowMs: nowMs()); throw RelayError(.expiredObject, "")
        default: break
        }
        // role authorisation by object class (PROTOCOL_CONSTANTS section 13)
        let origin = obj.origin
        func need(_ role: UInt32, _ why: String) throws {
            guard t.hasRole(origin, role) else { throw RelayError(.unauthorizedSource, why) }
        }
        var deps: [Data] = []
        var verifyRejection: RelayError? = nil
        switch type {
        case .workspaceUpdate:
            guard t.isAuthority(origin) else { throw RelayError(.unauthorizedSource, "WORKSPACE_UPDATE not from a pinned authority") }
            _ = try WorkspaceUpdatePayload(payload: obj.payload)
        case .missionContract:
            try need(Roles.contractApprover, "contract origin lacks CONTRACT_APPROVER")
            let c = try Contract(payload: obj.payload, contractID: obj.objectID)
            if let why = c.semanticProblem() { throw RelayError(.invalidObject, "contract invalid: \(why)") }
        case .evidenceAtom:
            let a = try EvidenceAtom(object: obj)
            guard t.isActive(origin) || t.isAuthority(origin) else { throw RelayError(.unauthorizedSource, "evidence origin is not an active member") }
            guard a.sourceID == origin else { throw RelayError(.unauthorizedSource, "source_id != origin") }
            deps = a.dependencies
        case .coverageAttestation:
            let c = try CoverageAttestation(object: obj)
            guard t.isActive(origin) else { throw RelayError(.unauthorizedSource, "coverage origin is not an active member") }
            guard c.sourceID == origin else { throw RelayError(.unauthorizedSource, "source_id != origin") }
        case .invalidation:
            _ = try InvalidationRecord(object: obj)
            guard t.isActive(origin) || t.isAuthority(origin) else { throw RelayError(.unauthorizedSource, "invalidation origin not a member") }
        case .proofCapsule:
            try need(Roles.verify, "capsule origin lacks VERIFY")
            let cap = try ProofCapsule(object: obj)
            deps = [cap.contractID] + cap.evidenceIDs + cap.coverageIDs + cap.parentCapsuleIDs + cap.requiredDependencies
        case .proofReduction:
            try need(Roles.verify, "reduction origin lacks VERIFY")
            let p = obj.payload
            func ids(_ k: Int) -> [Data] { p[k]?.arrayValue?.compactMap { $0.bytesValue } ?? [] }
            deps = [try p.reqBytes(0), try p.reqBytes(1)] + ids(6) + ids(7) + ids(8)
            let missing = deps.filter { !store.contains($0) }
            if missing.isEmpty { do { try verifyStoredReduction(obj, trust: t) } catch let e as RelayError { verifyRejection = e } }
        case .proofMerge:
            try need(Roles.verify, "merge origin lacks VERIFY")
            let p = obj.payload
            func ids(_ k: Int) -> [Data] { p[k]?.arrayValue?.compactMap { $0.bytesValue } ?? [] }
            deps = ids(2) + ids(3) + ids(4) + ids(5)
        case .verificationResult, .witnessRequest:
            try need(Roles.verify, "\(type) origin lacks VERIFY")
            if let c = obj.payload[0]?.bytesValue { deps = [c] }
        case .message:
            guard t.isActive(origin) || t.isAuthority(origin) else { throw RelayError(.unauthorizedSource, "message origin is not an active member") }
        default:
            throw RelayError(.unsupportedSchema, "type \(type) not storable in MIP-1")
        }
        if let r = verifyRejection { store.audit("reduction", "reject \(obj.objectID.hex.prefix(8)): \(r)", nowMs: nowMs()); throw r }
        let missing = deps.filter { !store.contains($0) }
        let isProtected = type != .message
        let result = try store.commit(obj, status: missing.isEmpty ? .complete : .incomplete, dependencies: deps, isProtected: isProtected,
                                      priority: type == .workspaceUpdate ? 0 : 128, nowMs: nowMs())
        if result == .duplicate { return .duplicate(objectID: obj.objectID, type: obj.messageType) }
        // post-commit application (idempotent)
        if type == .workspaceUpdate, var tt = trust { try? tt.add(update: obj); trust = tt }
        if type == .workspaceUpdate || trustedLocalOrigin == false { learnKeysFromUpdates() }
        completeDependents(of: obj.objectID)
        let isDestination = obj.envelope.audience?.contains(deviceID) ?? false
        return .stored(objectID: obj.objectID, type: obj.messageType, missingDependencies: missing, appliedAsDestination: isDestination && !trustedLocalOrigin)
    }

    private func learnKeysFromUpdates() { if let t = trust { for (id, k) in t.knownKeys { knownPeerKeys[id] = k } } }

    /// Objects whose dependencies are now all present become complete (and a reduction gets its independent check).
    private func completeDependents(of id: Data) {
        for d in store.dependents(of: id) {
            guard let info = store.info(id: d), info.status == .incomplete else { continue }
            if store.dependencies(of: d).allSatisfy({ store.contains($0) }) {
                if info.type == MessageType.proofReduction.rawValue, let rec = store.record(for: d), let t = trust,
                   let o = try? SignedObject.parse(transferRecord: rec, keyResolver: keyResolver) {
                    if (try? verifyStoredReduction(o, trust: t)) == nil { store.setStatus(d, .quarantined); store.audit("reduction", "quarantine \(d.hex.prefix(8)): recomputation failed", nowMs: nowMs()); continue }
                }
                store.setStatus(d, .complete)
                completeDependents(of: d)
            }
        }
    }

    // MARK: PROSP services

    public func loadContract(_ id: Data) -> Contract? {
        guard let rec = store.record(for: id), let o = try? SignedObject.parse(transferRecord: rec, keyResolver: keyResolver), o.type == .missionContract else { return nil }
        return try? Contract(payload: o.payload, contractID: o.objectID)
    }
    public func object(_ id: Data) -> SignedObject? {
        store.record(for: id).flatMap { try? SignedObject.parse(transferRecord: $0, keyResolver: keyResolver) }
    }
    public func objects(ofType t: MessageType) -> [SignedObject] {
        store.records(ofType: t.rawValue).compactMap { try? SignedObject.parse(transferRecord: $0, keyResolver: keyResolver) }
    }
    public func allObjectMap() -> [Data: SignedObject] {
        var m: [Data: SignedObject] = [:]
        for i in store.infos() { if let o = object(i.id) { m[i.id] = o } }
        return m
    }

    public func defaultContext(for c: Contract) -> EvaluationContext {
        EvaluationContext(scope: c.scope, epoch: Epoch(kind: .workspaceEpoch, value: trust?.currentEpoch ?? 0), timeConfidence: .untrusted,
                          policyEpoch: trust?.policyEpoch ?? 0)
    }

    /// Evaluate a stored contract over everything in the store (pure PROSP evaluation, no side effects).
    public func evaluate(contractID: Data, context: EvaluationContext? = nil) -> Evaluation? {
        guard let t = trust, let c = loadContract(contractID) else { return nil }
        let all = allObjectMap().filter { store.info(id: $0.key)?.status == .complete }
        let input = EvaluationInput(contract: c, atoms: all.values.filter { $0.type == .evidenceAtom }, coverages: all.values.filter { $0.type == .coverageAttestation },
                                    invalidations: all.values.filter { $0.type == .invalidation }, knownObjectIDs: Set(all.keys), trust: t,
                                    context: context ?? defaultContext(for: c))
        return Evaluator.evaluate(input)
    }

    /// Evaluate, then persist a signed PROOF_CAPSULE describing the residual.
    @discardableResult
    public func createCapsule(contractID: Data, context: EvaluationContext? = nil) throws -> (SignedObject, Evaluation) {
        guard let c = loadContract(contractID), let e = evaluate(contractID: contractID, context: context) else { throw RelayError(.missingDependency, "contract not available") }
        let ctx = context ?? defaultContext(for: c)
        let obj = try create(.proofCapsule, payload: try ProofCapsule.payload(contract: c, evaluation: e, context: ctx))
        return (obj, e)
    }

    /// Reduce `parent` using everything now stored; persists a PROOF_REDUCTION and the resulting PROOF_CAPSULE.
    public func reduce(parentCapsuleID: Data) throws -> (reduction: SignedObject, capsule: SignedObject, evaluation: Evaluation) {
        guard let parentObj = object(parentCapsuleID), let parent = try? ProofCapsule(object: parentObj), let c = loadContract(parent.contractID),
              let e = evaluate(contractID: parent.contractID, context: parent.context) else { throw RelayError(.missingDependency, "parent/contract unavailable") }
        let repl = Reduction.reducibleNodes(of: parent.residual, using: e)
        guard !repl.isEmpty else { throw RelayError(.invalidReduction, "nothing reducible") }
        let result = try Reduction.apply(to: parent.residual, replacing: repl)
        let invIDs = e.activeInvalidations
        let rp = try Reduction.payload(parentCapsuleID: parent.objectID, contract: c, context: parent.context, prior: parent.residual, result: result,
                                       reduced: Array(repl.keys), evidence: e.consultedEvidence,
                                       coverage: e.consultedCoverage, invalidations: invIDs)
        let red = try create(.proofReduction, payload: rp)
        // Resulting capsule = parent residual after reduction, carrying the evidence used.
        var ev = e; ev.residual = result
        let cap = try create(.proofCapsule, payload: try ProofCapsule.payload(contract: c, evaluation: ev, context: parent.context, parents: [parent.objectID]))
        return (red, cap, e)
    }

    func verifyStoredReduction(_ obj: SignedObject, trust t: WorkspaceTrust) throws {
        let p = obj.payload
        guard let parentObj = object(try p.reqBytes(0)), let parent = try? ProofCapsule(object: parentObj),
              let contract = loadContract(try p.reqBytes(1)) else { throw RelayError(.missingDependency, "reduction parent/contract") }
        try Reduction.verify(reduction: p, parent: parent, contract: contract, objects: allObjectMap(), trust: t)
    }

    // MARK: session wiring

    public func makeSessionConfig(role: SessionRole, coarse: UInt64 = Capabilities.iosCoarse(), maxFragmentPayload: UInt16 = 64,
                                  receiveWindow: Int = 256, nowMs: (() -> UInt64)? = nil, random: ((Int) -> Data)? = nil) throws -> SessionConfig {
        guard let t = trust, let cred = ownCredential else { throw RelayError(.untrustedWorkspace, "no workspace/credential") }
        let caps = CapabilitiesInfo(deviceID: deviceID, coarse: coarse, maxFragmentPayload: maxFragmentPayload)
        var cfg = SessionConfig(identity: identity, role: role, trust: t, credential: cred.cose.encoded, credentialObjectID: cred.objectID, capabilities: caps,
                                coarse: coarse, receiveWindow: receiveWindow)
        if let n = nowMs { cfg.nowMs = n }
        if let r = random { cfg.random = r }
        return cfg
    }

    public func makeSession(role: SessionRole, transport: Transport, coarse: UInt64 = Capabilities.iosCoarse(), maxFragmentPayload: UInt16 = 64,
                            receiveWindow: Int = 256, nowMs: (() -> UInt64)? = nil, random: ((Int) -> Data)? = nil) throws -> (Session, NodeRepository) {
        let repo = NodeRepository(node: self)
        let s = Session(config: try makeSessionConfig(role: role, coarse: coarse, maxFragmentPayload: maxFragmentPayload, receiveWindow: receiveWindow, nowMs: nowMs, random: random),
                        transport: transport, repository: repo)
        return (s, repo)
    }
}

/// SessionRepository over a RelayNode.
public final class NodeRepository: SessionRepository {
    private unowned let node: RelayNode
    public init(node: RelayNode) { self.node = node }

    public func inventory(for peer: PeerContext) throws -> [InventoryEntry] {
        let epoch = node.trust?.currentEpoch
        return node.store.inventory(nowEpoch: epoch).filter { e in
            guard let aud = node.store.info(id: e.id)?.audience else { return true }
            return aud.contains(peer.deviceID) // RESTRICTED_AUDIENCE: only to named audience (ISSUES IOS-010)
        }
    }
    public func record(for id: Data) throws -> Data? { node.store.record(for: id) }
    public func contains(_ id: Data) -> Bool { node.store.contains(id) }
    public func accept(record: Data, expectedObjectID: Data, from peer: PeerContext) throws -> AcceptOutcome {
        try node.accept(record: record, expectedObjectID: expectedObjectID, source: .session(peer))
    }
    public func loadPartial(objectID: Data) -> (total: Int, prefix: Data)? { node.store.loadPartial(objectID: objectID, nowMs: node.nowMs()) }
    public func checkpointPartial(objectID: Data, total: Int, prefix: Data) throws { try node.store.checkpointPartial(objectID: objectID, total: total, prefix: prefix, nowMs: node.nowMs()) }
    public func discardPartial(objectID: Data) { node.store.discardPartial(objectID: objectID) }
    public func noteTransferState(objectID: Data, peer: Data, state: TransferState) { node.store.setTransferState(object: objectID, peer: peer, state: state, nowMs: node.nowMs()) }
    public func audience(of id: Data) -> [Data]? { node.store.info(id: id)?.audience }
    public func peerAuthenticated(_ peer: PeerContext, key: COSEKey, credential: Data) {
        node.learnPeerKey(key)
        // The peer's authority-signed ENROLL credential is an ordinary durable object: store it so membership is known.
        if let cose = try? COSE.parse(credential) {
            let rec = SignedObject.record(objectID: Hash.sha256(cose.payload), cose: cose.encoded)
            _ = try? node.accept(record: rec, source: .session(peer))
        }
    }
}
