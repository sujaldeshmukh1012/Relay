import Foundation
import RelayProtocol

/// Pure, transport-agnostic RELAY session engine (spec/02 sections 1,3,4; spec/04). Single-threaded: callers must
/// serialise `receive`/`tick`/`start` (the BLE layer dispatches onto one queue).
public final class Session {
    public let config: SessionConfig
    public private(set) var state: SessionState = .disconnected { didSet { if oldValue != state { emit(.stateChanged(state)) } } }
    public private(set) var stats = SessionStats()
    public private(set) var peerDeviceID: Data?
    public private(set) var peerPolicyEpoch: UInt64 = 0
    public private(set) var sessionID: UInt32 = 0
    public private(set) var limits: EffectiveLimits?
    public private(set) var closeReason: UInt16?
    public var onEvent: ((SessionEvent) -> Void)?
    public private(set) var eventLog: [SessionEvent] = []
    public var recordEvents = true

    private let transport: Transport
    private let repoStrong: SessionRepository
    private var repo: SessionRepository? { repoStrong }

    // sequencing
    private var sendSeq: UInt64 = 0
    private var recvNext: UInt64 = 0
    private var seenControl: Set<Data> = []
    private var lastControlRecord: Data?
    private var lastControlSentAt: UInt64 = 0

    // handshake
    private var myHello: SignedObject?
    private var peerHello: SignedObject?
    private var peerKey: COSEKey?
    private var initiatorNonce: Data?, responderNonce: Data?
    private var transcriptHash: Data?
    private var myChallenge: SignedObject?
    private var peerProved = false, respondedToPeer = false
    public private(set) var peerCapabilities: CapabilitiesInfo?
    private var sentCapabilities = false
    private var peerContext: PeerContext { PeerContext(deviceID: peerDeviceID ?? Data(), workspaceID: config.trust.workspaceID, sessionID: sessionID, policyEpoch: peerPolicyEpoch) }

    // inventory & transfer
    private var sentInventory = false
    private var peerInvEntries: [InventoryEntry] = []
    private var peerInvNextPage: UInt32 = 0
    private var peerInvComplete = false
    private var offered: Set<Data> = []
    private var offeredType: [Data: UInt16] = [:]
    /// Receiver-side choice of what to REQUEST from a peer (nil = everything it offers). A messaging app asks only for messages and team updates.
    public var acceptedTypes: Set<UInt16>? = nil
    private var wanted: [InventoryEntry] = []
    private var wantedIDs: Set<Data> = []
    private var rejectedIDs: Set<Data> = []
    private var completedIDs: Set<Data> = []
    private var requestedOnce = false
    private var inbound: InboundTransfer?
    private var outbound: [OutboundTransfer] = []
    private var sendCredit = SendCredit()
    private var receiveCredit = ReceiveCredit()
    private var transferStartedAt: UInt64?
    private var lastRequestRecord: Data?
    private var lastStatusAt: UInt64 = 0

    public init(config: SessionConfig, transport: Transport, repository: SessionRepository) {
        self.config = config; self.transport = transport; repoStrong = repository
        transport.onMessage = { [weak self] ch, d in self?.receive(ch, d) }
        transport.onDisconnect = { [weak self] in self?.transportDisconnected() }
    }

    private var now: UInt64 { config.nowMs() }
    private func emit(_ e: SessionEvent) { if recordEvents { eventLog.append(e) }; onEvent?(e) }
    private var isInitiator: Bool { config.role == .initiator }

    // MARK: lifecycle

    /// Called when the transport is connected and (for BLE) all notifications are subscribed.
    public func start() {
        guard state == .disconnected else { return }
        stats.startedAtMs = now
        state = .connected
        if isInitiator { do { try sendHello() } catch { fail(error, fatal: true) } }
    }

    public func close(reason: UInt16 = 0) {
        guard state != .closed, state != .closing else { return }
        let hadHello = myHello != nil && peerKey != nil
        state = .closing
        if hadHello { try? sendControl(.sessionClose, SessionClosePayload(reason: reason, lastReceivedSequence: recvNext == 0 ? 0 : recvNext - 1).cbor) }
        closeReason = reason
        state = .closed
        emit(.closed(reason: reason))
        transport.disconnect()
    }

    private func transportDisconnected() {
        guard state != .closed else { return }
        // Partial progress was checkpointed per validated fragment; nothing else to persist here.
        closeReason = RelayErrorCode.communicationInterrupted.rawValue
        state = .closed
        emit(.closed(reason: RelayErrorCode.communicationInterrupted.rawValue))
    }

    private func fail(_ error: Error, fatal: Bool) {
        let e = (error as? RelayError) ?? RelayError(.invalidObject, "\(error)")
        emit(.error(e))
        if fatal {
            if peerKey != nil && myHello != nil { try? sendControl(.error, ErrorPayload(code: e.code, retryable: false).cbor) }
            close(reason: e.code.rawValue)
        }
    }

    // MARK: sending

    private func sendControl(_ type: MessageType, _ payload: CBOR, workspace: Data? = nil) throws {
        let ws: Data
        switch type {
        case .hello: ws = RelayConstants.zeroWorkspace
        default: ws = workspace ?? config.trust.workspaceID
        }
        let env = Envelope(type: type, workspaceID: ws, origin: config.identity.deviceID, sequence: sendSeq, payload: payload)
        let obj = try SignedObject.create(env, identity: config.identity)
        sendSeq += 1
        try transport.send(.control, obj.transferRecord)
        lastControlRecord = obj.transferRecord; lastControlSentAt = now
        stats.controlBytesSent += obj.transferRecord.count
        emit(.controlSent(type: type.rawValue, sequence: env.sequence, objectID: obj.objectID, bytes: obj.transferRecord.count))
        if type == .hello { myHello = obj }
        if type == .authChallenge { myChallenge = obj }
    }

    private func sendHello() throws {
        let nonce = config.random(32)
        if isInitiator { initiatorNonce = nonce } else { responderNonce = nonce }
        let hello = HelloPayload(sessionNonce: nonce, temporaryID: config.temporaryID, coarse: config.coarseCapabilities,
                                 maxFragmentPayload: config.capabilities.maxFragmentPayload, publicKey: config.identity.coseKey,
                                 role: isInitiator ? 0 : 1)
        try sendControl(.hello, hello.cbor)
    }

    // MARK: receiving

    public func receive(_ channel: Channel, _ data: Data) {
        guard state != .closed else { return }
        switch channel {
        case .control: stats.controlBytesReceived += data.count; handleControl(data)
        case .data: stats.dataBytesReceived += data.count; handleFrame(data)
        case .status: stats.statusBytesReceived += data.count; handleStatus(data)
        }
    }

    private func handleControl(_ record: Data) {
        do {
            let recHash = Hash.sha256(record)
            if seenControl.contains(recHash) { return } // byte-identical duplicate: idempotent
            let keyResolver: (Data) -> COSEKey? = { [weak self] id in
                guard let self else { return nil }
                if id == self.config.identity.deviceID { return self.config.identity.coseKey }
                if id == self.peerKey?.deviceID { return self.peerKey }
                return nil
            }
            let obj: SignedObject
            do { obj = try SignedObject.parse(transferRecord: record, keyResolver: keyResolver) }
            catch let e as RelayError {
                // Pre-HELLO failures only close; afterwards a signed ERROR is sent.
                throw e
            }
            guard let type = obj.type, type.isSessionControl else {
                throw RelayError(.invalidObject, "durable object on control channel")
            }
            // Sequence rule: exact next, else byte-identical duplicate (handled above).
            guard obj.envelope.sequence == recvNext else { throw RelayError(.replayOrSequenceRollback, "control sequence \(obj.envelope.sequence), expected \(recvNext)") }
            if type != .hello { guard obj.origin == peerDeviceID else { throw RelayError(.invalidObject, "control origin != peer") } }
            try checkWorkspace(obj, type)
            seenControl.insert(recHash); recvNext += 1
            emit(.controlReceived(type: type.rawValue, sequence: obj.envelope.sequence, objectID: obj.objectID, bytes: record.count))
            try dispatch(obj, type)
        } catch {
            fail(error, fatal: true)
        }
    }

    private func checkWorkspace(_ obj: SignedObject, _ type: MessageType) throws {
        switch type {
        case .hello:
            guard obj.envelope.workspaceID == RelayConstants.zeroWorkspace else { throw RelayError(.invalidObject, "HELLO workspace must be zero") }
        case .authChallenge, .authResponse:
            guard obj.envelope.workspaceID == config.trust.workspaceID else { throw RelayError(.untrustedWorkspace, "proposed workspace differs") }
        default:
            guard state >= .authorized || type == .error || type == .sessionClose else { throw RelayError(.invalidObject, "\(type) before AUTHORIZED") }
            if state >= .authorized { guard obj.envelope.workspaceID == config.trust.workspaceID else { throw RelayError(.untrustedWorkspace, "workspace") } }
        }
    }

    private func dispatch(_ obj: SignedObject, _ type: MessageType) throws {
        switch type {
        case .hello: try onHello(obj)
        case .authChallenge: try onAuthChallenge(obj)
        case .authResponse: try onAuthResponse(obj)
        case .capabilities: try onCapabilities(obj)
        case .inventory: try onInventory(obj)
        case .objectRequest: try onObjectRequest(obj)
        case .ack: try onAck(obj)
        case .error:
            let e = try ErrorPayload(payload: obj.payload)
            emit(.peerError(code: e.code, offending: e.offendingID))
            if [1001, 1103, 1104].contains(e.code) { state = .closed; closeReason = e.code; emit(.closed(reason: e.code)); transport.disconnect() }
        case .sessionClose:
            let c = try SessionClosePayload(payload: obj.payload)
            closeReason = c.reason; state = .closed; emit(.closed(reason: c.reason)); transport.disconnect()
        default: throw RelayError(.invalidObject, "unexpected control type")
        }
    }

    // MARK: handshake

    private func onHello(_ obj: SignedObject) throws {
        guard state == .connected || (state == .disconnected && !isInitiator) else { throw RelayError(.invalidObject, "unexpected HELLO") }
        guard peerHello == nil else { throw RelayError(.invalidObject, "second HELLO") }
        let h = try HelloPayload(payload: obj.payload)
        guard h.role == (isInitiator ? 1 : 0) else { throw RelayError(.invalidObject, "HELLO role mismatch") }
        guard obj.origin != config.identity.deviceID else { throw RelayError(.invalidObject, "HELLO from self") }
        guard HelloPayload.selectVersion(local: [[1, 0, 0]], remote: h.versions) != nil else { throw RelayError(.unsupportedProtocol, "no common major") }
        peerHello = obj; peerKey = h.publicKey; peerDeviceID = obj.origin
        if isInitiator { responderNonce = h.sessionNonce } else { initiatorNonce = h.sessionNonce }
        if !isInitiator { try sendHello() }
        state = .helloExchanged
        sessionID = Handshake.sessionID(initiatorNonce: initiatorNonce!, responderNonce: responderNonce!)
        let (ih, rh) = isInitiator ? (myHello!, peerHello!) : (peerHello!, myHello!)
        transcriptHash = Handshake.transcriptHash(initiatorHello: ih.objectBytes, responderHello: rh.objectBytes)
        state = .versionSelected
        if isInitiator {
            let ch = AuthChallengePayload(challenge: config.random(32), helloTranscriptHash: transcriptHash!,
                                          workspaceID: config.trust.workspaceID, credentialID: config.credentialObjectID)
            try sendControl(.authChallenge, ch.cbor)
            state = .authenticating
        }
    }

    private func authDigest(challengeObj: SignedObject) throws -> Data {
        let c = try AuthChallengePayload(payload: challengeObj.payload)
        return Handshake.authDigest(initiatorNonce: initiatorNonce!, responderNonce: responderNonce!, challenge: c.challenge,
                                    transcriptHash: transcriptHash!, workspaceID: c.workspaceID, challengeObjectID: challengeObj.objectID)
    }

    private func onAuthChallenge(_ obj: SignedObject) throws {
        guard state == .versionSelected || state == .authenticating, transcriptHash != nil, !respondedToPeer else {
            throw RelayError(.authenticationFailed, "unexpected AUTH_CHALLENGE")
        }
        if isInitiator { guard peerProved else { throw RelayError(.authenticationFailed, "responder challenge before response") } }
        let c = try AuthChallengePayload(payload: obj.payload)
        guard c.helloTranscriptHash == transcriptHash else { throw RelayError(.authenticationFailed, "transcript hash mismatch") }
        guard c.workspaceID == config.trust.workspaceID else { throw RelayError(.untrustedWorkspace, "challenge workspace") }
        let sig = try config.identity.signDigest(try authDigest(challengeObj: obj))
        let resp = AuthResponsePayload(challengeObjectID: obj.objectID, authSignature: sig, membershipCredential: config.credential,
                                       policyEpoch: config.trust.policyEpoch)
        try sendControl(.authResponse, resp.cbor)
        respondedToPeer = true
        state = .authenticating
        if !isInitiator {
            let mine = AuthChallengePayload(challenge: config.random(32), helloTranscriptHash: transcriptHash!,
                                            workspaceID: config.trust.workspaceID, credentialID: config.credentialObjectID)
            try sendControl(.authChallenge, mine.cbor)
        }
        try checkAuthenticated()
    }

    private func onAuthResponse(_ obj: SignedObject) throws {
        guard state == .authenticating, let mine = myChallenge, !peerProved, let key = peerKey, let pid = peerDeviceID else {
            throw RelayError(.authenticationFailed, "unexpected AUTH_RESPONSE")
        }
        let r = try AuthResponsePayload(payload: obj.payload)
        guard r.challengeObjectID == mine.objectID else { throw RelayError(.authenticationFailed, "response to a different challenge") }
        // inner signature: prehashed ES256 over the once-hashed transcript digest (no second hash)
        do { try ES256.verifyDigest(try authDigest(challengeObj: mine), signature: r.authSignature, key: key) }
        catch { throw RelayError(.authenticationFailed, "auth_signature invalid") }
        let cred: WorkspaceUpdatePayload
        do { cred = try config.trust.validateSessionCredential(r.membershipCredential, peerDeviceID: pid, claimedPolicyEpoch: r.policyEpoch) }
        catch let e as RelayError { throw RelayError(e.code == .expiredObject || e.code == .unauthorizedSource || e.code == .untrustedWorkspace ? e.code : .authenticationFailed, e.detail) }
        if let ck = cred.replacementKey, ck != key { throw RelayError(.authenticationFailed, "credential key != HELLO key") }
        peerProved = true; peerPolicyEpoch = r.policyEpoch
        repo?.peerAuthenticated(peerContext, key: key, credential: r.membershipCredential)
        emit(.peerAuthenticated(deviceID: pid, policyEpoch: r.policyEpoch))
        try checkAuthenticated()
    }

    private func checkAuthenticated() throws {
        guard peerProved, respondedToPeer, state == .authenticating else { return }
        state = .authenticated
        state = .authorized // role/object-type policy is the pinned MIP-1 trust policy (loaded with the trust state)
        stats.handshakeMs = now &- stats.startedAtMs
        try sendControl(.capabilities, config.capabilities.cbor)
        sentCapabilities = true
        try maybeLimits()
    }

    private func onCapabilities(_ obj: SignedObject) throws {
        guard state >= .authorized, peerCapabilities == nil else { throw RelayError(.invalidObject, "unexpected CAPABILITIES") }
        let caps = try CapabilitiesInfo(payload: obj.payload)
        guard caps.deviceID == peerDeviceID else { throw RelayError(.invalidObject, "CAPABILITIES device id mismatch") }
        if let hc = peerHello.flatMap({ try? HelloPayload(payload: $0.payload).coarseCapabilities }) {
            try Capabilities.checkProjection(optional: caps.optionalCapabilities, helloCoarse: hc)
        }
        do { limits = try Capabilities.negotiate(local: config.capabilities, remote: caps) }
        catch let e as RelayError { emit(.incompatible(e.detail)); throw e }
        peerCapabilities = caps
        state = .capabilitiesExchanged
        try maybeLimits()
    }

    private func maybeLimits() throws {
        guard sentCapabilities, peerCapabilities != nil, state == .capabilitiesExchanged, limits != nil else { return }
        state = .limitsSelected
        try sendInventory()
    }

    // MARK: inventory

    private func sendInventory() throws {
        guard let repo else { return }
        let entries = try repo.inventory(for: peerContext).sorted { $0.id.lexicographicallyPrecedes($1.id) }
        offered = Set(entries.map { $0.id }); offeredType = Dictionary(uniqueKeysWithValues: entries.map { ($0.id, $0.type) })
        let per = min(RelayConstants.maxInventoryEntriesPerPage, limits?.maxInventoryEntries ?? 32)
        let pages = max(1, (entries.count + per - 1) / per)
        for p in 0..<pages {
            let slice = Array(entries[(p * per)..<min(entries.count, (p + 1) * per)])
            try sendControl(.inventory, InventoryPayload(page: UInt32(p), final: p == pages - 1, entries: slice).cbor)
        }
        sentInventory = true
        try maybeInventoryExchanged()
    }

    private func onInventory(_ obj: SignedObject) throws {
        guard state >= .limitsSelected else { throw RelayError(.invalidObject, "INVENTORY before LIMITS_SELECTED") }
        let inv = try InventoryPayload(payload: obj.payload)
        if inv.page == 0 { peerInvEntries = []; peerInvNextPage = 0; peerInvComplete = false } // changed inventory restarts
        guard inv.page == peerInvNextPage, !peerInvComplete else { throw RelayError(.invalidObject, "inventory page order") }
        guard inv.entries.count <= RelayConstants.maxInventoryEntriesPerPage else { throw RelayError(.limitExceeded, "inventory page > 32") }
        if let last = peerInvEntries.last, let first = inv.entries.first, !last.id.lexicographicallyPrecedes(first.id) {
            throw RelayError(.invalidObject, "inventory not sorted across pages")
        }
        peerInvEntries += inv.entries; peerInvNextPage += 1
        if inv.final { peerInvComplete = true }
        try maybeInventoryExchanged()
    }

    private static func typePriority(_ t: UInt16) -> Int {
        switch t {
        case MessageType.workspaceUpdate.rawValue: return 0
        case MessageType.invalidation.rawValue: return 1
        case MessageType.evidenceAtom.rawValue, MessageType.coverageAttestation.rawValue, MessageType.missionContract.rawValue: return 2
        case MessageType.proofCapsule.rawValue, MessageType.proofReduction.rawValue, MessageType.proofMerge.rawValue,
             MessageType.witnessRequest.rawValue, MessageType.verificationResult.rawValue: return 3
        case MessageType.message.rawValue: return 4
        default: return 5
        }
    }

    private func maybeInventoryExchanged() throws {
        guard sentInventory, peerInvComplete, state == .limitsSelected, let repo else { return }
        state = .inventoryExchanged
        wanted = peerInvEntries.filter { !repo.contains($0.id) && !rejectedIDs.contains($0.id) && Int($0.size) <= (limits?.maxObjectRecord ?? 4096) && (acceptedTypes?.contains($0.type) ?? true) }
            .sorted { (Session.typePriority($0.type), $0.priority, $0.id.hex) < (Session.typePriority($1.type), $1.priority, $1.id.hex) }
        try requestWanted()
    }

    private func requestWanted() throws {
        guard let repo else { return }
        let ids = wanted.map { $0.id }.filter { !wantedIDs.contains($0) }
        guard !ids.isEmpty else { return }
        wantedIDs.formUnion(ids)
        var idx = 0
        while idx < ids.count {
            let chunk = Array(ids[idx..<min(ids.count, idx + RelayConstants.maxRequestIDsPerRequest)])
            idx += chunk.count
            var resume: [(Data, UInt32)] = []
            for id in chunk { if let p = repo.loadPartial(objectID: id), p.prefix.count > 0 { resume.append((id, UInt32(p.prefix.count))) } }
            let req = ObjectRequestPayload(ids: chunk, resume: resume)
            try sendControl(.objectRequest, req.cbor)
            lastRequestRecord = lastControlRecord
        }
        requestedOnce = true
        if transferStartedAt == nil { transferStartedAt = now }
        state = .transferring
        try topUpCredit()
    }

    // MARK: serving requests (sender side)

    private func onObjectRequest(_ obj: SignedObject) throws {
        guard state >= .inventoryExchanged || (state == .limitsSelected && sentInventory) else { throw RelayError(.invalidObject, "OBJECT_REQUEST too early") }
        let req = try ObjectRequestPayload(payload: obj.payload)
        guard let repo, let peer = peerDeviceID else { return }
        for id in req.ids {
            guard offered.contains(id), let rec = try repo.record(for: id) else { continue } // never serve what was not offered
            guard !outbound.contains(where: { $0.objectID == id }) else { continue }
            let start = req.resume.first { $0.0 == id }?.1 ?? 0
            let tid = Handshake.transferID(objectID: id, senderDeviceID: config.identity.deviceID, sessionID: sessionID)
            outbound.append(OutboundTransfer(objectID: id, transferID: tid, record: rec, startOffset: start))
            repo.noteTransferState(objectID: id, peer: peer, state: .queued)
        }
        // Transfer priority: security/workspace update, invalidation, evidence/contracts, capsules, messages; the active head is never preempted.
        let started = outbound.first.map { $0.frameCount > 0 } ?? false
        let head = started ? outbound.removeFirst() : nil
        outbound.sort { (Session.typePriority(offeredType[$0.objectID] ?? 0), $0.objectID.hex) < (Session.typePriority(offeredType[$1.objectID] ?? 0), $1.objectID.hex) }
        if let h = head { outbound.insert(h, at: 0) }
        if state < .transferring { state = .transferring }
        if transferStartedAt == nil { transferStartedAt = now }
        pump()
    }

    private func pump() {
        guard let repo, let peer = peerDeviceID, let lim = limits else { return }
        while let cur = outbound.first {
            // At most one concurrent transfer (MIP-1): serve the head of the queue.
            if let range = cur.retransmitQueue.first {
                let len = min(UInt32(lim.maxFragmentPayload), range.upperBound - range.lowerBound)
                guard sendFrame(cur, offset: range.lowerBound, length: len, retransmit: true) else { return }
                let rest = (range.lowerBound + len)..<range.upperBound
                cur.retransmitQueue.removeFirst()
                if !rest.isEmpty { cur.retransmitQueue.insert(rest, at: 0) }
                continue
            }
            if cur.nextOffset < cur.total {
                let len = min(UInt32(lim.maxFragmentPayload), cur.total - cur.nextOffset)
                guard sendFrame(cur, offset: cur.nextOffset, length: len, retransmit: false) else { return }
                cur.nextOffset += len
                if cur.nextOffset == cur.total { cur.finalSent = true; repo.noteTransferState(objectID: cur.objectID, peer: peer, state: .transferring) }
                continue
            }
            return // everything sent; waiting for the object ACK
        }
    }

    /// Returns false if credit is insufficient (nothing is sent: MUST NOT send payload without credit).
    private func sendFrame(_ t: OutboundTransfer, offset: UInt32, length: UInt32, retransmit: Bool) -> Bool {
        if !retransmit { guard sendCredit.available >= Int(length) else { return false } } // RETRANSMIT consumes no credit
        let payload = t.record.subdata(in: Int(offset)..<Int(offset + length))
        var flags: UInt8 = 0
        if offset == 0 { flags |= FabricFrame.flagFirst }
        if offset + length == t.total { flags |= FabricFrame.flagFinal }
        if retransmit { flags |= FabricFrame.flagRetransmit }
        let frame = FabricFrame(flags: flags, sessionID: sessionID, transferID: t.transferID, objectID: t.objectID, total: t.total, offset: offset, payload: payload)
        let enc = frame.encode()
        do {
            if !retransmit { try sendCredit.consume(Int(length)) }
            try transport.send(.data, enc)
        } catch { fail(error, fatal: false); return false }
        t.frameCount += 1
        stats.framesSent += 1; stats.dataBytesSent += enc.count
        if retransmit { stats.retransmittedFrames += 1; stats.retransmittedBytes += Int(length); t.retransmittedBytes += Int(length) }
        return true
    }

    private func onAck(_ obj: SignedObject) throws {
        let a = try AckPayload(payload: obj.payload)
        guard let repo, let peer = peerDeviceID else { return }
        if a.status == .destinationApplied {
            // Only an audience/destination identity may produce DESTINATION_ACKED. It follows the relay ACK, so the
            // outbound transfer is usually already gone; a destination ACK is judged on the object's audience alone.
            if offeredType[a.objectID] != nil, repo.audience(of: a.objectID)?.contains(peer) ?? false {
                repo.noteTransferState(objectID: a.objectID, peer: peer, state: .destinationAcked)
                emit(.destinationAck(objectID: a.objectID))
            }
            return
        }
        guard let idx = outbound.firstIndex(where: { $0.objectID == a.objectID }) else { return } // acks for unknown transfers are ignored
        switch a.status {
        case .received: break
        case .durablyStored:
            guard a.relay || (repo.audience(of: a.objectID)?.contains(peer) ?? false) else { return }
            repo.noteTransferState(objectID: a.objectID, peer: peer, state: .durablyAckedRelay)
            emit(.relayAck(objectID: a.objectID))
            outbound.remove(at: idx); stats.objectsSent += 1; stats.objectIDsSent.append(a.objectID)
        case .destinationApplied: break
        case .rejected:
            repo.noteTransferState(objectID: a.objectID, peer: peer, state: .rejected)
            outbound.remove(at: idx)
        }
        pump()
    }

    // MARK: data frames (receiver side)

    private func handleFrame(_ data: Data) {
        guard let lim = limits, let peer = peerDeviceID, let repo, state >= .inventoryExchanged else {
            emit(.frameDropped(RelayError(.flowControlViolation, "data before transfer phase"))); return
        }
        let frame: FabricFrame
        do { frame = try FabricFrame.decode(data, maxRecord: lim.maxObjectRecord) }
        catch let e as RelayError {
            stats.badFrames += 1; emit(.frameDropped(e))
            if inbound != nil { try? sendStatus() } // ask again via gap ranges
            return
        } catch { return }
        stats.framesReceived += 1
        guard frame.sessionID == sessionID,
              frame.transferID == Handshake.transferID(objectID: frame.objectID, senderDeviceID: peer, sessionID: sessionID),
              wantedIDs.contains(frame.objectID) else {
            stats.badFrames += 1; emit(.frameDropped(RelayError(.invalidObject, "unsolicited or mis-keyed frame"))); return
        }
        if completedIDs.contains(frame.objectID) || rejectedIDs.contains(frame.objectID) { stats.duplicateFrames += 1; return } // late duplicate of a finished object
        if let cur = inbound, cur.objectID != frame.objectID {
            stats.badFrames += 1; emit(.frameDropped(RelayError(.flowControlViolation, "second concurrent inbound transfer"))); flowViolation(); return
        }
        if inbound == nil {
            let restored = repo.loadPartial(objectID: frame.objectID)
            let prefix = (restored?.total == Int(frame.total)) ? (restored?.prefix ?? Data()) : Data()
            inbound = InboundTransfer(objectID: frame.objectID, transferID: frame.transferID, total: Int(frame.total), restoredPrefix: prefix)
        }
        guard let t = inbound else { return }
        guard Int(frame.total) == t.total else { abortInbound(RelayError(.fragmentIntegrityFailed, "total changed")); return }
        t.lastActivityMs = now
        let newBytes: Int
        do { newBytes = try t.newByteCount(frame) } catch let e as RelayError { abortInbound(e); return } catch { return }
        if newBytes == 0 { stats.duplicateFrames += 1; return } // duplicates are idempotent and consume no credit
        if newBytes <= receiveCredit.outstanding, frame.payload.count > lim.maxFragmentPayload {
            stats.badFrames += 1; emit(.frameDropped(RelayError(.limitExceeded, "frame payload \(frame.payload.count) > negotiated \(lim.maxFragmentPayload)"))); return
        }
        do { try receiveCredit.consume(newBytes) }
        catch { emit(.error(error as! RelayError)); flowViolation(); try? sendControl(.error, ErrorPayload(code: .flowControlViolation, offendingID: frame.objectID, retryable: true).cbor); return }
        t.store(frame)
        do {
            // Checkpoint contiguous bytes before they count toward the advertised durable offset.
            if t.contiguous > t.durableContiguous && !t.isComplete { try repo.checkpointPartial(objectID: t.objectID, total: t.total, prefix: t.prefix) }
            t.markCheckpointed()
        } catch { fail(error, fatal: false) }
        emit(.transferProgress(objectID: t.objectID, received: Int(t.contiguous), total: t.total))
        if t.isComplete { finishInbound(t); return }
        try? topUpCredit(extraAcks: true)
    }

    private func finishInbound(_ t: InboundTransfer) {
        guard let repo, let peer = peerDeviceID else { return }
        let id = t.objectID
        completedIDs.insert(id)
        do {
            let outcome = try repo.accept(record: t.record, expectedObjectID: id, from: peerContext)
            switch outcome {
            case .stored(let oid, let type, let missing, let applied):
                stats.objectsStored += 1; stats.objectIDsReceived.append(oid)
                emit(.objectStored(objectID: oid, type: type, missingDependencies: missing.count))
                // ACK only after the durable commit performed inside accept().
                try sendAck(oid, .durablyStored, relay: true)
                if applied { try sendAck(oid, .destinationApplied, relay: false, destination: config.identity.deviceID) }
                for m in missing where !repo.contains(m) && peerInvEntries.contains(where: { $0.id == m }) && !wantedIDs.contains(m) {
                    if let e = peerInvEntries.first(where: { $0.id == m }) { wanted.append(e) }
                }
            case .duplicate(let oid, _):
                emit(.objectDuplicate(objectID: oid))
                try sendAck(oid, .durablyStored, relay: true) // duplicate returns the previous durable status without reapplying
            }
        } catch let e as RelayError {
            stats.objectsRejected += 1; rejectedIDs.insert(id)
            emit(.objectRejected(objectID: id, code: e.code))
            try? sendAck(id, .rejected, relay: true)   // 14.7: ACK(REJECTED) then ERROR(code, offending id)
            try? sendControl(.error, ErrorPayload(code: e.code, offendingID: id, retryable: e.code == .insufficientStorage).cbor)
        } catch { }
        repo.discardPartial(objectID: id)
        inbound = nil
        wanted.removeAll { $0.id == id }
        if let start = transferStartedAt, wanted.allSatisfy({ !wantedIDs.contains($0.id) || false }) { stats.transferMs = now &- start }
        try? requestWanted()
        try? topUpCredit()
    }

    private func abortInbound(_ e: RelayError) {
        guard let t = inbound else { return }
        emit(.frameDropped(e)); repo?.discardPartial(objectID: t.objectID)
        try? sendControl(.error, ErrorPayload(code: e.code, offendingID: t.objectID, retryable: true).cbor)
        // The transfer restarts from zero on the next grant.
        inbound = nil // credit stays cumulative; the restart consumes fresh credit
        wantedIDs.remove(t.objectID)
        try? requestWanted()
    }

    private func flowViolation() {
        stats.flowViolations += 1
        if stats.flowViolations >= config.maxFlowViolations { fail(RelayError(.flowControlViolation, "repeated violations"), fatal: true) }
    }

    private func sendAck(_ id: Data, _ status: AckStatus, relay: Bool, destination: Data? = nil) throws {
        let a = AckPayload(objectID: id, status: status, relay: relay, storedEpoch: Epoch(kind: .workspaceEpoch, value: config.trust.currentEpoch), destinationID: destination)
        try sendControl(.ack, a.cbor)
    }

    // MARK: status / credit

    private func remainingNeeded() -> Int {
        var n = 0
        if let t = inbound { n += t.total - Int(t.received.ranges.reduce(0) { $0 + ($1.upperBound - $1.lowerBound) }) }
        for e in wanted where wantedIDs.contains(e.id) && e.id != inbound?.objectID && !rejectedIDs.contains(e.id) { n += Int(e.size) }
        return n
    }

    private func topUpCredit(extraAcks: Bool = false) throws {
        guard limits != nil else { return }
        let desired = min(max(config.receiveWindow, limits?.maxFragmentPayload ?? 64), remainingNeeded())
        // cumulative: credit_bytes = distinct payload bytes accepted so far this session + window
        let target = receiveCredit.consumed + desired
        if target > receiveCredit.granted { receiveCredit.raise(to: target); try sendStatus() }
        else if extraAcks { try sendStatus() }
    }

    private func sendStatus(includeTail: Bool = false) throws {
        var acks: [TransferAckEntry] = []
        if let t = inbound {
            acks.append(TransferAckEntry(transferID: t.transferID, contiguousOffset: t.durableContiguous,
                                         missing: includeTail ? t.missingRanges() : t.gapsBelowHighestReceived()))
        }
        let s = CreditStatus(sessionID: sessionID, creditBytes: UInt64(receiveCredit.granted), maxConcurrent: 1, acks: acks)
        let enc = s.encode()
        try transport.send(.status, enc)
        lastStatusAt = now
        stats.statusBytesSent += enc.count
    }

    private func handleStatus(_ data: Data) {
        do {
            let s = try CreditStatus.decode(data)
            guard s.sessionID == sessionID else { throw RelayError(.invalidObject, "status session id") }
            sendCredit.raise(to: s.creditBytes) // cumulative; lower or repeated values are ignored
            for a in s.acks {
                guard let t = outbound.first(where: { $0.transferID == a.transferID }) else { continue }
                t.lastReceiverContiguous = a.contiguousOffset
                for r in a.missing where r.upperBound <= t.total {
                    // Only already-sent bytes can be missing; RETRANSMIT consumes no credit.
                    if r.lowerBound < t.nextOffset, !t.retransmitQueue.contains(where: { $0.overlaps(r) }) {
                        t.retransmitQueue.append(r.lowerBound..<min(r.upperBound, t.nextOffset))
                    }
                }
            }
            pump()
        } catch { emit(.error((error as? RelayError) ?? RelayError(.invalidObject, "status"))) }
    }

    // MARK: timers

    /// Drive timeouts: handshake stall, idle receive (request missing ranges again), control repeat.
    public func tick() {
        guard state != .closed else { return }
        let n = now
        if state < .inventoryExchanged, n &- stats.startedAtMs > config.handshakeTimeoutMs, state != .disconnected {
            fail(RelayError(.transferTimeout, "handshake timeout"), fatal: true); return
        }
        if let t = inbound, n &- t.lastActivityMs >= config.idleTimeoutMs {
            t.lastActivityMs = n
            try? sendStatus(includeTail: true) // idle: everything not yet received (including the tail) is requested again
        }
        // 14.2: re-send an unchanged Status after 1 s while a requested transfer has not started.
        if state == .transferring, inbound == nil, requestedOnce, n &- lastStatusAt >= 1000, wanted.contains(where: { wantedIDs.contains($0.id) && !completedIDs.contains($0.id) }) { try? sendStatus() }
        if state == .transferring, inbound == nil, requestedOnce, !wantedIDs.isEmpty, let rec = lastRequestRecord, n &- lastControlSentAt >= config.idleTimeoutMs,
           wanted.contains(where: { wantedIDs.contains($0.id) }) {
            // Control timeout: repeat the byte-identical signed request (receiver treats duplicates idempotently).
            try? transport.send(.control, rec); lastControlSentAt = n; stats.controlBytesSent += rec.count
        }
    }

    public var pendingOutboundObjectIDs: [Data] { outbound.map { $0.objectID } }
    public var inboundProgress: (objectID: Data, received: Int, total: Int)? { inbound.map { ($0.objectID, Int($0.contiguous), $0.total) } }
}
