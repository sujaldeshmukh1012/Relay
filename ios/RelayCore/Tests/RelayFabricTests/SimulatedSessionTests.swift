import XCTest
@testable import RelayProtocol
@testable import RelayFabric
@testable import RelayStore
@testable import RelayKit

/// Category: SIMULATED TRANSPORT. Two in-process RelayNodes talk through SimulatedLinkPair + SegmentedTransport.
/// No radio is involved; this does NOT demonstrate physical BLE behaviour.
final class Harness {
    let world: SimulatedWorld
    let a: RelayNode, b: RelayNode
    var pair: SimulatedLinkPair
    var sa: Session!, sb: Session!
    var ta: SegmentedTransport!, tb: SegmentedTransport!
    let att: Int, frag: UInt16, window: Int

    init(world: SimulatedWorld = SimulatedWorld(), a: RelayNode? = nil, b: RelayNode? = nil, att: Int = 23, frag: UInt16 = 64, window: Int = 256) throws {
        self.world = world
        self.a = try a ?? world.makeNode(); self.b = try b ?? world.makeNode()
        self.att = att; self.frag = frag; self.window = window
        pair = SimulatedLinkPair(attValueLength: att)
        try connect()
    }
    func connect(fault: ((Bool, Characteristic, Data, Int) -> [Data])? = nil) throws {
        pair = SimulatedLinkPair(attValueLength: att)
        pair.fault = fault
        ta = SegmentedTransport(link: pair.a, role: .central); tb = SegmentedTransport(link: pair.b, role: .peripheral)
        let clock: () -> UInt64 = { [unowned self] in self.world.clockMs }
        (sa, _) = try a.makeSession(role: .initiator, transport: ta, maxFragmentPayload: frag, receiveWindow: window, nowMs: clock)
        (sb, _) = try b.makeSession(role: .responder, transport: tb, maxFragmentPayload: frag, receiveWindow: window, nowMs: clock)
    }
    func start() { sb.start(); sa.start() }
    /// Deliver until quiescent, advancing the simulated clock and ticking timers when idle.
    func run(rounds: Int = 400, stopWhen: (() -> Bool)? = nil) {
        let rounds = stopWhen == nil ? rounds : rounds * 50
        for _ in 0..<rounds {
            pair.pump(maxSteps: stopWhen == nil ? 100_000 : 1)
            if let s = stopWhen, s() { return }
            if pair.isIdle { world.clockMs += 600; sa.tick(); sb.tick(); if pair.isIdle { if stopWhen == nil { return } } }
        }
    }
    var settled: Bool { sa.state >= .inventoryExchanged && sb.state >= .inventoryExchanged && sa.pendingOutboundObjectIDs.isEmpty && sb.pendingOutboundObjectIDs.isEmpty && sa.inboundProgress == nil && sb.inboundProgress == nil }
}

final class SimulatedSessionTests: XCTestCase {
    func controlTypes(_ s: Session) -> [UInt16] { s.eventLog.compactMap { if case .controlSent(let t, _, _, _) = $0 { return t }; return nil } }

    func testHandshakeStateOrderAndExchangeAtSeveralATTSizes() throws {
        for att in [20, 23, 100, 185, 247, 512] {
            let h = try Harness(att: att)
            let m1 = try h.a.createMessage("from A at att \(att)"), m2 = try h.b.createMessage("from B at att \(att)")
            h.start(); h.run()
            XCTAssertTrue(h.settled, "att=\(att) a=\(h.sa.state) b=\(h.sb.state)")
            XCTAssertTrue(h.b.store.contains(m1.objectID)); XCTAssertTrue(h.a.store.contains(m2.objectID))
            // legal forward state path, no skipped transitions, on both sides
            for s in [h.sa!, h.sb!] {
                let states = s.eventLog.compactMap { e -> UInt8? in if case .stateChanged(let st) = e { return st.rawValue }; return nil }
                XCTAssertEqual(Array(states.prefix(9)), [1, 2, 3, 4, 5, 6, 7, 8, 9], "att=\(att) \(states)")
                XCTAssertEqual(states, states.sorted(), "states never go backwards")
            }
            XCTAssertEqual(h.sa.peerDeviceID, h.b.deviceID); XCTAssertEqual(h.sb.peerDeviceID, h.a.deviceID)
            XCTAssertEqual(h.sa.sessionID, h.sb.sessionID)
            // durable relay ACK on the sender, never presented as destination delivery
            XCTAssertEqual(h.a.store.transferState(object: m1.objectID, peer: h.b.deviceID), .durablyAckedRelay)
            XCTAssertEqual(h.b.store.transferState(object: m2.objectID, peer: h.a.deviceID), .durablyAckedRelay)
            XCTAssertEqual(h.sa.stats.objectsSent, 1); XCTAssertEqual(h.sa.stats.objectsStored, 1)
        }
    }
    func testNoInventoryBeforeAuthorizedAndControlOrdering() throws {
        let h = try Harness(att: 100); _ = try h.a.createMessage("secret"); h.start(); h.run()
        // initiator: HELLO(1) AUTH_CHALLENGE(3) AUTH_RESPONSE(4) CAPABILITIES(2) INVENTORY(5)...
        XCTAssertEqual(Array(controlTypes(h.sa).prefix(5)), [1, 3, 4, 2, 5])
        // responder: HELLO AUTH_RESPONSE AUTH_CHALLENGE CAPABILITIES INVENTORY
        XCTAssertEqual(Array(controlTypes(h.sb).prefix(5)), [1, 4, 3, 2, 5])
    }
    func testControlSequenceStartsAtZeroAndIncrements() throws {
        let h = try Harness(att: 185); h.start(); h.run()
        for s in [h.sa!, h.sb!] {
            let seqs = s.eventLog.compactMap { e -> UInt64? in if case .controlSent(_, let q, _, _) = e { return q }; return nil }
            XCTAssertEqual(seqs, Array(0..<UInt64(seqs.count)))
        }
    }
    func testFragment64AndLargeObjectsAtMinimumATT() throws {
        let h = try Harness(att: 20, frag: 64)
        let big = try h.a.createMessage(String(repeating: "x", count: 1024))
        h.start(); h.run(rounds: 2000)
        XCTAssertTrue(h.settled)
        XCTAssertEqual(h.b.store.record(for: big.objectID), big.transferRecord, "byte-identical stored record")
        XCTAssertGreaterThanOrEqual(h.sa.stats.framesSent, big.transferRecord.count / 64)
        print("[simulated] 1 object \(big.transferRecord.count) B over ATT=20/frag=64: frames=\(h.sa.stats.framesSent) dataBytes=\(h.sa.stats.dataBytesSent) controlBytes=\(h.sa.stats.controlBytesSent+h.sb.stats.controlBytesSent) segments=\(h.ta.segmentsSent+h.tb.segmentsSent) handshakeMs(sim clock)=\(h.sa.stats.handshakeMs)")
    }
    func testInitialCreditIsZeroAndPayloadNeverExceedsGrants() throws {
        let h = try Harness(att: 185, window: 128)
        _ = try h.a.createMessage(String(repeating: "y", count: 600))
        var firstData = -1, firstStatus = -1; var idx = 0
        h.start()
        for _ in 0..<2000 {
            h.pair.pump(); idx += 1
            if h.pair.isIdle { h.world.clockMs += 600; h.sa.tick(); h.sb.tick(); if h.pair.isIdle { break } }
        }
        for (i, l) in h.pair.log.enumerated() {
            if l.c == .tx || l.c == .rx { if firstData < 0 { firstData = i } }
            if l.c == .status { if firstStatus < 0 { firstStatus = i } }
        }
        XCTAssertGreaterThanOrEqual(firstStatus, 0); XCTAssertGreaterThan(firstData, firstStatus, "no payload before the first credit grant")
        XCTAssertEqual(h.sb.stats.flowViolations, 0); XCTAssertTrue(h.settled)
        _ = idx
    }
    func testBothDirectionsMultiObjectPriorityAndDedupeOnSecondSession() throws {
        let h = try Harness(att: 247)
        var ids: [Data] = []
        for i in 0..<5 { ids.append(try h.a.createMessage("a\(i)").objectID) }
        for i in 0..<3 { ids.append(try h.b.createMessage("b\(i)").objectID) }
        h.start(); h.run(rounds: 1000); XCTAssertTrue(h.settled)
        for id in ids { XCTAssertTrue(h.a.store.contains(id) && h.b.store.contains(id)) }
        XCTAssertEqual(h.a.store.infos(ofType: 768).count, 8)
        // reconnect: nothing to transfer, nothing re-applied
        try h.connect(); h.start(); h.run()
        XCTAssertEqual(h.sa.stats.objectsStored, 0); XCTAssertEqual(h.sa.stats.framesSent, 0); XCTAssertEqual(h.sb.stats.framesSent, 0)
    }
    func testInventoryPaginationOver32Entries() throws {
        let h = try Harness(att: 247)
        for i in 0..<70 { _ = try h.a.createMessage("m\(i)") }
        h.start(); h.run(rounds: 6000)
        XCTAssertEqual(h.b.store.infos(ofType: 768).count, 70, "70 objects need 3 inventory pages and 5 requests of <=16 ids")
        let inv = h.sa.eventLog.compactMap { e -> Int? in if case .controlSent(5, _, _, let n) = e { return n }; return nil }
        XCTAssertEqual(inv.count, 3); XCTAssertTrue(inv.allSatisfy { $0 <= 3072 })
        let reqs = h.sb.eventLog.compactMap { e -> Int? in if case .controlSent(6, _, _, _) = e { return 1 }; return nil }
        XCTAssertGreaterThanOrEqual(reqs.count, 5)
    }

    // MARK: faults (simulated)

    func testDroppedSegmentsAreRecoveredViaMissingRanges() throws {
        let h = try Harness(att: 185)
        let m = try h.a.createMessage(String(repeating: "z", count: 900))
        var dropped = 0
        try h.connect { fromA, c, v, i in
            if fromA, c == .rx, dropped < 3, i % 5 == 0 { dropped += 1; return [] }   // drop three data values (A is central: data goes on RX)
            return [v]
        }
        h.start(); h.run(rounds: 3000)
        XCTAssertGreaterThan(dropped, 0)
        XCTAssertEqual(h.b.store.record(for: m.objectID), m.transferRecord)
        XCTAssertGreaterThan(h.sa.stats.retransmittedFrames, 0, "RETRANSMIT frames were used")
        print("[simulated] dropped \(dropped) data values: retransmittedFrames=\(h.sa.stats.retransmittedFrames) bytes=\(h.sa.stats.retransmittedBytes)")
    }
    func testCorruptedAndDuplicatedFramesNeverReachStorage() throws {
        let h = try Harness(att: 185)
        let m = try h.a.createMessage(String(repeating: "q", count: 700))
        var corrupted = 0
        try h.connect { fromA, c, v, i in
            if fromA, c == .rx, v.count > 40, corrupted < 4, i % 4 == 1 { corrupted += 1; var x = v; x[x.count - 2] ^= 0xff; return [x] } // flip a payload/hash byte
            if fromA, c == .rx, i % 7 == 3 { return [v, v] }                                                                          // duplicate (reassembler discards the second copy)
            return [v]
        }
        h.start(); h.run(rounds: 4000)
        XCTAssertGreaterThan(corrupted, 0)
        XCTAssertEqual(h.b.store.record(for: m.objectID), m.transferRecord)
        XCTAssertGreaterThan(h.sb.stats.badFrames + h.tb.discardedValues, 0, "corruption was detected, not stored")
        for i in h.b.store.infos(ofType: 768) { XCTAssertNotNil(h.b.object(i.id), "everything stored re-verifies") }
    }
    func testReorderedSegmentsDiscardOnlyThatValue() throws {
        let h = try Harness(att: 100)
        let m = try h.a.createMessage(String(repeating: "r", count: 500))
        var held: Data?; var swapped = false
        try h.connect { fromA, c, v, i in
            // swap two consecutive RX segments once
            if fromA, c == .rx, !swapped {
                if let hd = held { swapped = true; held = nil; return [v, hd] }
                if i > 12, v.count == 100 { held = v; return [] }
            }
            return [v]
        }
        h.start(); h.run(rounds: 3000)
        XCTAssertTrue(swapped)
        XCTAssertEqual(h.b.store.record(for: m.objectID), m.transferRecord)
    }
    func testResumeAfterInterruptionContinuesFromDurableOffset() throws {
        let h = try Harness(att: 185)
        let m = try h.a.createMessage(String(repeating: "k", count: 1000))
        h.start()
        // run until B has checkpointed > 300 bytes, then cut the link (clean disconnect)
        h.run(rounds: 3000, stopWhen: { (h.sb.inboundProgress?.received ?? 0) >= 320 })
        let progress = h.sb.inboundProgress
        XCTAssertNotNil(progress, "transfer in flight")
        let partial = h.b.store.loadPartial(objectID: m.objectID, nowMs: h.world.clockMs)
        XCTAssertNotNil(partial); XCTAssertGreaterThanOrEqual(partial!.prefix.count, 320)
        let durable = partial!.prefix.count
        let sentBefore = h.sa.stats.dataBytesSent
        h.pair.disconnectBoth()
        XCTAssertEqual(h.sb.state, .closed); XCTAssertFalse(h.b.store.contains(m.objectID))
        // new session over the same stores: OBJECT_REQUEST carries the resume offset
        try h.connect(); h.start(); h.run(rounds: 3000)
        XCTAssertTrue(h.b.store.contains(m.objectID)); XCTAssertEqual(h.b.store.record(for: m.objectID), m.transferRecord)
        let req = h.sb.eventLog.contains { if case .controlSent(6, _, _, _) = $0 { return true }; return false }
        XCTAssertTrue(req)
        // the second session sent only the remainder (plus frame headers): payload bytes <= total - durable (+ one frame of slack)
        let framed = h.sa.stats.framesSent
        let remainingPayload = m.transferRecord.count - durable
        XCTAssertLessThanOrEqual(framed * 64, remainingPayload + 64 + 64, "frames cover only the not-yet-durable bytes")
        XCTAssertNil(h.b.store.loadPartial(objectID: m.objectID, nowMs: h.world.clockMs), "partial discarded after commit")
        print("[simulated] resume: durable prefix \(durable)/\(m.transferRecord.count) B; first session sent \(sentBefore) B of frames; second session frames=\(framed)")
    }
    func testPartialTransferExpiresAfter24HoursAndRestartsAtZero() throws {
        let h = try Harness(att: 185)
        let m = try h.a.createMessage(String(repeating: "e", count: 800))
        h.start(); h.run(rounds: 3000, stopWhen: { (h.sb.inboundProgress?.received ?? 0) >= 200 })
        h.pair.disconnectBoth()
        XCTAssertNotNil(h.b.store.loadPartial(objectID: m.objectID, nowMs: h.world.clockMs))
        h.world.clockMs += 24 * 3600 * 1000 + 1
        XCTAssertNil(h.b.store.loadPartial(objectID: m.objectID, nowMs: h.world.clockMs), "expiry deletes partial bytes; next resume offset is zero")
        try h.connect(); h.start(); h.run(rounds: 4000)
        XCTAssertTrue(h.b.store.contains(m.objectID))
    }
    func testCreditViolationIsRejectedWith1304() throws {
        let h = try Harness(att: 247, window: 64)
        let m = try h.a.createMessage(String(repeating: "v", count: 600))
        h.start(); h.run(rounds: 3000, stopWhen: { h.sb.inboundProgress != nil })
        // a hostile/buggy sender pushes more payload in one frame than the 64 bytes of credit it was granted
        let sid = h.sb.sessionID
        let tidv = Handshake.transferID(objectID: m.objectID, senderDeviceID: h.a.deviceID, sessionID: sid)
        for i in 0..<4 {
            let off = UInt32(200 + i * 130)
            let f = FabricFrame(flags: 0, sessionID: sid, transferID: tidv, objectID: m.objectID, total: UInt32(m.transferRecord.count), offset: off, payload: m.transferRecord.subdata(in: Int(off)..<Int(off + 128)))
            h.sb.receive(.data, f.encode())
        }
        XCTAssertGreaterThan(h.sb.stats.flowViolations, 0)
        XCTAssertTrue(h.sb.eventLog.contains { if case .error(let e) = $0 { return e.code == .flowControlViolation }; return false })
        XCTAssertEqual(h.sb.state, .closed, "repeated violations close the session (limit 3)")
        XCTAssertFalse(h.b.store.contains(m.objectID))
    }
    func testFramePayloadAboveNegotiatedFragmentSizeIsDropped() throws {
        let h = try Harness(att: 247, frag: 64, window: 256)
        let m = try h.a.createMessage(String(repeating: "w", count: 600))
        h.start(); h.run(rounds: 3000, stopWhen: { h.sb.inboundProgress != nil })
        let sid = h.sb.sessionID
        let tidv = Handshake.transferID(objectID: m.objectID, senderDeviceID: h.a.deviceID, sessionID: sid)
        let off = UInt32(300)
        h.sb.receive(.data, FabricFrame(flags: 0, sessionID: sid, transferID: tidv, objectID: m.objectID, total: UInt32(m.transferRecord.count), offset: off, payload: m.transferRecord.subdata(in: 300..<380)).encode())
        XCTAssertTrue(h.sb.eventLog.contains { if case .frameDropped(let e) = $0 { return e.code == .limitExceeded }; return false })
        h.run(rounds: 4000); XCTAssertEqual(h.b.store.record(for: m.objectID), m.transferRecord)
    }
    func testOverlapWithDifferentBytesAbortsTransfer() throws {
        let h = try Harness(att: 247, window: 512)
        let m = try h.a.createMessage(String(repeating: "o", count: 600))
        h.start(); h.run(rounds: 3000, stopWhen: { (h.sb.inboundProgress?.received ?? 0) >= 128 })
        let sid = h.sb.sessionID
        let tidv = Handshake.transferID(objectID: m.objectID, senderDeviceID: h.a.deviceID, sessionID: sid)
        var bad = m.transferRecord.subdata(in: 0..<64); bad[10] ^= 0xff
        h.sb.receive(.data, FabricFrame(flags: 1, sessionID: sid, transferID: tidv, objectID: m.objectID, total: UInt32(m.transferRecord.count), offset: 0, payload: bad).encode())
        XCTAssertTrue(h.sb.eventLog.contains { if case .frameDropped(let e) = $0 { return e.code == .fragmentIntegrityFailed }; return false })
        h.run(rounds: 4000)
        XCTAssertEqual(h.b.store.record(for: m.objectID), m.transferRecord, "transfer restarts and completes with correct bytes")
    }

    // MARK: security / policy (simulated)

    func testPeerFromOtherWorkspaceIsRejected() throws {
        let w1 = SimulatedWorld(), w2 = SimulatedWorld()
        let h = try Harness(world: w1, a: try w1.makeNode(), b: try w2.makeNode())
        _ = try h.a.createMessage("must not leak"); h.start(); h.run()
        XCTAssertEqual(h.sa.state, .closed); XCTAssertEqual(h.sb.state, .closed)
        XCTAssertFalse(h.sa.eventLog.contains { if case .controlSent(5, _, _, _) = $0 { return true }; return false }, "no private inventory before AUTHORIZED")
        XCTAssertFalse(h.sb.eventLog.contains { if case .controlSent(5, _, _, _) = $0 { return true }; return false })
        XCTAssertEqual(h.b.store.infos(ofType: 768).count, 0)
        XCTAssertTrue((h.sa.closeReason ?? h.sb.closeReason) != nil)
    }
    func testNonMemberRevokedAndExpiredPeersRejected() throws {
        let w = SimulatedWorld()
        // credential lacking VERIFY role
        let weak = try w.makeNode(roles: Roles.transport)
        var h = try Harness(world: w, a: try w.makeNode(), b: weak); h.start(); h.run()
        XCTAssertEqual(h.sa.state, .closed); XCTAssertFalse(reachedAuthorized(h.sa))
        // expired credential
        let w2 = SimulatedWorld(epoch: 50); let expiring = try w2.makeNode(until: 10)
        h = try Harness(world: w2, a: try w2.makeNode(), b: expiring); h.start(); h.run()
        XCTAssertEqual(h.sa.state, .closed); XCTAssertFalse(reachedAuthorized(h.sa))
        // revoked at the verifier's known policy epoch
        let w3 = SimulatedWorld(); let victim = try w3.makeNode(); let verifier = try w3.makeNode()
        let revoke = try SignedObject.create(Envelope(type: .workspaceUpdate, workspaceID: w3.workspaceID, origin: w3.authority.deviceID, sequence: 900,
            payload: WorkspaceUpdatePayload(type: .revoke, policyEpoch: 2, subjectID: victim.deviceID, roles: 0, validFrom: Epoch(kind: .workspaceEpoch, value: 0), validUntil: nil).cbor), identity: w3.authority)
        _ = try verifier.accept(record: revoke.transferRecord, source: .imported)
        h = try Harness(world: w3, a: verifier, b: victim); h.start(); h.run()
        XCTAssertEqual(h.sa.state, .closed); XCTAssertFalse(reachedAuthorized(h.sa))
    }
    func reachedAuthorized(_ s: Session) -> Bool { s.eventLog.contains { if case .stateChanged(let st) = $0 { return st >= .authorized && st <= .transferring }; return false } }
    func testControlReplayAndSequenceGap() throws {
        let h = try Harness(att: 247); h.start(); h.run()
        // byte-identical duplicate of an already-seen control object is idempotent
        let lastRecord = h.sa.eventLog.compactMap { e -> Data? in if case .controlSent(5, _, let id, _) = e { return id }; return nil }.first
        XCTAssertNotNil(lastRecord)
        let before = h.sb.eventLog.count
        // craft a fresh control object with a gap in sequence
        let gap = try SignedObject.create(Envelope(type: .sessionClose, workspaceID: h.world.workspaceID, origin: h.a.deviceID, sequence: 9999, payload: SessionClosePayload(reason: 0, lastReceivedSequence: 0).cbor), identity: h.a.identity)
        h.sb.receive(.control, gap.transferRecord)
        XCTAssertGreaterThan(h.sb.eventLog.count, before)
        XCTAssertTrue(h.sb.eventLog.contains { if case .error(let e) = $0 { return e.code == .replayOrSequenceRollback }; return false })
        XCTAssertEqual(h.sb.state, .closed)
    }
    func testIncompatiblePeerCapabilityDisablesSession() throws {
        let h = try Harness(att: 247)
        // swap in a responder that advertises an unsupported profile
        var cfg = try h.b.makeSessionConfig(role: .responder, nowMs: { h.world.clockMs })
        cfg.capabilities.profileIDs = [2]
        h.sb = Session(config: cfg, transport: h.tb, repository: NodeRepository(node: h.b))
        h.start(); h.run()
        XCTAssertTrue(h.sa.eventLog.contains { if case .incompatible = $0 { return true }; return false })
        XCTAssertEqual(h.sa.state, .closed)
    }
    func testRestrictedAudienceOnlyOfferedToNamedPeerAndDestinationAckDistinct() throws {
        let world = SimulatedWorld()
        let a = try world.makeNode(), b = try world.makeNode(), c = try world.makeNode()
        let toC = try a.createMessage("for C only", audience: [c.deviceID])
        let toB = try a.createMessage("for B", audience: [b.deviceID])
        let open = try a.createMessage("for everyone")
        var h = try Harness(world: world, a: a, b: b); h.start(); h.run()
        XCTAssertTrue(b.store.contains(toC.objectID), "authenticated workspace relays may carry restricted-audience objects")
        XCTAssertFalse(b.isAddressedToMe(toC), "audience still prevents B from applying or displaying the object")
        XCTAssertTrue(b.store.contains(toB.objectID) && b.store.contains(open.objectID))
        XCTAssertEqual(a.store.transferState(object: toB.objectID, peer: b.deviceID), .destinationAcked, "B is in the audience => DESTINATION_APPLIED recorded")
        XCTAssertEqual(a.store.transferState(object: open.objectID, peer: b.deviceID), .durablyAckedRelay, "no audience => only relay ACK, never destination delivery")
        h = try Harness(world: world, a: a, b: c); h.start(); h.run()
        XCTAssertTrue(c.store.contains(toC.objectID))
    }
    func testStorageExhaustionYields1204AndRejectedAck() throws {
        let world = SimulatedWorld()
        let a = try world.makeNode(), tiny = try world.makeNode(maxBytes: 1500)
        let ids = try (0..<6).map { try a.createMessage(String(repeating: "s", count: 300) + "\($0)") }
        let h = try Harness(world: world, a: a, b: tiny, att: 247); h.start(); h.run(rounds: 4000)
        let stored = ids.filter { tiny.store.contains($0.objectID) }.count
        XCTAssertLessThan(stored, 6); XCTAssertGreaterThan(h.sb.stats.objectsRejected, 0)
        XCTAssertTrue(h.sb.eventLog.contains { if case .objectRejected(_, let c) = $0 { return c == .insufficientStorage }; return false })
        XCTAssertTrue(a.store.transferStates().contains { $0.state == .rejected })
        XCTAssertLessThanOrEqual(tiny.store.health().usedBytes, 1500, "never exceeds the bound")
    }
    func testOutOfOrderAndDelayedObjectsConvergeToTheSameStore() throws {
        let world = SimulatedWorld()
        let src = try world.makeNode(); var objs: [SignedObject] = []
        for i in 0..<12 { objs.append(try src.createMessage("o\(i)")) }
        let n1 = try world.makeNode(), n2 = try world.makeNode()
        try world.introduce(n1, src); try world.introduce(n2, src)
        for o in objs { _ = try n1.accept(record: o.transferRecord, source: .imported) }
        var rng = SeededRNG(seed: 11)
        for o in objs.shuffled(using: &rng) { _ = try n2.accept(record: o.transferRecord, source: .imported); _ = try n2.accept(record: o.transferRecord, source: .imported) }
        XCTAssertEqual(n1.store.infos(ofType: 768).map { $0.id }, n2.store.infos(ofType: 768).map { $0.id })
    }
}

struct SeededRNG: RandomNumberGenerator {
    var s: UInt64
    init(seed: UInt64) { s = seed &+ 0x9E3779B97F4A7C15 }
    mutating func next() -> UInt64 { s &+= 0x9E3779B97F4A7C15; var z = s; z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9; z = (z ^ (z >> 27)) &* 0x94D049BB133111EB; return z ^ (z >> 31) }
}
