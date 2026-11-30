import XCTest
@testable import RelayProtocol
@testable import RelayFabric
@testable import RelayStore
@testable import RelayKit

/// Category: unit (storage). Fault injection here is SIMULATED: a thrown error at a transaction step stands in for power
/// loss; recovery is checked by closing/reopening the SQLite file. It is not a real power-cut test.
final class StoreTests: XCTestCase {
    var dir: URL!
    override func setUpWithError() throws { dir = FileManager.default.temporaryDirectory.appendingPathComponent("relay-store-\(UUID().uuidString)"); try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true) }
    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }
    var dbPath: String { dir.appendingPathComponent("relay.sqlite").path }

    func sampleObject(_ world: SimulatedWorld, deps: [Data] = [], body: String = "hello", seq: UInt64 = 1, node: RelayNode? = nil) throws -> SignedObject {
        let n = try node ?? world.makeNode()
        return try SignedObject.create(Envelope(type: .message, workspaceID: world.workspaceID, origin: n.deviceID, sequence: seq, payload: MessagePayload(body: body).cbor), identity: n.identity)
    }

    func testCommitFetchDedupeAndReopen() throws {
        let w = SimulatedWorld(); let o = try sampleObject(w)
        var s: ObjectStore? = try ObjectStore(path: dbPath)
        XCTAssertEqual(try s!.commit(o, dependencies: [Data(repeating: 1, count: 32)], nowMs: 5), .stored)
        XCTAssertEqual(try s!.commit(o, nowMs: 6), .duplicate)
        XCTAssertEqual(s!.record(for: o.objectID), o.transferRecord); XCTAssertEqual(s!.dependencies(of: o.objectID), [Data(repeating: 1, count: 32)])
        XCTAssertEqual(s!.dependents(of: Data(repeating: 1, count: 32)), [o.objectID])
        s = nil
        let again = try ObjectStore(path: dbPath)
        XCTAssertEqual(again.record(for: o.objectID), o.transferRecord, "durable across reopen")
        XCTAssertEqual(again.sequenceIndexEntry(origin: o.origin, workspace: o.envelope.workspaceID, sequence: 1), o.objectID)
        XCTAssertTrue(again.integrityCheck())
    }

    func testCommitFaultAtEveryStepRecoversPriorOrCompleteState() throws {
        let w = SimulatedWorld()
        for point in StoreFaultPoint.allCases {
            let path = dir.appendingPathComponent("fault-\(point.rawValue).sqlite").path
            let o = try sampleObject(w, body: "fault \(point.rawValue)")
            do {
                let s = try ObjectStore(path: path)
                s.faultHook = { if $0 == point { throw RelayError(.communicationInterrupted, "injected \(point)") } }
                XCTAssertThrowsError(try s.commit(o, dependencies: [Data(repeating: 2, count: 32)], nowMs: 1), "\(point)")
            }
            let reopened = try ObjectStore(path: path)   // "after power loss"
            let present = reopened.contains(o.objectID)
            if point == .afterCommit {
                XCTAssertTrue(present, "committed before the crash: complete new state recovered")
                XCTAssertEqual(reopened.record(for: o.objectID), o.transferRecord)
                XCTAssertEqual(reopened.sequenceIndexEntry(origin: o.origin, workspace: o.envelope.workspaceID, sequence: 1), o.objectID)
                XCTAssertEqual(reopened.dependencies(of: o.objectID).count, 1)
            } else {
                XCTAssertFalse(present, "crash at \(point): prior (empty) state, no partial object")
                XCTAssertNil(reopened.sequenceIndexEntry(origin: o.origin, workspace: o.envelope.workspaceID, sequence: 1), "no orphan dedupe index at \(point)")
                XCTAssertEqual(reopened.dependencies(of: o.objectID).count, 0, "no orphan dependency rows at \(point)")
                // the object can be accepted again afterwards
                XCTAssertEqual(try reopened.commit(o, nowMs: 2), .stored)
            }
            XCTAssertTrue(reopened.integrityCheck())
        }
    }

    func testAckOnlyAfterDurableCommit() throws {
        // Node-level: accept() must not return (=> no ACK) when the commit fails at any pre-commit step.
        let w = SimulatedWorld(); let a = try w.makeNode(), b = try w.makeNode(storePath: dbPath)
        try w.introduce(b, a)
        let o = try a.createMessage("durable-before-ack")
        for p: StoreFaultPoint in [.afterObjectRow, .afterDedupeIndex, .afterDependencyIndexes, .beforeCommit] {
            b.store.faultHook = { if $0 == p { throw RelayError(.insufficientStorage, "injected") } }
            XCTAssertThrowsError(try b.accept(record: o.transferRecord, source: .imported), "\(p)")
            XCTAssertFalse(b.store.contains(o.objectID))
        }
        b.store.faultHook = { if $0 == .afterCommit { throw RelayError(.communicationInterrupted, "power lost after commit, before ACK") } }
        XCTAssertThrowsError(try b.accept(record: o.transferRecord, source: .imported))
        b.store.faultHook = nil
        XCTAssertTrue(b.store.contains(o.objectID), "object recoverable; the lost ACK is simply re-sent as a duplicate acknowledgement")
        if case .duplicate = try b.accept(record: o.transferRecord, source: .imported) {} else { XCTFail("expected duplicate") }
    }

    func testSequenceRollbackAndEquivocationRejected() throws {
        let w = SimulatedWorld(); let n = try w.makeNode()
        let s = try ObjectStore(path: ":memory:")
        let a = try sampleObject(w, body: "first", seq: 7, node: n), b = try sampleObject(w, body: "second", seq: 7, node: n)
        try s.commit(a, nowMs: 1)
        XCTAssertThrowsError(try s.commit(b, nowMs: 2)) { XCTAssertEqual(($0 as? RelayError)?.code, .replayOrSequenceRollback) }
        XCTAssertFalse(s.contains(b.objectID)); XCTAssertTrue(s.auditLog().contains { $0.kind == "rollback" }, "audited")
        // out-of-order unseen sequences are accepted (sparse index)
        XCTAssertNoThrow(try s.commit(try sampleObject(w, body: "late", seq: 3, node: n), nowMs: 3))
    }

    func testDurableSequenceAllocationMonotonicAndNeverReused() throws {
        let ws = Data(repeating: 1, count: 32), org = Data(repeating: 2, count: 32)
        var s: ObjectStore? = try ObjectStore(path: dbPath)
        let seqs = try (0..<5).map { _ in try s!.allocateSequence(workspace: ws, origin: org) }
        XCTAssertEqual(seqs, [1, 2, 3, 4, 5])
        s = nil
        let s2 = try ObjectStore(path: dbPath)
        XCTAssertEqual(try s2.allocateSequence(workspace: ws, origin: org), 6, "never reused after restart")
        XCTAssertEqual(try s2.allocateSequence(workspace: Data(repeating: 9, count: 32), origin: org), 1, "independent per (origin, workspace)")
    }

    func testPartialJournalCheckpointResumeExpiryAndDiscard() throws {
        let s = try ObjectStore(path: dbPath); let id = Data(repeating: 4, count: 32)
        try s.checkpointPartial(objectID: id, total: 500, prefix: Data(repeating: 1, count: 128), nowMs: 1000)
        try s.checkpointPartial(objectID: id, total: 500, prefix: Data(repeating: 1, count: 256), nowMs: 2000)
        XCTAssertEqual(s.loadPartial(objectID: id, nowMs: 3000)?.prefix.count, 256)
        XCTAssertEqual(ObjectStoreReopen.reload(dbPath).loadPartial(objectID: id, nowMs: 3000)?.prefix.count, 256, "durable progress survives restart")
        XCTAssertEqual(s.partialIDs(), [id])
        // object expiry earlier than 24 h wins
        let id2 = Data(repeating: 5, count: 32)
        try s.checkpointPartial(objectID: id2, total: 100, prefix: Data(count: 10), nowMs: 0, objectExpiryMs: 500)
        XCTAssertNil(s.loadPartial(objectID: id2, nowMs: 600))
        XCTAssertNotNil(s.loadPartial(objectID: id, nowMs: 2000 + ObjectStore.partialRetentionMs - 1))
        XCTAssertNil(s.loadPartial(objectID: id, nowMs: 2000 + ObjectStore.partialRetentionMs + 1), "24 h retention: after expiry the next resume offset is 0")
        try s.checkpointPartial(objectID: id, total: 500, prefix: Data(count: 5), nowMs: 9)
        s.discardPartial(objectID: id); XCTAssertNil(s.loadPartial(objectID: id, nowMs: 9))
    }

    func testBoundedStorageEvictionOrderAndProtection() throws {
        let w = SimulatedWorld(); let n = try w.makeNode()
        let s = try ObjectStore(path: ":memory:", maxBytes: 3200)
        // protected object (e.g. evidence/contract) + evictable messages
        let prot = try sampleObject(w, body: String(repeating: "p", count: 700), seq: 1, node: n)
        try s.commit(prot, isProtected: true, nowMs: 1)
        var msgs: [SignedObject] = []
        for i in 0..<2 { let m = try sampleObject(w, body: String(repeating: "m", count: 700) + "\(i)", seq: UInt64(10 + i), node: n); try s.commit(m, nowMs: UInt64(10 + i)); msgs.append(m) }
        let peer = Data(repeating: 8, count: 32)
        // no eviction candidate yet (no ack) => explicit 1204, never silent loss
        let extra = try sampleObject(w, body: String(repeating: "x", count: 700), seq: 99, node: n)
        XCTAssertThrowsError(try s.commit(extra, nowMs: 50)) { XCTAssertEqual(($0 as? RelayError)?.code, .insufficientStorage) }
        XCTAssertTrue(s.contains(prot.objectID) && s.contains(msgs[0].objectID) && s.contains(msgs[1].objectID))
        // relay-acked message becomes evictable; destination-acked goes first
        s.setTransferState(object: msgs[0].objectID, peer: peer, state: .durablyAckedRelay, nowMs: 60)
        s.setTransferState(object: msgs[1].objectID, peer: peer, state: .destinationAcked, nowMs: 61)
        XCTAssertNoThrow(try s.commit(extra, nowMs: 70))
        XCTAssertFalse(s.contains(msgs[1].objectID), "destination-acked replicated data evicted first")
        XCTAssertTrue(s.contains(msgs[0].objectID) && s.contains(prot.objectID))
        XCTAssertTrue(s.auditLog().contains { $0.kind == "evict" }, "eviction is recorded with its reason")
        XCTAssertLessThanOrEqual(s.health().usedBytes, 3200)
        // protected data is never evicted even under pressure
        let more = try sampleObject(w, body: String(repeating: "y", count: 900), seq: 100, node: n)
        s.setTransferState(object: extra.objectID, peer: peer, state: .durablyAckedRelay, nowMs: 80)
        _ = try? s.commit(more, nowMs: 90)
        XCTAssertTrue(s.contains(prot.objectID))
        // expired non-audit data
        let exp = try SignedObject.create(Envelope(type: .message, workspaceID: w.workspaceID, origin: n.deviceID, sequence: 200, payload: MessagePayload(body: "old").cbor, expires: Epoch(kind: .workspaceEpoch, value: 3)), identity: n.identity)
        let s2 = try ObjectStore(path: ":memory:"); try s2.commit(exp, nowMs: 100)
        XCTAssertEqual(s2.evictExpired(workspaceEpoch: 10, nowMs: 110), [exp.objectID])
        let keep = try SignedObject.create(Envelope(type: .message, workspaceID: w.workspaceID, origin: n.deviceID, sequence: 201, payload: MessagePayload(body: "keepme").cbor, expires: Epoch(kind: .workspaceEpoch, value: 3)), identity: n.identity)
        try s2.commit(keep, isProtected: true, nowMs: 100)
        XCTAssertEqual(s2.evictExpired(workspaceEpoch: 10, nowMs: 110), [], "protected objects are never evicted, even when expired")
    }

    func testInventoryExcludesIncompleteAndExpired() throws {
        let w = SimulatedWorld(); let n = try w.makeNode(); let s = try ObjectStore(path: ":memory:")
        let ok = try sampleObject(w, body: "ok", seq: 1, node: n), inc = try sampleObject(w, body: "inc", seq: 2, node: n)
        try s.commit(ok, nowMs: 1); try s.commit(inc, status: .incomplete, dependencies: [Data(repeating: 3, count: 32)], nowMs: 1)
        XCTAssertEqual(s.inventory(nowEpoch: 1).map { $0.id }, [ok.objectID])
        s.setStatus(inc.objectID, .complete); XCTAssertEqual(Set(s.inventory(nowEpoch: 1).map { $0.id }), [ok.objectID, inc.objectID])
        XCTAssertEqual(s.inventory(nowEpoch: 1).map { $0.id }, s.inventory(nowEpoch: 1).map { $0.id }.sorted { $0.lexicographicallyPrecedes($1) })
    }

    // MARK: identity + infrastructure

    func testIdentityPersistsAcrossRestarts() throws {
        let store = FileIdentityStore(url: dir.appendingPathComponent("id.key"))
        let (a, created) = try store.loadOrCreate(); XCTAssertTrue(created)
        let (b, created2) = try store.loadOrCreate(); XCTAssertFalse(created2)
        XCTAssertEqual(a.deviceID, b.deviceID); XCTAssertEqual(a.coseKey.encoded, b.coseKey.encoded)
        let sig = try a.signDigest(Hash.sha256(Data("x".utf8)))
        XCTAssertNoThrow(try ES256.verifyDigest(Hash.sha256(Data("x".utf8)), signature: sig, key: b.coseKey))
    }

    final class FakeProbe: PlatformProbe {
        var bt = BluetoothAvailability.poweredOn, net: Bool? = false
        func bluetooth() -> BluetoothAvailability { bt }
        func internetReachable() -> Bool? { net }
        func aiAvailability() -> String { "none (test)" }
        func permissionSummary() -> String { "test" }
    }

    func testInfrastructureAutoInitialisesOfflineAndRecoversAfterRestart() throws {
        let probe = FakeProbe()
        func make() -> InfrastructureManager { InfrastructureManager(identityStore: FileIdentityStore(url: dir.appendingPathComponent("id.key")), storePath: dbPath, probe: probe) }
        let m1 = make(); let s1 = m1.initialize()
        XCTAssertEqual(s1.state, .ready, "\(s1.steps.map { "\($0.id)=\($0.status) \($0.detail)" })")
        XCTAssertTrue(s1.steps.allSatisfy { $0.status == .ok }, "\(s1.steps)")
        XCTAssertTrue(s1.verificationReady); XCTAssertTrue(s1.workspaceTrusted); XCTAssertEqual(s1.internet, "offline (core unaffected)")
        // leave a resumable partial transfer behind, then "restart the app"
        try m1.node!.store.checkpointPartial(objectID: Data(repeating: 7, count: 32), total: 400, prefix: Data(count: 100), nowMs: UInt64(Date().timeIntervalSince1970 * 1000))
        let obj = try m1.node!.createMessage("persisted"); let dev = s1.deviceID
        let m2 = make(); let s2 = m2.initialize()
        XCTAssertEqual(s2.deviceID, dev, "identity reloaded"); XCTAssertEqual(s2.workspaceID, s1.workspaceID, "workspace trust reloaded")
        XCTAssertEqual(s2.pendingTransfers, 1, "pending partial transfer recovered")
        XCTAssertTrue(m2.node!.store.contains(obj.objectID))
        XCTAssertNotNil(m2.node!.ownCredential); XCTAssertNotNil(m2.node!.trust?.membership(of: m2.node!.deviceID))
        // Bluetooth off => degraded, not faulted; core still initialised
        probe.bt = .poweredOff; XCTAssertEqual(make().initialize().state, .degraded)
        XCTAssertEqual(InfrastructureManager.selfTest().ok, true)
    }

    func testInfrastructureFaultsOnUnopenableStore() throws {
        let m = InfrastructureManager(identityStore: FileIdentityStore(url: dir.appendingPathComponent("id.key")), storePath: "/nonexistent-dir/x/relay.sqlite", probe: nil)
        let s = m.initialize()
        XCTAssertEqual(s.state, .faulted); XCTAssertFalse(s.errors.isEmpty)
    }
}

enum ObjectStoreReopen { static func reload(_ p: String) -> ObjectStore { try! ObjectStore(path: p) } }
