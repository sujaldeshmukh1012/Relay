import XCTest
@testable import RelayProtocol
@testable import RelayFabric
@testable import RelayProsp
@testable import RelayStore
@testable import RelayKit

/// Category: SIMULATED TRANSPORT. Logic-level rehearsal of conformance/scenarios/ios-android-esp32.md with three in-process
/// nodes standing in for iOS (A), Android (B) and ESP32 (C). It proves the object/verification logic composes; it is NOT the
/// physical scenario and says nothing about BLE hardware or the other platforms' code.
final class ScenarioSimulatedTests: XCTestCase {
    func link(_ w: SimulatedWorld, _ x: RelayNode, _ y: RelayNode, att: Int = 185) throws -> Harness {
        let h = try Harness(world: w, a: x, b: y, att: att); h.start(); h.run(rounds: 3000); XCTAssertTrue(h.settled, "\(h.sa.state)/\(h.sb.state)"); return h
    }

    func testThreeDeviceScenarioLogic() throws {
        let w = SimulatedWorld()
        let ios = try w.makeNode(), android = try w.makeNode(roles: Roles.transport | Roles.verify | Roles.evidenceAuthority), esp = try w.makeNode(roles: Roles.transport | Roles.verify | Roles.evidenceAuthority)
        let ent = DemoContract.entity
        // 1-2: iOS creates and approves contract C, evaluates without evidence -> unresolved P0
        let (cObj, contract) = try ios.createContract(DemoContract.make())
        let (p0, e0) = try ios.createCapsule(contractID: cObj.objectID)
        XCTAssertEqual(e0.state, .incomplete)
        // 3-6: iOS -> Android; Android validates a manual observation EA (candidate -> authorised observation), reduces P0 into PA
        _ = try link(w, ios, android)
        XCTAssertEqual(android.store.record(for: cObj.objectID), cObj.transferRecord, "all devices hold the identical contract id")
        let cand = try android.createEvidence(entity: ent, predicate: 1, value: .int(80), unit: UnitID.count, confirmation: .candidate)
        XCTAssertEqual(android.evaluate(contractID: cObj.objectID)?.admittedEvidence, [], "inference/candidate alone is not evidence")
        let ea = try android.createEvidence(entity: ent, predicate: 1, value: .int(80), unit: UnitID.count, confirmation: .observed, observation: Data("validated by operator".utf8))
        let (redA, paCap, _) = try android.reduce(parentCapsuleID: p0.objectID)
        // 6-7: Android -> ESP32, durable relay ACK, disconnect
        let h1 = try link(w, android, esp)
        XCTAssertEqual(android.store.transferState(object: paCap.objectID, peer: esp.deviceID), .durablyAckedRelay)
        for o in [cObj, p0, ea, redA, paCap] { XCTAssertTrue(esp.store.contains(o.objectID), "\(o.messageType)") }
        _ = h1
        // 8: ESP32 "power-cycled": recreate node from the same on-disk store would recover; here: objects are in the store and verify again
        for i in esp.store.infos() { XCTAssertNotNil(esp.object(i.id)) }
        // 8-9: ESP32 acquires EE, independently validates EA/EE and reduces PA into PE
        let ee = try esp.createEvidence(entity: ent, predicate: 2, value: .bool(true), unit: UnitID.boolean, observation: Data("manual".utf8))
        let (redE, peCap, evE) = try esp.reduce(parentCapsuleID: paCap.objectID)
        XCTAssertEqual(evE.admittedEvidence.count, 2)
        // 10-11: ESP32 later meets iOS; iOS receives PE + dependencies and recomputes the reduction from C (inside the accept pipeline)
        _ = try link(w, ios, esp)
        XCTAssertEqual(ios.store.info(id: redE.objectID)?.status, .complete, "reduction independently verified on iOS")
        XCTAssertEqual(ios.store.info(id: redA.objectID)?.status, .complete)
        // 12: iOS merges its own independent evidence with EA/EE by set union
        let own = try ios.createEvidence(entity: ent, predicate: 3, value: .bool(true), unit: UnitID.boolean, observation: Data("ios manual".utf8))
        let capA = try ProofCapsule(object: peCap)
        let (selfCap, _) = try ios.createCapsule(contractID: cObj.objectID)
        let merged = try Merge.merge(contract: contract, capsules: [capA, try ProofCapsule(object: selfCap)], objects: ios.allObjectMap(), invalidations: ios.objects(ofType: .invalidation), trust: ios.trust!)
        XCTAssertEqual(merged.unionEvidence, Set([ea.objectID, ee.objectID, own.objectID]).sorted { $0.lexicographicallyPrecedes($1) })
        XCTAssertEqual(merged.evaluation.state, .supported, "capacity 80, water, generator true (alternate power unknown): OR is TRUE")
        let finalEval = ios.evaluate(contractID: cObj.objectID)!
        XCTAssertEqual(finalEval.state, .supported, "A(80>=50) AND B(water) AND (C(generator) OR D) = TRUE")
        let (result, _) = try ios.createResult(contractID: cObj.objectID)
        XCTAssertEqual(result.payload[3]?.uintValue, UInt64(ResultState.supported.rawValue))
        // 13: authorised conflicting evidence -> CONFLICTED at the affected predicate; neither atom erased
        let wrong = try android.createEvidence(entity: ent, predicate: 2, value: .bool(false), unit: UnitID.boolean, observation: Data("tank empty".utf8))
        _ = try link(w, ios, android)
        let conflicted = ios.evaluate(contractID: cObj.objectID)!
        XCTAssertEqual(conflicted.state, .conflicted); XCTAssertEqual(Set(conflicted.conflictingEvidence), [ee.objectID, wrong.objectID])
        XCTAssertTrue(ios.store.contains(ee.objectID) && ios.store.contains(wrong.objectID))
        // 14: valid targeted invalidation reopens only dependent obligations
        let beforeValues = Dictionary(uniqueKeysWithValues: conflicted.nodeValues.map { ($0.nodeID.hex, $0.value) })
        _ = try ios.create(.invalidation, payload: InvalidationRecord.payload(affected: [wrong.objectID, ee.objectID], scope: DemoContract.scope, reason: 1, effective: Epoch(kind: .workspaceEpoch, value: 1)))
        let reopened = ios.evaluate(contractID: cObj.objectID)!
        XCTAssertEqual(reopened.state, .incomplete)
        let waterNode = contract.expression.flatten().first { $0.expr.selectorsUsed.first?.predicate == 2 }!.expr.nodeID
        let capNode = contract.expression.flatten().first { $0.expr.selectorsUsed.first?.predicate == 1 }!.expr.nodeID
        XCTAssertEqual(reopened.value(ofNode: waterNode), .unknown)
        XCTAssertEqual(reopened.value(ofNode: capNode), .true, "unrelated reduction still reproducible")
        XCTAssertEqual(beforeValues[capNode.hex], .true)
        // witness requests name only what is unresolved
        let wit = Witness.generate(contract: contract, evaluation: reopened, trust: ios.trust!)
        XCTAssertTrue(Set(wit.flatMap { $0.predicateIDs }).contains(2))
        XCTAssertFalse(Set(wit.flatMap { $0.predicateIDs }).contains(1))
        print("[simulated] scenario logic: objects on iOS=\(ios.store.infos().count) android=\(android.store.infos().count) esp32=\(esp.store.infos().count)")
    }

    func testProvisioningBlobRoundTripAndImport() throws {
        let w = SimulatedWorld(); let dev = DeviceIdentity.generate()
        let cred = try w.enrollment(for: dev.coseKey, roles: RelayNode.allRoles)
        let blob = try ProvisioningBlob.make(workspaceID: w.workspaceID, authority: w.authority.coseKey, credential: cred)
        let again = try ProvisioningBlob(encoded: blob.encoded)
        XCTAssertEqual(again.workspaceID, w.workspaceID); XCTAssertEqual(again.authorityKey, w.authority.coseKey)
        let node = RelayNode(identity: dev, store: try ObjectStore(path: ":memory:"))
        try node.provision(blob: again)
        XCTAssertEqual(node.trust?.workspaceID, w.workspaceID); XCTAssertNotNil(node.trust?.membership(of: dev.deviceID))
        // a credential for a different device is refused
        let other = RelayNode(identity: .generate(), store: try ObjectStore(path: ":memory:"))
        XCTAssertThrowsError(try other.provision(blob: again))
        XCTAssertThrowsError(try ProvisioningBlob(encoded: Data([0xa0])))
    }
}
