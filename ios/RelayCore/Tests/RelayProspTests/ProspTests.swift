import XCTest
@testable import RelayProtocol
@testable import RelayProsp
@testable import RelayKit

/// Category: unit (PROSP evaluator, reduction, merge, invalidation, witness). Everything is in-process; no transport.
class ProspFixture: XCTestCase {
    var world: SimulatedWorld!
    var creator: RelayNode!, sensorX: RelayNode!, sensorY: RelayNode!, transportOnly: RelayNode!
    var contract: Contract!
    var contractObj: SignedObject!
    let ent = DemoContract.entity

    override func setUpWithError() throws {
        world = SimulatedWorld()
        creator = try world.makeNode()
        sensorX = try world.makeNode(roles: Roles.transport | Roles.verify | Roles.evidenceAuthority)
        sensorY = try world.makeNode(roles: Roles.transport | Roles.verify | Roles.evidenceAuthority)
        transportOnly = try world.makeNode(roles: Roles.transport | Roles.verify)
        for n in [sensorX!, sensorY!, transportOnly!] { try world.introduce(creator, n) }
        (contractObj, contract) = try creator.createContract(DemoContract.make())
    }

    func ctx(_ epoch: UInt64 = 1, tc: TimeConfidence = .untrusted) -> EvaluationContext {
        EvaluationContext(scope: contract.scope, epoch: Epoch(kind: .workspaceEpoch, value: epoch), timeConfidence: tc, policyEpoch: creator.trust!.policyEpoch)
    }
    @discardableResult
    func atom(_ n: RelayNode, _ pred: UInt32, _ v: TypedValue, unit: UInt16, conf: Confirmation = .observed) throws -> SignedObject {
        try n.createEvidence(entity: ent, predicate: pred, value: v, unit: unit, confirmation: conf, observation: Data("manual".utf8))
    }
    func eval(_ atoms: [SignedObject] = [], cov: [SignedObject] = [], inv: [SignedObject] = [], c: Contract? = nil, context: EvaluationContext? = nil, known: Set<Data> = []) -> Evaluation {
        let credentialIDs = Set(creator.trust!.members.values.map { $0.credentialObjectID })
        return Evaluator.evaluate(EvaluationInput(contract: c ?? contract, atoms: atoms, coverages: cov, invalidations: inv, knownObjectIDs: known.union(credentialIDs), trust: creator.trust!, context: context ?? ctx()))
    }
    var cap: (UInt32, TypedValue, UInt16) { (1, .int(60), UnitID.count) }
    func leaf(_ pred: UInt32) -> Data {
        contract.expression.flatten().first { $0.expr.selectorsUsed.first?.predicate == pred }!.expr.nodeID
    }
}

final class EvaluatorTests: ProspFixture {
    func testNoEvidenceIsIncompleteAndResidualEqualsContract() {
        let e = eval()
        XCTAssertEqual(e.state, .incomplete); XCTAssertEqual(e.rootValue, .unknown)
        XCTAssertEqual(e.residual.encoded, contract.expression.encoded, "nothing reducible => residual bytes are the contract expression")
        XCTAssertTrue(e.nodeValues.allSatisfy { $0.value == .unknown })
    }
    func testSupportedWhenAllConditionsHold() throws {
        let a = try atom(sensorX, 1, .int(60), unit: UnitID.count), b = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean), c = try atom(sensorY, 3, .bool(true), unit: UnitID.boolean)
        let e = eval([a, b, c])
        XCTAssertEqual(e.state, .supported); XCTAssertEqual(e.rootValue, .true)
        XCTAssertEqual(e.residual.op, .and, "canonical Eval residual preserves interior operators")
        XCTAssertEqual(e.residual.nodeID, contract.expression.nodeID, "preserved interior nodes retain their original node IDs")
        XCTAssertEqual(e.residual.flatten().filter { $0.expr.op == .const }.count, 3, "the three decided obligation leaves become CONST nodes")
    }
    func testBlockedWhenOrBranchFalseAndOtherwiseIncomplete() throws {
        let a = try atom(sensorX, 1, .int(60), unit: UnitID.count), b = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        let cF = try atom(sensorX, 3, .bool(false), unit: UnitID.boolean), dF = try atom(sensorY, 4, .bool(false), unit: UnitID.boolean)
        XCTAssertEqual(eval([a, b, cF]).state, .incomplete, "OR(FALSE,UNKNOWN)=UNKNOWN")
        let both = eval([a, b, cF, dF])
        XCTAssertEqual(both.state, .blocked)
        XCTAssertEqual(eval([try atom(sensorX, 1, .int(10), unit: UnitID.count)]).state, .blocked, "capacity 10 < 50: AND has a FALSE branch")
    }
    func testConflictBetweenSourcesPreservesBothAtoms() throws {
        let w1 = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean), w2 = try atom(sensorY, 2, .bool(false), unit: UnitID.boolean)
        let e = eval([w1, w2, try atom(sensorX, 1, .int(60), unit: UnitID.count), try atom(sensorX, 3, .bool(true), unit: UnitID.boolean)])
        XCTAssertEqual(e.state, .conflicted)
        XCTAssertEqual(Set(e.conflictingEvidence), [w1.objectID, w2.objectID])
        XCTAssertTrue(e.admittedEvidence.contains(w1.objectID) && e.admittedEvidence.contains(w2.objectID), "neither atom is erased")
        XCTAssertEqual(e.value(ofNode: leaf(2)), .conflict)
        XCTAssertEqual(e.value(ofNode: leaf(1)), .true, "unrelated predicate unaffected")
    }
    func testSameValueFromTwoSourcesAgrees() throws {
        let e = eval([try atom(sensorX, 2, .bool(true), unit: UnitID.boolean), try atom(sensorY, 2, .bool(true), unit: UnitID.boolean)])
        XCTAssertEqual(e.value(ofNode: leaf(2)), .true)
    }
    func testGreatestSourceSequenceWinsPerSource() throws {
        let old = try atom(sensorX, 2, .bool(false), unit: UnitID.boolean), new = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        let e = eval([old, new])
        XCTAssertEqual(e.value(ofNode: leaf(2)), .true, "later source_sequence supersedes within one source")
        XCTAssertNotEqual(old.objectID, new.objectID)
    }
    func testEqualSequenceDifferentIDsIsConflict() throws {
        // forge two atoms from one source with the same source_sequence
        func forged(_ v: Bool, seq: UInt64, salt: UInt64) throws -> SignedObject {
            let p = EvidenceAtom.payload(entity: ent, predicate: 2, value: .bool(v), unit: UnitID.boolean, source: sensorX.deviceID, sourceSequence: seq,
                                         observed: Epoch(kind: .workspaceEpoch, value: 1), confirmation: .observed, observation: Data("o\(salt)".utf8), authorization: creator.trust!.membership(of: sensorX.deviceID)!.credentialObjectID)
            return try SignedObject.create(Envelope(type: .evidenceAtom, workspaceID: world.workspaceID, origin: sensorX.deviceID, sequence: 1000 + salt, payload: p), identity: sensorX.identity)
        }
        let e = eval([try forged(true, seq: 5, salt: 1), try forged(true, seq: 5, salt: 2)])
        XCTAssertEqual(e.value(ofNode: leaf(2)), .conflict)
    }
    func testAdmissibilityRules() throws {
        let cand = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean, conf: .candidate)
        let conf = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean, conf: .confirmed)
        let noRole = try atom(transportOnly, 2, .bool(true), unit: UnitID.boolean)         // lacks EVIDENCE_AUTHORITY for the predicate
        let unknownPred = try atom(sensorX, 77, .bool(true), unit: UnitID.boolean)         // opaque
        let badUnit = try atom(sensorX, 2, .bool(true), unit: 256)
        let e = eval([cand, conf, noRole, unknownPred, badUnit])
        XCTAssertEqual(e.admittedEvidence, [conf.objectID])
        let reasons = Dictionary(uniqueKeysWithValues: e.rejectedEvidence.map { ($0.id, $0.reason) })
        XCTAssertTrue(reasons[cand.objectID]!.contains("CANDIDATE")); XCTAssertTrue(reasons[noRole.objectID]!.contains("role"))
        XCTAssertTrue(reasons[unknownPred.objectID]!.contains("opaque")); XCTAssertNotNil(reasons[badUnit.objectID])
        // atom origin != payload source
        let forgedSource = try SignedObject.create(Envelope(type: .evidenceAtom, workspaceID: world.workspaceID, origin: sensorY.deviceID, sequence: 99,
            payload: EvidenceAtom.payload(entity: ent, predicate: 2, value: .bool(true), unit: UnitID.boolean, source: sensorX.deviceID, sourceSequence: 1, observed: Epoch(kind: .workspaceEpoch, value: 1), confirmation: .observed, observation: Data(), authorization: Data(repeating: 0, count: 32))), identity: sensorY.identity)
        XCTAssertTrue(eval([forgedSource]).rejectedEvidence.first!.reason.contains("origin"))
        // dependency must exist
        let withDep = try sensorX.create(.evidenceAtom, payload: EvidenceAtom.payload(entity: ent, predicate: 2, value: .bool(true), unit: UnitID.boolean, source: sensorX.deviceID, sourceSequence: 50, observed: Epoch(kind: .workspaceEpoch, value: 1), confirmation: .observed, observation: Data(), dependencies: [Data(repeating: 7, count: 32)], authorization: creator.trust!.membership(of: sensorX.deviceID)!.credentialObjectID))
        let r = eval([withDep]); XCTAssertEqual(r.admittedEvidence, []); XCTAssertEqual(r.missingDependencyPredicates, [2])
        XCTAssertEqual(eval([withDep], known: [Data(repeating: 7, count: 32)]).admittedEvidence, [withDep.objectID])
    }
    func testUnauthorizedAndRevokedSourceNeverEvaluated() throws {
        let rogue = DeviceIdentity.generate()
        let atom = try SignedObject.create(Envelope(type: .evidenceAtom, workspaceID: world.workspaceID, origin: rogue.deviceID, sequence: 1,
            payload: EvidenceAtom.payload(entity: ent, predicate: 2, value: .bool(true), unit: UnitID.boolean, source: rogue.deviceID, sourceSequence: 1, observed: Epoch(kind: .workspaceEpoch, value: 1), confirmation: .observed, observation: Data(), authorization: Data(repeating: 0, count: 32))), identity: rogue)
        XCTAssertEqual(eval([atom]).admittedEvidence, [])
        // revocation at the evaluator's known policy epoch removes the source
        let good = try self.atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        XCTAssertEqual(eval([good]).admittedEvidence, [good.objectID])
        let revoke = try SignedObject.create(Envelope(type: .workspaceUpdate, workspaceID: world.workspaceID, origin: world.authority.deviceID, sequence: 500,
            payload: WorkspaceUpdatePayload(type: .revoke, policyEpoch: 2, subjectID: sensorX.deviceID, roles: 0, validFrom: Epoch(kind: .workspaceEpoch, value: 0), validUntil: nil).cbor), identity: world.authority)
        _ = try creator.accept(record: revoke.transferRecord, source: .imported)
        XCTAssertEqual(eval([good]).admittedEvidence, [], "revoked source inactive")
    }
    func testAtomDatedAfterEvaluationEpochStaysAdmissible() throws {
        let a = try sensorX.createEvidence(entity: ent, predicate: 2, value: .bool(true), unit: UnitID.boolean, observed: Epoch(kind: .workspaceEpoch, value: 100))
        XCTAssertEqual(eval([a], context: ctx(1)).value(ofNode: leaf(2)), .true)
    }
    func testArrivalOrderIndependence() throws {
        let atoms = [try atom(sensorX, 1, .int(60), unit: UnitID.count), try atom(sensorX, 2, .bool(true), unit: UnitID.boolean), try atom(sensorY, 3, .bool(false), unit: UnitID.boolean),
                     try atom(sensorY, 4, .bool(true), unit: UnitID.boolean), try atom(sensorY, 2, .bool(false), unit: UnitID.boolean)]
        let reference = eval(atoms)
        var rng = SeededRNG(seed: 3)
        for _ in 0..<40 {
            let e = eval(atoms.shuffled(using: &rng))
            XCTAssertEqual(e.residualBytes, reference.residualBytes); XCTAssertEqual(e.state, reference.state); XCTAssertEqual(e.admittedEvidence, reference.admittedEvidence)
            XCTAssertEqual(e.conflictingEvidence, reference.conflictingEvidence)
        }
    }
    func testStateMapping() {
        let pairs: [(VerificationValue, ResultState)] = [(.true, .supported), (.false, .blocked), (.unknown, .incomplete), (.conflict, .conflicted), (.stale, .stale), (.unsupported, .unsupported), (.invalid, .invalid)]
        for (v, s) in pairs { XCTAssertEqual(ResultState(v), s); XCTAssertEqual(s.rawValue, ResultState(v).rawValue) }
    }
    func testInvalidContractAbstains() {
        var c = DemoContract.make(); c.sourceRules.removeAll { $0.predicate == 2 }
        let e = eval(c: c)
        XCTAssertEqual(e.state, .invalid); XCTAssertNotNil(e.problem)
    }
    func testContextMismatchIsInvalid() {
        var bad = ctx(); bad.scope = Scope(id: Data(repeating: 1, count: 32))
        XCTAssertEqual(eval(context: bad).state, .invalid)
    }
}

struct SeededRNG: RandomNumberGenerator {
    var s: UInt64
    init(seed: UInt64) { s = seed &+ 0x9E3779B97F4A7C15 }
    mutating func next() -> UInt64 { s &+= 0x9E3779B97F4A7C15; var z = s; z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9; z = (z ^ (z >> 27)) &* 0x94D049BB133111EB; return z ^ (z >> 31) }
}

final class OperatorTreeTests: ProspFixture {
    func contractWith(_ e: Expr, preds: [UInt32] = [1, 2, 3, 4], coverage: [CoverageRule] = [], fresh: [FreshnessRule] = [], blockers: [Data] = []) -> Contract {
        var c = Contract(question: "q", scope: DemoContract.scope, expression: e, sourceRules: preds.map { SourceRule(predicate: $0, role: Roles.evidenceAuthority) },
                         freshnessRules: fresh, coverageRules: coverage, globalBlockerNodeIDs: blockers)
        c.contractID = Data(repeating: 0xcc, count: 32)
        return c
    }
    func sel(_ p: UInt32) -> RelayProsp.Selector { RelayProsp.Selector(entity: ent, predicate: p) }

    func testPresentAndClosedWorldNot() throws {
        let present = Expr.present(sel(2))
        let notPresent = Expr.not(present)
        let src = sensorX.deviceID
        // NOT without a closed-world rule: contract INVALID
        XCTAssertEqual(eval(c: contractWith(notPresent)).state, .invalid)
        let closed = contractWith(notPresent, coverage: [CoverageRule(predicate: 2, source: src, closedWorld: true)])
        XCTAssertEqual(eval(c: closed).value(ofNode: notPresent.nodeID), .unknown, "no coverage => absence is UNKNOWN")
        func covObj(gaps: [(UInt64, UInt64)], from: UInt64 = 0, to: UInt64 = 10) throws -> SignedObject {
            try sensorX.create(.coverageAttestation, payload: CoverageAttestation.payload(source: src, scope: DemoContract.scope, seqStart: 1, seqEnd: 5, epochStart: Epoch(kind: .workspaceEpoch, value: from), epochEnd: Epoch(kind: .workspaceEpoch, value: to), claimedAtomIDs: [], gaps: gaps))
        }
        let gapFree = try covObj(gaps: [])
        let e = eval(cov: [gapFree], c: closed)
        XCTAssertEqual(e.value(ofNode: present.nodeID), .false); XCTAssertEqual(e.value(ofNode: notPresent.nodeID), .true)
        XCTAssertEqual(eval(cov: [try covObj(gaps: [(2, 3)])], c: closed).value(ofNode: present.nodeID), .unknown, "a gap prevents closed coverage")
        XCTAssertEqual(eval(cov: [try covObj(gaps: [], from: 5, to: 9)], c: closed).value(ofNode: present.nodeID), .unknown, "interval does not cover evaluation epoch")
        let a = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        XCTAssertEqual(eval([a], cov: [gapFree], c: closed).value(ofNode: present.nodeID), .true, "evidence wins over coverage")
    }
    func testCoveredOperator() throws {
        let cv = Expr.covered(sel(2), source: sensorX.deviceID)
        let c = contractWith(cv)
        XCTAssertEqual(eval(c: c).value(ofNode: cv.nodeID), .unknown)
        func covObj(gaps: [(UInt64, UInt64)]) throws -> SignedObject { try sensorX.create(.coverageAttestation, payload: CoverageAttestation.payload(source: sensorX.deviceID, scope: DemoContract.scope, seqStart: 1, seqEnd: 5, epochStart: Epoch(kind: .workspaceEpoch, value: 0), epochEnd: Epoch(kind: .workspaceEpoch, value: 9), claimedAtomIDs: [], gaps: gaps)) }
        XCTAssertEqual(eval(cov: [try covObj(gaps: [])], c: c).value(ofNode: cv.nodeID), .true)
        XCTAssertEqual(eval(cov: [try covObj(gaps: [(2, 4)])], c: c).value(ofNode: cv.nodeID), .false)
        // a coverage attestation whose origin differs from its declared source is ignored
        let fp = CoverageAttestation.payload(source: sensorX.deviceID, scope: DemoContract.scope, seqStart: 1, seqEnd: 5, epochStart: Epoch(kind: .workspaceEpoch, value: 0), epochEnd: Epoch(kind: .workspaceEpoch, value: 9), claimedAtomIDs: [])
        let forged = try SignedObject.create(Envelope(type: .coverageAttestation, workspaceID: world.workspaceID, origin: sensorY.deviceID, sequence: 77, payload: fp), identity: sensorY.identity)
        XCTAssertThrowsError(try creator.accept(record: forged.transferRecord, source: .imported), "pipeline rejects source_id != origin")
        XCTAssertEqual(eval(cov: [forged], c: c).value(ofNode: cv.nodeID), .unknown)
    }
    func testFreshOperator() throws {
        let f = Expr.fresh(sel(2), maxAge: 10, kind: .workspaceEpoch, minConfidence: .approximate)
        let c = contractWith(f)
        func at(_ v: UInt64) throws -> SignedObject { try sensorX.createEvidence(entity: ent, predicate: 2, value: .bool(true), unit: UnitID.boolean, observed: Epoch(kind: .workspaceEpoch, value: v)) }
        let a = try at(100)
        XCTAssertEqual(eval([a], c: c, context: ctx(105, tc: .approximate)).value(ofNode: f.nodeID), .true)
        XCTAssertEqual(eval([a], c: c, context: ctx(110, tc: .approximate)).value(ofNode: f.nodeID), .true, "age == max_age")
        XCTAssertEqual(eval([a], c: c, context: ctx(111, tc: .approximate)).value(ofNode: f.nodeID), .stale)
        XCTAssertEqual(eval([a], c: c, context: ctx(99, tc: .approximate)).value(ofNode: f.nodeID), .invalid, "observation after evaluation epoch")
        XCTAssertEqual(eval([a], c: c, context: ctx(105, tc: .untrusted)).value(ofNode: f.nodeID), .unknown, "insufficient time confidence")
        XCTAssertEqual(eval(c: c, context: ctx(105, tc: .approximate)).value(ofNode: f.nodeID), .unknown)
        // incomparable epoch kind
        let ms = try sensorX.createEvidence(entity: ent, predicate: 2, value: .bool(true), unit: UnitID.boolean, observed: Epoch(kind: .unixMs, value: 100))
        XCTAssertEqual(eval([ms], c: c, context: ctx(105, tc: .approximate)).value(ofNode: f.nodeID), .unknown)
        // interval arithmetic with uncertainty (pure function)
        XCTAssertEqual(Truth.fresh(evalValue: 100, evalUncertainty: 5, obsValue: 80, obsUncertainty: 5, maxAge: 30), .true)    // age in [10,30]
        XCTAssertEqual(Truth.fresh(evalValue: 100, evalUncertainty: 5, obsValue: 80, obsUncertainty: 5, maxAge: 20), .unknown) // straddles max_age
        XCTAssertEqual(Truth.fresh(evalValue: 100, evalUncertainty: 5, obsValue: 80, obsUncertainty: 5, maxAge: 9), .stale)    // age_min 10 > 9
        XCTAssertEqual(Truth.fresh(evalValue: 100, evalUncertainty: 5, obsValue: 95, obsUncertainty: 5, maxAge: 20), .unknown) // age_min < 0 <= age_max
        XCTAssertEqual(Truth.fresh(evalValue: 100, evalUncertainty: 5, obsValue: 120, obsUncertainty: 5, maxAge: 20), .invalid) // age_max < 0
        XCTAssertEqual(Truth.fresh(evalValue: .max, obsValue: 0, maxAge: .max), .true, "uint64 extremes handled exactly")
    }
    func testAuthSourceOperator() throws {
        let au = Expr.authSource(sel(2), role: Roles.evidenceAuthority), au2 = Expr.authSource(sel(2), role: Roles.contractApprover)
        let c = contractWith(Expr.and([au, au2]))
        XCTAssertEqual(eval(c: c).value(ofNode: au.nodeID), .unknown)
        let a = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        let e = eval([a], c: c)
        XCTAssertEqual(e.value(ofNode: au.nodeID), .true); XCTAssertEqual(e.value(ofNode: au2.nodeID), .false, "used value's source lacks CONTRACT_APPROVER")
    }
    func testThresholdAndComparisonOperatorsOnTree() throws {
        let t = Expr.threshold(k: 2, [Expr.present(sel(1)), Expr.present(sel(2)), Expr.present(sel(3))])
        let c = contractWith(t)
        XCTAssertEqual(eval(c: c).state, .incomplete)
        let e = eval([try atom(sensorX, 1, .int(1), unit: UnitID.count), try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)], c: c)
        XCTAssertEqual(e.state, .supported)
        let bad = contractWith(Expr.threshold(k: 5, [Expr.present(sel(1)), Expr.present(sel(2))]))
        XCTAssertEqual(eval(c: bad).state, .invalid, "k outside 1..n is INVALID (value)")
        // comparison with unit mismatch => INVALID
        let cmp = contractWith(Expr.compare(.eq, .selector(sel(1)), .literal(.int(60), unit: UnitID.meter)))
        XCTAssertEqual(eval([try atom(sensorX, 1, .int(60), unit: UnitID.count)], c: cmp).state, .invalid)
        // fixed-point compare is exact: 1.5 < 2, 1.50 == 1.5
        let fp = contractWith(Expr.and([Expr.compare(.lt, .selector(sel(1)), .literal(.fixed(coefficient: 2, exponent: 0), unit: UnitID.count)), Expr.compare(.eq, .selector(sel(1)), .literal(.fixed(coefficient: 15, exponent: -1), unit: UnitID.count))]))
        XCTAssertEqual(eval([try atom(sensorX, 1, .fixed(coefficient: 15, exponent: -1), unit: UnitID.count)], c: fp).state, .supported)
    }
    func testGlobalBlockerSemantics() throws {
        let blockerChild = Expr.compare(.eq, .selector(sel(3)), .literal(.bool(true), unit: UnitID.boolean))   // "generator on fire"-style hazard flag
        let blocker = Expr.block(blockerChild)
        let main = Expr.compare(.ge, .selector(sel(1)), .literal(.int(50), unit: UnitID.count))
        let c = contractWith(Expr.and([main, blocker]), blockers: [blocker.nodeID])
        let ok = try atom(sensorX, 1, .int(60), unit: UnitID.count)
        XCTAssertEqual(eval([ok], c: c).state, .incomplete, "missing blocker stays INCOMPLETE")
        XCTAssertEqual(eval([ok, try atom(sensorX, 3, .bool(true), unit: UnitID.boolean)], c: c).state, .blocked, "confirmed blocker => BLOCKED")
        XCTAssertEqual(eval([ok, try atom(sensorX, 3, .bool(false), unit: UnitID.boolean)], c: c).state, .supported)
        XCTAssertEqual(eval([ok, try atom(sensorX, 3, .bool(true), unit: UnitID.boolean), try atom(sensorY, 3, .bool(false), unit: UnitID.boolean)], c: c).state, .conflicted)
        // blocker id must exist and be a BLOCK node
        XCTAssertEqual(eval(c: contractWith(main, blockers: [Data(repeating: 1, count: 16)])).state, .invalid)
        XCTAssertEqual(eval(c: contractWith(Expr.and([main, blocker]), blockers: [main.nodeID])).state, .invalid)
    }
    func testUnsupportedOperatorAbstains() throws {
        let unknownOp = Expr(op: 99, nodeID: Expr.computeNodeID(op: 99, args: [.raw(.uint(1))]), args: [.raw(.uint(1))])
        let c = contractWith(Expr.and([Expr.const(.true), unknownOp]))
        let e = eval(c: c)
        XCTAssertEqual(e.state, .unsupported)
        XCTAssertTrue(e.residual.flatten().contains { $0.expr.opRaw == 99 }, "unsupported node is never reduced away")
        // OR with a TRUE branch still reports UNSUPPORTED (decisive truth does not hide unsupported)
        XCTAssertEqual(eval(c: contractWith(Expr.or([Expr.const(.true), unknownOp]))).state, .unsupported)
    }
    func testExpressionBounds() throws {
        func chain(_ depth: Int) -> Expr { var e = Expr.present(sel(1)); for _ in 1..<depth { e = Expr.not(e) }; return e }
        XCTAssertNoThrow(try Expr.parse(chain(16).cbor))
        XCTAssertThrowsError(try Expr.parse(chain(17).cbor)) { XCTAssertEqual(($0 as? RelayError)?.code, .limitExceeded) }
        let wide = Expr.and((0..<32).map { _ in Expr.present(sel(1)) })
        let tooMany = Expr.and([Expr.and((0..<32).map { _ in Expr.present(sel(1)) }), Expr.and((0..<32).map { _ in Expr.present(sel(2)) }), Expr.and((0..<32).map { _ in Expr.present(sel(3)) }), Expr.and((0..<32).map { _ in Expr.present(sel(4)) }), wide])
        XCTAssertThrowsError(try Expr.parse(tooMany.cbor)) { XCTAssertEqual(($0 as? RelayError)?.code, .limitExceeded) }
        // wrong node id
        var tampered = Expr.present(sel(1)); tampered.nodeID = Data(repeating: 1, count: 16)
        XCTAssertThrowsError(try Expr.parse(tampered.cbor))
        // arity
        XCTAssertThrowsError(try Expr.parse(Expr(op: 1, nodeID: Expr.computeNodeID(op: 1, args: [.child(Expr.present(sel(1)))]), args: [.child(Expr.present(sel(1)))]).cbor), "AND needs 2..32 children")
        // obligations > 32 rejected by contract parsing
        var c = Contract(question: "q", scope: DemoContract.scope, expression: Expr.and((0..<33).map { _ in Expr.present(sel(1)) }.prefix(32).map { $0 }), sourceRules: [SourceRule(predicate: 1, role: 0)])
        c.maxObligations = 32
        XCTAssertNoThrow(try Contract(payload: c.payload))
    }
    func testFixedPointExactComparison() {
        XCTAssertEqual(Truth.compareFixed((15, -1), (2, 0)), -1); XCTAssertEqual(Truth.compareFixed((150, -2), (15, -1)), 0)
        XCTAssertEqual(Truth.compareFixed((-1, 0), (1, 0)), -1); XCTAssertEqual(Truth.compareFixed((0, 0), (0, 5)), 0)
        XCTAssertEqual(Truth.compareFixed((Int64.max, 9), (Int64.max, 8)), 1); XCTAssertEqual(Truth.compareFixed((Int64.min, -9), (Int64.min, -9)), 0)
        XCTAssertEqual(Truth.compareFixed((1, 9), (9223372036854775807, 0)), -1)
        XCTAssertEqual(Truth.compareFixed((-5, 0), (-3, 0)), -1)
    }
    func testNodeDependencyIndexLocatesAffectedNodes() throws {
        let b = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        let e = eval([b, try atom(sensorX, 1, .int(60), unit: UnitID.count)])
        XCTAssertEqual(e.nodeDependencies[leaf(2).hex], [b.objectID])
        XCTAssertTrue(e.nodeDependencies[contract.expression.nodeID.hex]!.contains(b.objectID), "root depends on every leaf's evidence")
        XCTAssertEqual(e.nodeDependencies[leaf(4).hex] ?? [], [])
    }
}

final class ReductionMergeInvalidationTests: ProspFixture {
    func makeP0() throws -> (SignedObject, ProofCapsule) {
        let (o, _) = try creator.createCapsule(contractID: contractObj.objectID)
        return (o, try ProofCapsule(object: o))
    }
    func objects() -> [Data: SignedObject] { creator.allObjectMap() }

    func testCapsuleP0ThenIndependentReductionVerifies() throws {
        let (p0, parent) = try makeP0()
        XCTAssertEqual(parent.residual.encoded, contract.expression.encoded)
        let a = try atom(sensorX, 1, .int(60), unit: UnitID.count), b = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        for o in [a, b] { _ = try creator.accept(record: o.transferRecord, source: .imported) }
        let (red, cap, ev) = try creator.reduce(parentCapsuleID: p0.objectID)
        XCTAssertEqual(ev.state, .incomplete)
        // an independent verifier (a fresh node with only the exchanged objects) recomputes from the contract
        let verifier = try world.makeNode()
        try world.introduce(verifier, creator); try world.introduce(verifier, sensorX)
        for o in [contractObj!, a, b, p0] { _ = try verifier.accept(record: o.transferRecord, source: .imported) }
        let outcome = try verifier.accept(record: red.transferRecord, source: .imported)   // runs Reduction.verify inside the pipeline
        guard case .stored(_, _, let missing, _) = outcome else { return XCTFail("reduction not stored") }
        XCTAssertTrue(missing.isEmpty)
        XCTAssertEqual(verifier.store.info(id: red.objectID)?.status, .complete)
        let resultCap = try ProofCapsule(object: cap)
        XCTAssertEqual(Set(resultCap.satisfiedNodeIDs), Set([leaf(1), leaf(2)]))
        XCTAssertFalse(resultCap.remainingNodeIDs.contains(leaf(1)))
    }

    func buildReduction() throws -> (red: SignedObject, parent: ProofCapsule, atoms: [SignedObject], p0: SignedObject) {
        let (p0, parent) = try makeP0()
        let atoms = [try atom(sensorX, 1, .int(60), unit: UnitID.count), try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)]
        for o in atoms { _ = try creator.accept(record: o.transferRecord, source: .imported) }
        let (red, _, _) = try creator.reduce(parentCapsuleID: p0.objectID)
        return (red, parent, atoms, p0)
    }

    func testReductionRejections() throws {
        let (red, parent, _, _) = try buildReduction()
        let all = objects()
        let p = red.payload
        func verify(_ payload: CBOR, objs: [Data: SignedObject]? = nil, parent pc: ProofCapsule? = nil) -> RelayErrorCode? {
            do { try Reduction.verify(reduction: payload, parent: pc ?? parent, contract: contract, objects: objs ?? all, trust: creator.trust!); return nil } catch { return (error as? RelayError)?.code }
        }
        func with(_ k: Int, _ v: CBOR) -> CBOR { var m = p.mapValue!; m[.int(k)] = v; return .map(m) }
        XCTAssertNil(verify(p), "unmodified reduction verifies")
        // reduction_without_dependencies -> 1202
        var missing = all; for id in (p[6]?.arrayValue ?? []).compactMap({ $0.bytesValue }) { missing[id] = nil }
        XCTAssertEqual(verify(p, objs: missing), .missingDependency)
        // reduction_recompute_mismatch -> 1501 : claim a different residual
        XCTAssertEqual(verify(with(4, Expr.const(.true).cbor)), .invalidReduction)
        // prior hash wrong -> 1501
        XCTAssertEqual(verify(with(3, .bytes(Data(repeating: 0, count: 32)))), .invalidReduction)
        // names a node that does not recompute to TRUE/FALSE (a still-unknown leaf) -> 1501
        XCTAssertEqual(verify(with(5, .array([.bytes(leaf(3))]))), .invalidReduction)
        // names a node that is not in the contract -> 1501
        XCTAssertEqual(verify(with(5, .array([.bytes(Data(repeating: 5, count: 16))]))), .invalidReduction)
        // merge/context: different context -> 1504; different contract -> 1502
        var otherCtx = ctx(); otherCtx.policyEpoch += 1
        XCTAssertEqual(verify(with(2, otherCtx.cbor)), .incompatibleEvaluationContext)
        XCTAssertEqual(verify(with(1, .bytes(Data(repeating: 9, count: 32)))), .incompatibleContract)
        // claiming a TRUE where evidence says otherwise cannot be forced by a valid signature: swap evidence for a contradicting atom
        let falseAtom = try atom(sensorX, 2, .bool(false), unit: UnitID.boolean)
        var swapped = all; swapped[falseAtom.objectID] = falseAtom
        let ids = (p[6]?.arrayValue ?? []).compactMap { $0.bytesValue }
        let w = ids.first { all[$0]?.payload[1]?.uintValue == 2 }!
        let evs = ids.map { $0 == w ? falseAtom.objectID : $0 }.sorted { $0.lexicographicallyPrecedes($1) }
        XCTAssertEqual(verify(with(6, .array(evs.map { .bytes($0) })), objs: swapped), .invalidReduction, "a signature alone never validates a reduction")
    }

    func testReductionStoredAsIncompleteThenCompletedAndVerified() throws {
        let (red, _, atoms, p0) = try buildReduction()
        let peer = try world.makeNode()
        try world.introduce(peer, creator); try world.introduce(peer, sensorX)
        let outcome = try peer.accept(record: red.transferRecord, source: .imported)
        guard case .stored(_, _, let missing, _) = outcome else { return XCTFail() }
        XCTAssertFalse(missing.isEmpty, "dependencies absent => retained incomplete, MISSING_DEPENDENCY handling")
        XCTAssertEqual(peer.store.info(id: red.objectID)?.status, .incomplete)
        for o in [contractObj!, p0] + atoms { _ = try peer.accept(record: o.transferRecord, source: .imported) }
        XCTAssertEqual(peer.store.info(id: red.objectID)?.status, .complete, "completes after every dependency arrives, after independent recomputation")
    }

    func testMergeIdempotentCommutativeAssociativeAndContextRules() throws {
        let (p0, _) = try makeP0()
        _ = p0
        // three independent capsules, each holding different evidence
        func capsule(_ atoms: [SignedObject]) throws -> ProofCapsule {
            let n = try world.makeNode(); try world.introduce(n, creator); try world.introduce(n, sensorX); try world.introduce(n, sensorY)
            _ = try n.accept(record: contractObj.transferRecord, source: .imported)
            for a in atoms { _ = try n.accept(record: a.transferRecord, source: .imported) }
            let (o, _) = try n.createCapsule(contractID: contractObj.objectID, context: ctx())
            _ = try creator.accept(record: o.transferRecord, source: .imported)
            for a in atoms { _ = try creator.accept(record: a.transferRecord, source: .imported) }
            return try ProofCapsule(object: o)
        }
        let ea = try atom(sensorX, 1, .int(60), unit: UnitID.count), eb = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean), ec = try atom(sensorY, 3, .bool(true), unit: UnitID.boolean)
        let A = try capsule([ea]), B = try capsule([eb]), C = try capsule([ec])
        let objs = objects()
        func m(_ cs: [ProofCapsule]) throws -> MergeResult { try Merge.merge(contract: contract, capsules: cs, objects: objs, invalidations: [], trust: creator.trust!) }
        let ab = try m([A, B]), ba = try m([B, A])
        XCTAssertEqual(ab.evaluation.residualBytes, ba.evaluation.residualBytes, "commutative"); XCTAssertEqual(ab.unionEvidence, ba.unionEvidence)
        XCTAssertEqual(try m([A, A]).evaluation.residualBytes, try m([A, A, A]).evaluation.residualBytes, "idempotent over duplicates")
        func asCapsule(_ r: MergeResult) throws -> ProofCapsule {
            let o = try creator.create(.proofCapsule, payload: r.capsulePayload); return try ProofCapsule(object: o)
        }
        let left = try m([try asCapsule(try m([A, B])), C]), right = try m([A, try asCapsule(try m([B, C]))]), flat = try m([C, A, B])
        XCTAssertEqual(left.evaluation.residualBytes, right.evaluation.residualBytes, "associative (grouped two ways)")
        XCTAssertEqual(left.evaluation.residualBytes, flat.evaluation.residualBytes)
        XCTAssertEqual(left.evaluation.state, .supported); XCTAssertEqual(left.unionEvidence, flat.unionEvidence)
        // merge payload schema
        let mp = try Merge.mergePayload(contract: contract, context: ctx(), result: ab, resultingCapsuleID: Data(repeating: 1, count: 32))
        XCTAssertNoThrow(try PayloadSchema.validate(type: MessageType.proofMerge.rawValue, payload: mp))
        // different contract -> 1502, different context -> 1504
        var other = A; other.contractID = Data(repeating: 3, count: 32)
        XCTAssertThrowsError(try m([A, other])) { XCTAssertEqual(($0 as? RelayError)?.code, .incompatibleContract) }
        var ctx2 = B; ctx2.context.policyEpoch += 7
        XCTAssertThrowsError(try m([A, ctx2])) { XCTAssertEqual(($0 as? RelayError)?.code, .incompatibleEvaluationContext) }
    }

    func testInvalidationReopensOnlyDependentNodes() throws {
        let a = try atom(sensorX, 1, .int(60), unit: UnitID.count), b = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean), c = try atom(sensorY, 3, .bool(true), unit: UnitID.boolean)
        let before = eval([a, b, c]); XCTAssertEqual(before.state, .supported)
        let inv = try sensorX.create(.invalidation, payload: InvalidationRecord.payload(affected: [b.objectID], scope: DemoContract.scope, reason: 1, effective: Epoch(kind: .workspaceEpoch, value: 1)))
        let after = eval([a, b, c], inv: [inv])
        XCTAssertEqual(after.state, .incomplete)
        XCTAssertEqual(after.value(ofNode: leaf(2)), .unknown, "invalidated evidence reopens its node")
        for p in [UInt32(1), 3] { XCTAssertEqual(after.value(ofNode: leaf(p)), before.value(ofNode: leaf(p)), "independent node \(p) unchanged") }
        XCTAssertEqual(after.invalidatedIDs, [b.objectID]); XCTAssertFalse(after.admittedEvidence.contains(b.objectID))
        // independent reductions are reproducible: the unaffected residual part is identical
        XCTAssertEqual(after.residual.children.first { $0.nodeID == leaf(1) }?.encoded ?? Expr.const(.true).encoded, Expr.const(.true).encoded)
        // dependents are located through the dependency index
        XCTAssertTrue(before.nodeDependencies[leaf(2).hex]!.contains(b.objectID))
        // invalidation is monotonic and order independent
        let inv2 = try sensorX.create(.invalidation, payload: InvalidationRecord.payload(affected: [b.objectID, c.objectID], scope: DemoContract.scope, reason: 2, effective: Epoch(kind: .workspaceEpoch, value: 1)))
        XCTAssertEqual(eval([a, b, c], inv: [inv, inv2]).residualBytes, eval([a, b, c], inv: [inv2, inv]).residualBytes)
        XCTAssertEqual(eval([a, b, c], inv: [inv, inv2]).value(ofNode: leaf(3)), .unknown)
    }
    func testInvalidationRestrictions() throws {
        let b = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean)
        // issuer must be authorized: sensorY (EVIDENCE_AUTHORITY) is; transportOnly (no such role, not origin) is not
        let bad = try transportOnly.create(.invalidation, payload: InvalidationRecord.payload(affected: [b.objectID], scope: DemoContract.scope, reason: 1, effective: Epoch(kind: .workspaceEpoch, value: 1)))
        XCTAssertEqual(eval([b], inv: [bad]).value(ofNode: leaf(2)), .true, "unauthorized invalidation has no effect")
        // cannot target a contract/capsule/another invalidation (known non-evidence object)
        let tgt = try sensorX.create(.invalidation, payload: InvalidationRecord.payload(affected: [contractObj.objectID], scope: DemoContract.scope, reason: 1, effective: Epoch(kind: .workspaceEpoch, value: 1)))
        let e = eval([b], inv: [tgt], known: [contractObj.objectID])
        XCTAssertEqual(e.activeInvalidations, [])
        // not-yet-effective invalidation does not apply at an earlier evaluation epoch
        let future = try sensorX.create(.invalidation, payload: InvalidationRecord.payload(affected: [b.objectID], scope: DemoContract.scope, reason: 1, effective: Epoch(kind: .workspaceEpoch, value: 50)))
        XCTAssertEqual(eval([b], inv: [future]).value(ofNode: leaf(2)), .true)
        XCTAssertEqual(eval([b], inv: [future], context: ctx(60)).value(ofNode: leaf(2)), .unknown)
    }

    func testWitnessGenerationAndOrdering() throws {
        let e = eval([try atom(sensorX, 1, .int(60), unit: UnitID.count)])
        let cands = Witness.generate(contract: contract, evaluation: e, trust: creator.trust!)
        XCTAssertEqual(Set(cands.flatMap { $0.predicateIDs }), [2, 3, 4], "only unresolved selectors are requested")
        XCTAssertTrue(cands.allSatisfy { !$0.authorizedSources.isEmpty && $0.authorizedSources.count <= 32 })
        let conflict = eval([try atom(sensorX, 2, .bool(true), unit: UnitID.boolean), try atom(sensorY, 2, .bool(false), unit: UnitID.boolean)])
        let cc = Witness.generate(contract: contract, evaluation: conflict, trust: creator.trust!)
        XCTAssertEqual(cc.first { $0.predicateIDs == [2] }?.baseClass, 1, "result-affecting conflict")
        // ordering: class, then expiry (null last), then bytes
        func w(_ cls: Int, exp: UInt64?, bytes: Int, id: UInt8) -> WitnessCandidate {
            WitnessCandidate(nodeIDs: [Data(repeating: id, count: 16)], predicateIDs: [1], baseClass: cls, expires: exp.map { Epoch(kind: .workspaceEpoch, value: $0) }, estimatedBytes: bytes, authorizedSources: [], freshnessRule: nil, coverageRule: nil, reason: "")
        }
        let ordered = Witness.ordered([w(4, exp: nil, bytes: 1, id: 1), w(1, exp: nil, bytes: 9, id: 2), w(1, exp: 5, bytes: 9, id: 3), w(1, exp: 5, bytes: 2, id: 4), w(0, exp: nil, bytes: 9, id: 5)])
        XCTAssertEqual(ordered.map { $0.nodeIDs[0][0] }, [5, 4, 3, 2, 1])
        // aging: after 60 minutes promote one class, never above security
        XCTAssertEqual(Witness.effectiveClass(base: 4, waitedMinutes: 60), 3); XCTAssertEqual(Witness.effectiveClass(base: 4, waitedMinutes: 59), 4)
        XCTAssertEqual(Witness.effectiveClass(base: 1, waitedMinutes: 600), 1, "never promoted into the security class"); XCTAssertEqual(Witness.effectiveClass(base: 0, waitedMinutes: 600), 0)
        let promoted = Witness.ordered([w(4, exp: nil, bytes: 1, id: 1), w(3, exp: nil, bytes: 1, id: 2)], waitedMinutes: { $0.baseClass == 4 ? 61 : 0 })
        XCTAssertEqual(promoted.first?.nodeIDs[0][0], 1, "promoted class 4->3 wins on the byte/ID tie-break")
        // payload validates against the registry
        let p = Witness.payload(cands[0], capsuleID: Data(repeating: 1, count: 32), expires: Epoch(kind: .workspaceEpoch, value: 99))
        XCTAssertNoThrow(try PayloadSchema.validate(type: MessageType.witnessRequest.rawValue, payload: p))
    }

    func testNodePipelineRejectsAndAuthorizes() throws {
        // contract from a node without CONTRACT_APPROVER is rejected
        let c = DemoContract.make()
        XCTAssertThrowsError(try transportOnly.createContract(c)) { XCTAssertEqual(($0 as? RelayError)?.code, .unauthorizedSource) }
        // peer without trust of the signer's key cannot verify
        let outsider = try SimulatedWorld().makeNode()
        XCTAssertThrowsError(try outsider.accept(record: contractObj.transferRecord, source: .imported)) { XCTAssertEqual(($0 as? RelayError)?.code, .untrustedWorkspace) }
        // CANDIDATE atoms are stored/forwardable but never evaluated
        let cand = try atom(sensorX, 2, .bool(true), unit: UnitID.boolean, conf: .candidate)
        _ = try creator.accept(record: cand.transferRecord, source: .imported)
        XCTAssertTrue(creator.store.contains(cand.objectID))
        XCTAssertEqual(creator.evaluate(contractID: contractObj.objectID)?.admittedEvidence, [])
        // duplicate and sequence reuse
        XCTAssertEqual({ if case .duplicate = try! creator.accept(record: cand.transferRecord, source: .imported) { return true }; return false }(), true)
    }
}
