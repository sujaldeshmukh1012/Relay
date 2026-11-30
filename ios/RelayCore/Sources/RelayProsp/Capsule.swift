import Foundation
import RelayProtocol

public struct ProofCapsule: Sendable {
    public var objectID: Data = Data()
    public var contractID: Data, contractVersion: UInt32
    public var scope: Scope
    public var context: EvaluationContext
    public var residual: Expr
    public var remainingNodeIDs: [Data], satisfiedNodeIDs: [Data]
    public var requiredDependencies: [Data], conflictIDs: [Data], coverageIDs: [Data], evidenceIDs: [Data], parentCapsuleIDs: [Data], invalidationIDs: [Data]
    public var validUntil: Epoch?
    public var maxForwardHops: UInt8

    public static func refList(_ ids: [Data]) throws -> CBOR {
        let u = Array(Set(ids)).sorted { $0.lexicographicallyPrecedes($1) }
        guard u.count <= RelayConstants.maxDependencies else { throw RelayError(.limitExceeded, "object reference list > 64") }
        return .array(u.map { .bytes($0) })
    }

    static func sortedIDs(_ ids: [Data]) -> [Data] { Array(Set(ids)).sorted { $0.lexicographicallyPrecedes($1) } }
    static func remainingIDs(_ residual: Expr) -> [Data] { sortedIDs(residual.flatten().compactMap { $0.expr.op == .const ? nil : $0.expr.nodeID }) }

    /// PROOF_CAPSULE payload (spec/05 12.9). `parents` is empty for capsules from Eval/merge.
    public static func payload(contractID: Data, contractVersion: UInt32 = 1, context: EvaluationContext, residual: Expr, satisfied: [Data], requiredDependencies: [Data],
                               conflicts: [Data], coverage: [Data], evidence: [Data], invalidations: [Data], parents: [Data] = [], maxForwardHops: UInt8 = 8) throws -> CBOR {
        .intMap([
            (0, .bytes(contractID)), (1, .uint(UInt64(contractVersion))), (2, context.scope.cbor), (3, context.cbor), (4, residual.cbor),
            (5, .array(remainingIDs(residual).map { .bytes($0) })), (6, .array(sortedIDs(satisfied).map { .bytes($0) })),
            (7, try refList(requiredDependencies)), (8, try refList(conflicts)), (9, try refList(coverage)),
            (10, try refList(evidence)), (11, try refList(parents)), (12, .null), (13, .uint(UInt64(maxForwardHops))), (14, try refList(invalidations)),
        ])
    }

    /// Capsule describing a pure Eval over a contract (initial capsule and merge results).
    public static func payload(contract: Contract, evaluation e: Evaluation, context: EvaluationContext, parents: [Data] = [], maxForwardHops: UInt8 = 8) throws -> CBOR {
        try payload(contractID: contract.contractID, contractVersion: contract.version, context: context, residual: e.residual, satisfied: e.satisfiedNodeIDs,
                    requiredDependencies: e.requiredDependencies, conflicts: e.conflictingEvidence, coverage: e.consultedCoverage, evidence: e.consultedEvidence,
                    invalidations: e.activeInvalidations, parents: parents, maxForwardHops: maxForwardHops)
    }

    public init(object o: SignedObject) throws {
        guard o.type == .proofCapsule else { throw RelayError(.invalidObject, "not a PROOF_CAPSULE") }
        let p = o.payload
        func ids(_ k: Int) throws -> [Data] { try p.req(k).arrayValue!.map { $0.bytesValue! } }
        objectID = o.objectID; contractID = try p.reqBytes(0); contractVersion = UInt32(try p.reqUInt(1)); scope = try Scope(cbor: try p.req(2))
        context = try EvaluationContext(cbor: try p.req(3))
        residual = try Expr.parse(try p.req(4), verifyNodeIDs: false).0
        remainingNodeIDs = try ids(5); satisfiedNodeIDs = try ids(6); requiredDependencies = try ids(7); conflictIDs = try ids(8)
        coverageIDs = try ids(9); evidenceIDs = try ids(10); parentCapsuleIDs = try ids(11); invalidationIDs = try ids(14)
        validUntil = p[12]?.isNull == false ? try Epoch(cbor: p[12]!) : nil; maxForwardHops = UInt8(try p.reqUInt(13))
    }
}

public enum Reduction {
    /// Replace exactly the named nodes (by node_id) of `residual` with CONST nodes. A named node that is not
    /// present as a non-CONST node of `residual` (including one hidden below another named node) is an error.
    public static func apply(to residual: Expr, replacing: [Data: V]) throws -> Expr {
        var found = Set<Data>()
        func walk(_ e: Expr, depth: Int) throws -> Expr {
            // depth is bounded by the validated expression depth (<=16); this is not unbounded remote-driven recursion.
            guard depth <= 32 else { throw RelayError(.limitExceeded, "residual too deep") }
            if e.op != .const, let v = replacing[e.nodeID] {
                guard v == .true || v == .false else { throw RelayError(.invalidReduction, "only TRUE/FALSE may be replaced") }
                found.insert(e.nodeID); return Expr.const(v)
            }
            var n = e
            n.args = try e.args.map { a in if case .child(let c) = a { return .child(try walk(c, depth: depth + 1)) } else { return a } }
            return n
        }
        let r = try walk(residual, depth: 0)
        guard found.count == replacing.count else { throw RelayError(.invalidReduction, "named node absent from prior residual") }
        return r
    }

    /// Topmost non-CONST nodes of `residual` whose recomputed value is TRUE/FALSE.
    public static func reducibleNodes(of residual: Expr, using eval: Evaluation) -> [Data: V] {
        var out: [Data: V] = [:]
        func walk(_ e: Expr) {
            // canonical reductions name obligation nodes only (a verifier also accepts interior nodes, spec/05 12.8)
            if e.op?.isEvidenceLeaf == true, let v = eval.value(ofNode: e.nodeID), v == .true || v == .false { out[e.nodeID] = v; return }
            for c in e.children { walk(c) }
        }
        walk(residual)
        return out
    }

    public static func payload(parentCapsuleID: Data, contract: Contract, context: EvaluationContext, prior: Expr, result: Expr, reduced: [Data],
                               evidence: [Data], coverage: [Data], invalidations: [Data]) throws -> CBOR {
        .intMap([(0, .bytes(parentCapsuleID)), (1, .bytes(contract.contractID)), (2, context.cbor), (3, .bytes(prior.residualHash)), (4, result.cbor),
                 (5, .array(Array(Set(reduced)).sorted { $0.lexicographicallyPrecedes($1) }.map { .bytes($0) })),
                 (6, try ProofCapsule.refList(evidence)), (7, try ProofCapsule.refList(coverage)), (8, try ProofCapsule.refList(invalidations))])
    }

    /// PROOF_CAPSULE produced by a reduction (spec/05 12.9): parent_capsule_ids=[parent], unions of the parent's and the reduction's lists,
    /// satisfied = parent's + nodes reduced to TRUE, required_dependencies = contract ID + authorization_context of every cited atom.
    public static func capsulePayload(parent: ProofCapsule, contract: Contract, result: Expr, reduced: [Data: V], evidence: [SignedObject], coverage: [Data], invalidations: [Data]) throws -> CBOR {
        let evIDs = Set(evidence.map { $0.objectID }).union(parent.evidenceIDs)
        let auth = evidence.compactMap { try? EvidenceAtom(object: $0).authorizationContext }
        let sat = Set(parent.satisfiedNodeIDs).union(reduced.filter { $0.value == .true }.keys)
        return try ProofCapsule.payload(contractID: contract.contractID, contractVersion: contract.version, context: parent.context, residual: result, satisfied: Array(sat),
                                        requiredDependencies: [contract.contractID] + auth, conflicts: [], coverage: Array(Set(coverage).union(parent.coverageIDs)),
                                        evidence: Array(evIDs), invalidations: Array(Set(invalidations).union(parent.invalidationIDs)), parents: [parent.objectID])
    }

    /// Independent verification: a signature alone never validates a reduction (spec/05 section 6).
    /// Errors: 1502 contract mismatch, 1504 context mismatch, 1202 missing reference, 1501 hash/recompute/bytes mismatch.
    @discardableResult
    public static func verify(reduction p: CBOR, parent: ProofCapsule, contract: Contract, objects: [Data: SignedObject], trust: WorkspaceTrust) throws -> Expr {
        guard try p.reqBytes(1) == contract.contractID, parent.contractID == contract.contractID else { throw RelayError(.incompatibleContract, "contract differs") }
        let ctx = try EvaluationContext(cbor: try p.req(2))
        guard ctx.encoded == parent.context.encoded else { throw RelayError(.incompatibleEvaluationContext, "context differs from parent capsule") }
        guard try p.reqBytes(0) == parent.objectID else { throw RelayError(.invalidReduction, "parent capsule id mismatch") }
        guard try p.reqBytes(3) == parent.residual.residualHash else { throw RelayError(.invalidReduction, "prior_residual_hash mismatch") }
        func ids(_ k: Int) throws -> [Data] { try p.req(k).arrayValue!.map { $0.bytesValue! } }
        let reduced = try ids(5)
        let evIDs = Array(Set(try ids(6) + parent.evidenceIDs)), covIDs = Array(Set(try ids(7) + parent.coverageIDs)), invIDs = Array(Set(try ids(8) + parent.invalidationIDs))
        func fetch(_ id: Data, _ t: MessageType) throws -> SignedObject {
            guard let o = objects[id] else { throw RelayError(.missingDependency, "reduction references \(id.hex.prefix(8)) which is not available") }
            guard o.type == t else { throw RelayError(.invalidReduction, "reference \(id.hex.prefix(8)) has wrong type") }
            return o
        }
        let atoms = try evIDs.map { try fetch($0, .evidenceAtom) }
        let covs = try covIDs.map { try fetch($0, .coverageAttestation) }
        let invs = try invIDs.map { try fetch($0, .invalidation) }
        let eval = Evaluator.evaluate(EvaluationInput(contract: contract, atoms: atoms, coverages: covs, invalidations: invs,
                                                      knownObjectIDs: Set(objects.keys), trust: trust, context: ctx))
        guard eval.problem == nil else { throw RelayError(.invalidReduction, "contract/context invalid: \(eval.problem!)") }
        var repl: [Data: V] = [:]
        for n in reduced {
            guard let v = eval.value(ofNode: n), v == .true || v == .false else { throw RelayError(.invalidReduction, "node \(n.hex.prefix(8)) does not recompute to TRUE/FALSE") }
            repl[n] = v
        }
        let recomputed = try apply(to: parent.residual, replacing: repl)
        guard recomputed.encoded == CBOREncoder.encode(try p.req(4)) else { throw RelayError(.invalidReduction, "resulting residual bytes differ from recomputation") }
        return recomputed
    }
}

public struct MergeResult: Sendable {
    public var evaluation: Evaluation
    public var capsulePayload: CBOR
    public var unionEvidence: [Data], unionCoverage: [Data], unionInvalidations: [Data]
    public var inputCapsuleIDs: [Data]
}

public enum Merge {
    /// Merge(A,B) = Eval(contract, E_A ∪ E_B, C_A ∪ C_B, I_A ∪ I_B, T, X). Claimed completion and reductions are not inputs.
    /// Caller-supplied invalidations are united with the invalidation IDs carried by the input capsules.
    public static func merge(contract: Contract, capsules: [ProofCapsule], objects: [Data: SignedObject], invalidations: [SignedObject], trust: WorkspaceTrust) throws -> MergeResult {
        guard capsules.count >= 2, capsules.count <= 16 else { throw RelayError(.limitExceeded, "merge needs 2..16 capsules") }
        guard capsules.allSatisfy({ $0.contractID == contract.contractID }) else { throw RelayError(.incompatibleContract, "capsules for different contracts") }
        let ctx = capsules[0].context
        guard capsules.allSatisfy({ $0.context.encoded == ctx.encoded }) else { throw RelayError(.incompatibleEvaluationContext, "different evaluation contexts") }
        let ev = Set(capsules.flatMap { $0.evidenceIDs }), cov = Set(capsules.flatMap { $0.coverageIDs })
        let capsuleInv = Set(capsules.flatMap { $0.invalidationIDs }).sorted { $0.lexicographicallyPrecedes($1) }.compactMap { id -> SignedObject? in objects[id] }
        func fetch(_ id: Data) throws -> SignedObject {
            guard let o = objects[id] else { throw RelayError(.missingDependency, "merge input \(id.hex.prefix(8)) unavailable") }; return o
        }
        let atoms = try ev.sorted { $0.lexicographicallyPrecedes($1) }.map(fetch)
        let covs = try cov.sorted { $0.lexicographicallyPrecedes($1) }.map(fetch)
        let eval = Evaluator.evaluate(EvaluationInput(contract: contract, atoms: atoms, coverages: covs, invalidations: invalidations + capsuleInv,
                                                      knownObjectIDs: Set(objects.keys), trust: trust, context: ctx))
        guard eval.problem == nil else { throw RelayError(.invalidObject, eval.problem!) }
        let parents = capsules.map { $0.objectID }.sorted { $0.lexicographicallyPrecedes($1) }
        // spec/05 12.9: the merge capsule is the canonical Eval residual over the unions and has no parent capsule IDs
        let required = [contract.contractID] + atoms.compactMap { try? EvidenceAtom(object: $0).authorizationContext }
        let payload = try ProofCapsule.payload(contractID: contract.contractID, contractVersion: contract.version, context: ctx,
                                               residual: eval.residual, satisfied: eval.satisfiedNodeIDs, requiredDependencies: required,
                                               conflicts: eval.conflictingEvidence, coverage: Array(cov), evidence: Array(ev),
                                               invalidations: eval.activeInvalidations, parents: [])
        return MergeResult(evaluation: eval, capsulePayload: payload, unionEvidence: ev.sorted { $0.lexicographicallyPrecedes($1) },
                           unionCoverage: cov.sorted { $0.lexicographicallyPrecedes($1) }, unionInvalidations: eval.activeInvalidations, inputCapsuleIDs: parents)
    }

    public static func mergePayload(contract: Contract, context: EvaluationContext, result: MergeResult, resultingCapsuleID: Data) throws -> CBOR {
        .intMap([(0, .bytes(contract.contractID)), (1, context.cbor), (2, .array(result.inputCapsuleIDs.map { .bytes($0) })),
                 (3, try ProofCapsule.refList(result.unionEvidence)), (4, try ProofCapsule.refList(result.unionCoverage)),
                 (5, try ProofCapsule.refList(result.unionInvalidations)), (6, .bytes(resultingCapsuleID))])
    }
}

// MARK: - Witness requests (spec/05 section 10)

public struct WitnessCandidate: Sendable {
    public var nodeIDs: [Data]
    public var predicateIDs: [UInt32]
    public var baseClass: Int           // 0 security ... 5 optional
    public var expires: Epoch?
    public var estimatedBytes: Int
    public var authorizedSources: [Data]
    public var freshnessRule: FreshnessRule?
    public var coverageRule: CoverageRule?
    public var reason: String
}

public enum Witness {
    public static func effectiveClass(base: Int, waitedMinutes: Int) -> Int {
        // After 60 minutes of cumulative eligible wait promote one class, never above security items (class 0).
        if base == 0 { return 0 }
        return waitedMinutes >= 60 ? max(1, base - 1) : base
    }

    /// Unresolved selectors, stale values, conflicts, coverage gaps and missing dependencies. Privacy/authorization filtering is
    /// the caller's job and runs before this (requirements are never weakened).
    public static func generate(contract: Contract, evaluation e: Evaluation, trust: WorkspaceTrust, estimatedBytes: Int = 4096) -> [WitnessCandidate] {
        guard e.problem == nil else { return [] }
        var groups: [String: WitnessCandidate] = [:]
        let blockerIDs = Set(contract.globalBlockerNodeIDs)
        func blockerDescendants() -> Set<Data> {
            var s = Set<Data>()
            func walk(_ x: Expr, inBlocker: Bool) { let b = inBlocker || blockerIDs.contains(x.nodeID); if b { s.insert(x.nodeID) }; for c in x.children { walk(c, inBlocker: b) } }
            walk(contract.expression, inBlocker: false); return s
        }
        let underBlocker = blockerDescendants()
        let flat = contract.expression.flatten()
        for (i, n) in flat.enumerated() {
            let ex = n.expr
            guard let op = ex.op, op.isEvidenceLeaf, i < e.nodeValues.count else { continue }
            let v = e.nodeValues[i].value
            guard v != .true, v != .false else { continue }
            let sels = ex.selectorsUsed
            for s in sels {
                let cls: Int
                if v == .conflict || underBlocker.contains(ex.nodeID) { cls = 1 }
                else if v == .stale { cls = 3 }
                else { cls = 4 }
                let key = "\(cls)/\(s.predicate)"
                var cand = groups[key] ?? WitnessCandidate(nodeIDs: [], predicateIDs: [s.predicate], baseClass: cls, expires: nil, estimatedBytes: estimatedBytes,
                    authorizedSources: sourcesFor(s.predicate, contract, trust), freshnessRule: contract.freshnessRules.first { $0.predicate == s.predicate },
                    coverageRule: contract.coverageRules.first { $0.predicate == s.predicate }, reason: "\(v) at \(op)")
                if !cand.nodeIDs.contains(ex.nodeID), cand.nodeIDs.count < 32 { cand.nodeIDs.append(ex.nodeID) }
                groups[key] = cand
            }
        }
        for p in Set(e.missingDependencyPredicates) {
            let key = "2/\(p)"
            groups[key] = WitnessCandidate(nodeIDs: groups.values.first { $0.predicateIDs == [p] }?.nodeIDs ?? [], predicateIDs: [p], baseClass: 2, expires: nil, estimatedBytes: estimatedBytes,
                                           authorizedSources: sourcesFor(p, contract, trust), freshnessRule: nil, coverageRule: nil, reason: "missing dependency")
        }
        return Array(groups.values).filter { !$0.nodeIDs.isEmpty }
    }

    static func sourcesFor(_ predicate: UInt32, _ c: Contract, _ trust: WorkspaceTrust) -> [Data] {
        let roles = c.sourceRules.filter { $0.predicate == predicate }.map { $0.role }
        return Array(trust.members.keys.filter { id in trust.isActive(id) && roles.contains { trust.hasRole(id, $0) } }
            .sorted { $0.lexicographicallyPrecedes($1) }.prefix(32))
    }

    /// Order within a class: expiry (null last), estimated bytes, then ID. Classes use the promoted effective class.
    public static func ordered(_ c: [WitnessCandidate], waitedMinutes: (WitnessCandidate) -> Int = { _ in 0 }) -> [WitnessCandidate] {
        c.sorted { a, b in
            let ca = effectiveClass(base: a.baseClass, waitedMinutes: waitedMinutes(a)), cb = effectiveClass(base: b.baseClass, waitedMinutes: waitedMinutes(b))
            if ca != cb { return ca < cb }
            switch (a.expires, b.expires) {
            case (nil, nil): break
            case (nil, _): return false
            case (_, nil): return true
            case (let x?, let y?): if x.value != y.value { return x.value < y.value }
            }
            if a.estimatedBytes != b.estimatedBytes { return a.estimatedBytes < b.estimatedBytes }
            return (a.nodeIDs.min { $0.lexicographicallyPrecedes($1) } ?? Data()).lexicographicallyPrecedes(b.nodeIDs.min { $0.lexicographicallyPrecedes($1) } ?? Data())
        }
    }

    public static func payload(_ c: WitnessCandidate, capsuleID: Data, maxBytes: UInt32 = 4096, expires: Epoch) -> CBOR {
        .intMap([(0, .bytes(capsuleID)), (1, .array(c.nodeIDs.sorted { $0.lexicographicallyPrecedes($1) }.prefix(32).map { .bytes($0) })),
                 (2, .array(c.predicateIDs.sorted().prefix(32).map { .uint(UInt64($0)) })),
                 (3, .array(c.authorizedSources.prefix(32).map { .bytes($0) })),
                 (4, c.freshnessRule.map { .array([.uint(UInt64($0.predicate)), .uint($0.maxAge), .uint(UInt64($0.epochKind)), .uint(UInt64($0.minConfidence))]) } ?? .null),
                 (5, c.coverageRule.map { .array([.uint(UInt64($0.predicate)), .bytes($0.source), .bool($0.closedWorld)]) } ?? .null),
                 (6, .uint(UInt64(maxBytes))), (7, expires.cbor)])
    }
}

public enum ResultPayload {
    /// VERIFICATION_RESULT payload (PROTOCOL_CONSTANTS section 7, spec/05 12.4 for freshness_boundary).
    public static func make(contractID: Data, context: EvaluationContext, evaluation e: Evaluation, residualCapsuleID: Data?) throws -> CBOR {
        .intMap([(0, .bytes(contractID)), (1, context.scope.cbor), (2, context.cbor), (3, .uint(UInt64(e.state.rawValue))), (4, .uint(UInt64(e.rootValue.rawValue))),
                 (5, try ProofCapsule.refList(e.consultedEvidence)), (6, try ProofCapsule.refList(e.consultedCoverage)), (7, try ProofCapsule.refList(e.conflictingEvidence)),
                 (8, residualCapsuleID.map { .bytes($0) } ?? .null), (9, Epoch(rawKind: context.epoch.kind, value: e.freshnessBoundary, uncertainty: 0).cbor)])
    }
}
