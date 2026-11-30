import Foundation
import RelayProtocol

public struct Scope: Equatable, Sendable {
    public var id: Data
    public var entityIDs: [Data]
    public init(id: Data, entityIDs: [Data] = []) { self.id = id; self.entityIDs = entityIDs.sorted { $0.lexicographicallyPrecedes($1) } }
    public init(cbor v: CBOR) throws {
        guard let id = v[0]?.bytesValue, let e = v[1]?.arrayValue else { throw RelayError(.invalidObject, "scope") }
        self.id = id; entityIDs = e.compactMap { $0.bytesValue }
    }
    public var cbor: CBOR { .intMap([(0, .bytes(id)), (1, .array(entityIDs.map { .bytes($0) }))]) }
}

public struct EvaluationContext: Equatable, Sendable {
    public var scope: Scope
    public var epoch: Epoch
    public var timeConfidence: TimeConfidence
    public var policyEpoch: UInt64
    public var trustPolicyID: Data
    public init(scope: Scope, epoch: Epoch, timeConfidence: TimeConfidence, policyEpoch: UInt64, trustPolicyID: Data = RelayConstants.mip1TrustPolicyID) {
        self.scope = scope; self.epoch = epoch; self.timeConfidence = timeConfidence; self.policyEpoch = policyEpoch; self.trustPolicyID = trustPolicyID
    }
    public init(cbor v: CBOR) throws {
        scope = try Scope(cbor: try v.req(0)); epoch = try Epoch(cbor: try v.req(1))
        guard let tc = TimeConfidence(rawValue: UInt8(try v.reqUInt(2))) else { throw RelayError(.invalidObject, "time_confidence") }
        timeConfidence = tc; policyEpoch = try v.reqUInt(3); trustPolicyID = try v.reqBytes(4)
    }
    public var cbor: CBOR { .intMap([(0, scope.cbor), (1, epoch.cbor), (2, .uint(UInt64(timeConfidence.rawValue))), (3, .uint(policyEpoch)), (4, .bytes(trustPolicyID))]) }
    public var encoded: Data { CBOREncoder.encode(cbor) }
    /// Evaluation-context identity = SHA-256 of its canonical CBOR.
    public var id: Data { Hash.sha256(encoded) }
}

// MARK: - Contract

public struct SourceRule: Equatable, Sendable { public var predicate: UInt32; public var role: UInt32
    public init(predicate: UInt32, role: UInt32) { self.predicate = predicate; self.role = role } }
public struct FreshnessRule: Equatable, Sendable { public var predicate: UInt32; public var maxAge: UInt64; public var epochKind: UInt8; public var minConfidence: UInt8
    public init(predicate: UInt32, maxAge: UInt64, epochKind: UInt8, minConfidence: UInt8) { self.predicate = predicate; self.maxAge = maxAge; self.epochKind = epochKind; self.minConfidence = minConfidence } }
public struct CoverageRule: Equatable, Sendable { public var predicate: UInt32; public var source: Data; public var closedWorld: Bool
    public init(predicate: UInt32, source: Data, closedWorld: Bool) { self.predicate = predicate; self.source = source; self.closedWorld = closedWorld } }

public struct Contract: Sendable {
    public var version: UInt32 = 1
    public var question: String
    public var scope: Scope
    public var expression: Expr
    public var sourceRules: [SourceRule]
    public var freshnessRules: [FreshnessRule] = []
    public var coverageRules: [CoverageRule] = []
    public var trustPolicyID: Data = RelayConstants.mip1TrustPolicyID
    public var maxNodes: UInt16 = 128, maxDepth: UInt8 = 16, maxObligations: UInt16 = 32
    public var globalBlockerNodeIDs: [Data] = []
    /// Object ID of the signed MISSION_CONTRACT (set when parsed from an object).
    public var contractID: Data = Data()

    public init(question: String, scope: Scope, expression: Expr, sourceRules: [SourceRule], freshnessRules: [FreshnessRule] = [],
                coverageRules: [CoverageRule] = [], globalBlockerNodeIDs: [Data] = []) {
        self.question = question; self.scope = scope; self.expression = expression; self.sourceRules = sourceRules
        self.freshnessRules = freshnessRules; self.coverageRules = coverageRules; self.globalBlockerNodeIDs = globalBlockerNodeIDs
    }

    public var payload: CBOR {
        .intMap([(0, .uint(UInt64(version))), (1, .text(question)), (2, scope.cbor), (3, expression.cbor),
                 (4, .array(sourceRules.map { .array([.uint(UInt64($0.predicate)), .uint(UInt64($0.role))]) })),
                 (5, .array(freshnessRules.map { .array([.uint(UInt64($0.predicate)), .uint($0.maxAge), .uint(UInt64($0.epochKind)), .uint(UInt64($0.minConfidence))]) })),
                 (6, .array(coverageRules.map { .array([.uint(UInt64($0.predicate)), .bytes($0.source), .bool($0.closedWorld)]) })),
                 (7, .bytes(trustPolicyID)), (8, .array([])),
                 (9, .array([.uint(UInt64(maxNodes)), .uint(UInt64(maxDepth)), .uint(UInt64(maxObligations))])),
                 (10, .array(globalBlockerNodeIDs.map { .bytes($0) }))])
    }

    /// Parse a MISSION_CONTRACT payload. Throws on structural invalidity; limit overflows throw LIMIT_EXCEEDED.
    public init(payload p: CBOR, contractID: Data = Data()) throws {
        version = UInt32(try p.reqUInt(0)); question = try p.req(1).textValue!; scope = try Scope(cbor: try p.req(2))
        let lim = try p.req(9).arrayValue!
        maxNodes = UInt16(lim[0].uintValue!); maxDepth = UInt8(lim[1].uintValue!); maxObligations = UInt16(lim[2].uintValue!)
        guard Int(maxNodes) <= RelayConstants.maxExpressionNodes, Int(maxDepth) <= RelayConstants.maxExpressionDepth,
              Int(maxObligations) <= RelayConstants.maxObligations else { throw RelayError(.limitExceeded, "contract limits exceed MIP-1") }
        let (e, stats) = try Expr.parse(try p.req(3), maxNodes: Int(maxNodes), maxDepth: Int(maxDepth))
        guard stats.obligations <= Int(maxObligations) else { throw RelayError(.limitExceeded, "obligations \(stats.obligations) > \(maxObligations)") }
        expression = e
        sourceRules = try p.req(4).arrayValue!.map { SourceRule(predicate: UInt32($0.arrayValue![0].uintValue!), role: UInt32($0.arrayValue![1].uintValue!)) }
        freshnessRules = try p.req(5).arrayValue!.map { let a = $0.arrayValue!; return FreshnessRule(predicate: UInt32(a[0].uintValue!), maxAge: a[1].uintValue!, epochKind: UInt8(a[2].uintValue!), minConfidence: UInt8(a[3].uintValue!)) }
        coverageRules = try p.req(6).arrayValue!.map { let a = $0.arrayValue!; return CoverageRule(predicate: UInt32(a[0].uintValue!), source: a[1].bytesValue!, closedWorld: a[2].boolValue!) }
        trustPolicyID = try p.reqBytes(7)
        globalBlockerNodeIDs = try p.req(10).arrayValue!.map { $0.bytesValue! }
        self.contractID = contractID
    }

    /// Semantic validity (spec/05 sections 3-4). Returns nil when valid, else a reason (=> evaluation INVALID).
    public func semanticProblem() -> String? {
        guard trustPolicyID == RelayConstants.mip1TrustPolicyID else { return "unknown trust policy" }
        guard !question.isEmpty else { return "empty question" }
        let nodes = expression.flatten()
        let rulePreds = Set(sourceRules.map { $0.predicate })
        for n in nodes {
            for s in n.expr.selectorsUsed where !rulePreds.contains(s.predicate) { return "predicate \(s.predicate) has no source_rule" }
            if n.expr.op == .not {
                guard let c = n.expr.children.first, let cop = c.op, cop == .present || cop.isComparison else { return "NOT child must be PRESENT or a comparison" }
                for s in c.selectorsUsed where !coverageRules.contains(where: { $0.predicate == s.predicate && $0.closedWorld }) {
                    return "NOT uses predicate \(s.predicate) without closed-world coverage rule"
                }
            }
        }
        for b in globalBlockerNodeIDs {
            guard nodes.contains(where: { $0.expr.nodeID == b && $0.expr.op == .block }) else { return "global blocker \(b.hex) is not a BLOCK node of the expression" }
        }
        return nil
    }
}

// MARK: - Evidence objects

public struct EvidenceAtom: Sendable {
    public let objectID: Data
    public let origin: Data
    public let workspace: Data
    public let entityID: Data
    public let predicateID: UInt32
    public let value: TypedValue
    public let unitID: UInt16
    public let sourceID: Data
    public let sourceSequence: UInt64
    public let observed: Epoch
    public let confirmation: UInt8
    public let observationCommitment: Data
    public let dependencies: [Data]
    public let authorizationContext: Data

    public init(object o: SignedObject) throws {
        guard o.type == .evidenceAtom else { throw RelayError(.invalidObject, "not an EVIDENCE_ATOM") }
        let p = o.payload
        objectID = o.objectID; origin = o.origin; workspace = o.envelope.workspaceID
        entityID = try p.reqBytes(0); predicateID = UInt32(try p.reqUInt(1)); value = try TypedValue(cbor: try p.req(2))
        unitID = UInt16(try p.reqUInt(3)); sourceID = try p.reqBytes(4); sourceSequence = try p.reqUInt(5)
        observed = try Epoch(cbor: try p.req(6)); confirmation = UInt8(try p.reqUInt(8)); observationCommitment = try p.reqBytes(9)
        dependencies = try p.req(10).arrayValue!.map { $0.bytesValue! }; authorizationContext = try p.reqBytes(11)
    }
    public static func payload(entity: Data, predicate: UInt32, value: TypedValue, unit: UInt16, source: Data, sourceSequence: UInt64,
                               observed: Epoch, confirmation: Confirmation, observation: Data, dependencies: [Data] = [], authorization: Data) -> CBOR {
        .intMap([(0, .bytes(entity)), (1, .uint(UInt64(predicate))), (2, value.cbor), (3, .uint(UInt64(unit))), (4, .bytes(source)),
                 (5, .uint(sourceSequence)), (6, observed.cbor), (7, .null), (8, .uint(UInt64(confirmation.rawValue))),
                 (9, .bytes(Hash.sha256(observation))), (10, .array(dependencies.sorted { $0.lexicographicallyPrecedes($1) }.map { .bytes($0) })),
                 (11, .bytes(authorization))])
    }
}

public struct CoverageAttestation: Sendable {
    public let objectID: Data, origin: Data, workspace: Data
    public let sourceID: Data
    public let scope: Scope
    public let sequenceStart: UInt64, sequenceEnd: UInt64
    public let epochStart: Epoch, epochEnd: Epoch
    public let setCommitment: Data
    public let gaps: [(UInt64, UInt64)]
    public init(object o: SignedObject) throws {
        guard o.type == .coverageAttestation else { throw RelayError(.invalidObject, "not a COVERAGE_ATTESTATION") }
        let p = o.payload
        objectID = o.objectID; origin = o.origin; workspace = o.envelope.workspaceID
        sourceID = try p.reqBytes(0); scope = try Scope(cbor: try p.req(1)); sequenceStart = try p.reqUInt(2); sequenceEnd = try p.reqUInt(3)
        epochStart = try Epoch(cbor: try p.req(4)); epochEnd = try Epoch(cbor: try p.req(5)); setCommitment = try p.reqBytes(6)
        gaps = try p.req(7).arrayValue!.map { ($0.arrayValue![0].uintValue!, $0.arrayValue![1].uintValue!) }
    }
    public static func payload(source: Data, scope: Scope, seqStart: UInt64, seqEnd: UInt64, epochStart: Epoch, epochEnd: Epoch,
                               claimedAtomIDs: [Data], gaps: [(UInt64, UInt64)] = []) -> CBOR {
        let ids = Array(Set(claimedAtomIDs)).sorted { $0.lexicographicallyPrecedes($1) }
        let commitment = Hash.sha256(CBOREncoder.encode(.array(ids.map { .bytes($0) })))
        return .intMap([(0, .bytes(source)), (1, scope.cbor), (2, .uint(seqStart)), (3, .uint(seqEnd)), (4, epochStart.cbor), (5, epochEnd.cbor),
                        (6, .bytes(commitment)), (7, .array(gaps.map { .array([.uint($0.0), .uint($0.1)]) }))])
    }
}

public struct InvalidationRecord: Sendable {
    public let objectID: Data, origin: Data, workspace: Data
    public let affected: [Data]
    public let scope: Scope
    public let reason: UInt16
    public let effective: Epoch
    public init(object o: SignedObject) throws {
        guard o.type == .invalidation else { throw RelayError(.invalidObject, "not an INVALIDATION") }
        let p = o.payload
        objectID = o.objectID; origin = o.origin; workspace = o.envelope.workspaceID
        affected = try p.req(0).arrayValue!.map { $0.bytesValue! }; scope = try Scope(cbor: try p.req(1)); reason = UInt16(try p.reqUInt(2))
        effective = try Epoch(cbor: try p.req(4))
    }
    public static func payload(affected: [Data], scope: Scope, reason: UInt16, replacements: [Data] = [], effective: Epoch, dependencies: [Data] = []) -> CBOR {
        func sorted(_ a: [Data]) -> CBOR { .array(Array(Set(a)).sorted { $0.lexicographicallyPrecedes($1) }.map { .bytes($0) }) }
        return .intMap([(0, sorted(affected)), (1, scope.cbor), (2, .uint(UInt64(reason))), (3, sorted(replacements)), (4, effective.cbor), (5, sorted(dependencies)), (6, .uint(0))])
    }
}
