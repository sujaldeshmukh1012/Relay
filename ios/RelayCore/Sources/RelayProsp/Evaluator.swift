import Foundation
import RelayProtocol

public struct EvaluationInput: Sendable {
    public var contract: Contract
    public var atoms: [SignedObject]
    public var coverages: [SignedObject]
    public var invalidations: [SignedObject]
    /// IDs of every object locally available (for dependency existence). Atom/coverage/invalidation IDs are added automatically.
    public var knownObjectIDs: Set<Data>
    public var trust: WorkspaceTrust
    public var context: EvaluationContext
    public init(contract: Contract, atoms: [SignedObject] = [], coverages: [SignedObject] = [], invalidations: [SignedObject] = [],
                knownObjectIDs: Set<Data> = [], trust: WorkspaceTrust, context: EvaluationContext) {
        self.contract = contract; self.atoms = atoms; self.coverages = coverages; self.invalidations = invalidations
        self.knownObjectIDs = knownObjectIDs; self.trust = trust; self.context = context
    }
}

public struct Evaluation: Sendable {
    public var state: ResultState
    public var rootValue: VerificationValue
    public var residual: Expr
    /// Values of every node of the original contract expression, postorder.
    public var nodeValues: [(nodeID: Data, value: VerificationValue)]
    public var admittedEvidence: [Data] = []
    public var rejectedEvidence: [(id: Data, reason: String)] = []
    public var consultedEvidence: [Data] = []
    public var consultedCoverage: [Data] = []
    public var conflictingEvidence: [Data] = []
    public var invalidatedIDs: [Data] = []
    public var activeInvalidations: [Data] = []
    public var requiredDependencies: [Data] = []
    /// Original node IDs of obligation nodes that evaluated TRUE (spec/05 12.7), ascending.
    public var satisfiedNodeIDs: [Data] = []
    /// spec/05 12.4: min over TRUE FRESH nodes of (obs.value + max_age), else the evaluation epoch value.
    public var freshnessBoundary: UInt64 = 0
    /// node_id hex -> evidence/coverage object IDs that influenced the node's subtree (dependency index).
    public var nodeDependencies: [String: [Data]] = [:]
    public var contextID: Data = Data()
    public var problem: String?
    /// Predicates of atoms rejected only because a dependency object is missing (drives MISSING_DEPENDENCY witness requests).
    public var missingDependencyPredicates: [UInt32] = []

    public var residualBytes: Data { residual.encoded }
    public var residualHash: Data { residual.residualHash }
    public func value(ofNode id: Data) -> VerificationValue? { nodeValues.first { $0.nodeID == id }?.value }
}

public enum Evaluator {
    static func ascending(_ ids: [Data]) -> [Data] { ids.sorted { $0.lexicographicallyPrecedes($1) } }

    private enum Resolution { case none, conflict, value(TypedValue, UInt16) }
    private struct Resolved { var res: Resolution; var atoms: [EvidenceAtom]; var perSourceSelected: [EvidenceAtom]; var sourceConflict: Bool }

    public static func evaluate(_ input: EvaluationInput) -> Evaluation {
        let c = input.contract, trust = input.trust, ctx = input.context
        func invalid(_ why: String) -> Evaluation {
            Evaluation(state: .invalid, rootValue: .invalid, residual: c.expression, nodeValues: [], contextID: ctx.id, problem: why)
        }
        if let p = c.semanticProblem() { return invalid(p) }
        guard ctx.trustPolicyID == c.trustPolicyID else { return invalid("context trust policy differs from contract") }
        guard ctx.scope.id == c.scope.id else { return invalid("context scope differs from contract scope") }

        // ---- typed objects, processed in ascending object ID (inputs are sets keyed by ID)
        var atomsByID: [Data: SignedObject] = [:], covByID: [Data: SignedObject] = [:], invByID: [Data: SignedObject] = [:]
        for a in input.atoms { atomsByID[a.objectID] = a }
        for a in input.coverages { covByID[a.objectID] = a }
        for a in input.invalidations { invByID[a.objectID] = a }
        let known = input.knownObjectIDs.union(atomsByID.keys).union(covByID.keys).union(invByID.keys)

        var out = Evaluation(state: .invalid, rootValue: .invalid, residual: c.expression, nodeValues: [], contextID: ctx.id)

        // ---- invalidations (spec/05 section 8)
        var targetOrigin: [Data: Data] = [:]
        for (id, o) in atomsByID { targetOrigin[id] = o.origin }
        for (id, o) in covByID { targetOrigin[id] = o.origin }
        var inactive = Set<Data>()
        var activeInv: [Data] = []
        for id in ascending(Array(invByID.keys)) {
            guard let rec = try? InvalidationRecord(object: invByID[id]!), rec.workspace == trust.workspaceID else { continue }
            guard rec.scope.id == c.scope.id else { continue }
            if rec.effective.kind == ctx.epoch.kind, rec.effective.value > ctx.epoch.value { continue } // not yet effective at this evaluation epoch
            var ok = true
            for t in rec.affected {
                // targets may be only Evidence Atoms / Coverage Attestations; unknown targets cannot be type-checked and stand as IDs
                if known.contains(t) && targetOrigin[t] == nil { ok = false; break }
                let authorised = targetOrigin[t] == rec.origin || trust.hasRole(rec.origin, Roles.evidenceAuthority) || trust.hasRole(rec.origin, Roles.workspaceAuthority)
                if !authorised { ok = false; break }
            }
            guard ok, trust.isActive(rec.origin) || trust.isAuthority(rec.origin) else { continue }
            activeInv.append(id); inactive.formUnion(rec.affected)
        }
        out.activeInvalidations = activeInv
        out.invalidatedIDs = ascending(Array(inactive))

        // ---- evidence admissibility (spec/05 section 4)
        var admitted: [EvidenceAtom] = []
        for id in ascending(Array(atomsByID.keys)) {
            let obj = atomsByID[id]!
            guard let a = try? EvidenceAtom(object: obj) else { out.rejectedEvidence.append((id, "malformed")); continue }
            if let why = inadmissibleReason(a, c, trust, known: known, inactive: inactive) {
                out.rejectedEvidence.append((id, why))
                if why.hasPrefix("missing dependency") { out.missingDependencyPredicates.append(a.predicateID) }
                continue
            }
            admitted.append(a)
        }
        out.admittedEvidence = admitted.map { $0.objectID }

        var bySelector: [Selector: [EvidenceAtom]] = [:]
        for a in admitted { bySelector[Selector(entity: a.entityID, predicate: a.predicateID), default: []].append(a) }

        // ---- coverage
        var coverage: [CoverageAttestation] = []
        for id in ascending(Array(covByID.keys)) {
            guard let cv = try? CoverageAttestation(object: covByID[id]!), cv.workspace == trust.workspaceID, cv.origin == cv.sourceID,
                  trust.isActive(cv.sourceID), cv.scope.id == c.scope.id, !inactive.contains(id), cv.sequenceStart <= cv.sequenceEnd else { continue }
            coverage.append(cv)
        }
        func applicable(_ cv: CoverageAttestation, _ s: Selector) -> Bool {
            if !c.scope.entityIDs.isEmpty || !cv.scope.entityIDs.isEmpty, !cv.scope.entityIDs.isEmpty, !cv.scope.entityIDs.contains(s.entity) { return false }
            guard cv.epochStart.kind == ctx.epoch.kind, cv.epochEnd.kind == ctx.epoch.kind else { return false }
            return cv.epochStart.value <= ctx.epoch.value && ctx.epoch.value <= cv.epochEnd.value
        }
        var coverageUsed = Set<Data>()
        /// (gap-free applicable attestation exists, applicable-with-gap exists)
        func coverageStatus(_ s: Selector, source: Data) -> (gapFree: Bool, gap: Bool) {
            var gf = false, g = false
            for cv in coverage where cv.sourceID == source && applicable(cv, s) {
                coverageUsed.insert(cv.objectID)
                if cv.gaps.isEmpty { gf = true } else { g = true }
            }
            return (gf, g)
        }
        func closedWorld(_ s: Selector) -> Bool {
            let rules = c.coverageRules.filter { $0.predicate == s.predicate && $0.closedWorld }
            guard !rules.isEmpty else { return false }
            return rules.allSatisfy { coverageStatus(s, source: $0.source).gapFree }
        }

        // ---- selector resolution
        var cache: [Selector: Resolved] = [:]
        func resolve(_ s: Selector) -> Resolved {
            if let r = cache[s] { return r }
            let atoms = bySelector[s] ?? []
            var selected: [EvidenceAtom] = []; var conflict = false
            for src in Set(atoms.map { $0.sourceID }).sorted(by: { $0.lexicographicallyPrecedes($1) }) {
                let mine = atoms.filter { $0.sourceID == src }
                let top = mine.map { $0.sourceSequence }.max()!
                let atTop = mine.filter { $0.sourceSequence == top }
                if atTop.count > 1 { conflict = true }
                selected.append(contentsOf: atTop)
            }
            var res: Resolution = .none
            if conflict { res = .conflict }
            else if !selected.isEmpty {
                let vals = Set(selected.map { ValueUnit(value: $0.value, unit: $0.unitID) })
                if vals.count > 1 { res = .conflict } else { let v = vals.first!; res = .value(v.value, v.unit) }
            }
            let r = Resolved(res: res, atoms: atoms, perSourceSelected: selected, sourceConflict: conflict)
            cache[s] = r; return r
        }
        func termState(_ t: Term) -> (Truth.TermState, [Data]) {
            switch t {
            case .literal(let v, let u): return (.value(v, unit: u), [])
            case .selector(let s):
                let r = resolve(s)
                let ids = r.atoms.map { $0.objectID }
                switch r.res { case .none: return (.unknown, ids); case .conflict: return (.conflict, ids); case .value(let v, let u): return (.value(v, unit: u), ids) }
            }
        }

        // ---- postorder evaluation (explicit flat array, no recursion)
        let flat = c.expression.flatten()
        var values = [V](repeating: .unknown, count: flat.count)
        var deps = [Set<Data>](repeating: [], count: flat.count)
        var conflictIDs = Set<Data>()
        var boundary: UInt64? = nil
        for (i, n) in flat.enumerated() {
            let e = n.expr
            guard let op = e.op else { values[i] = .unsupported; continue }
            let kids = n.children.map { values[$0] }
            for k in n.children { deps[i].formUnion(deps[k]) }
            switch op {
            case .const: values[i] = e.constValue ?? .invalid
            case .and: values[i] = Truth.and(kids)
            case .or: values[i] = Truth.or(kids)
            case .not, .block: values[i] = Truth.swap(kids[0])
            case .threshold: values[i] = Truth.threshold(k: e.thresholdK ?? 0, kids)
            case .eq, .ne, .lt, .le, .gt, .ge:
                guard let (l, r) = e.terms else { values[i] = .invalid; break }
                let (ls, lids) = termState(l), (rs, rids) = termState(r)
                deps[i].formUnion(lids); deps[i].formUnion(rids)
                values[i] = Truth.compare(op, ls, rs)
                if values[i] == .conflict { for t in [l, r] { if case .selector(let s) = t, case .conflict = resolve(s).res { conflictIDs.formUnion(resolve(s).atoms.map { $0.objectID }) } } }
            case .present:
                guard let s = e.selector else { values[i] = .invalid; break }
                let r = resolve(s); deps[i].formUnion(r.atoms.map { $0.objectID })
                switch r.res {
                case .conflict: values[i] = .conflict; conflictIDs.formUnion(r.atoms.map { $0.objectID })
                case .value: values[i] = .true
                case .none:
                    if closedWorld(s) { values[i] = .false } else { values[i] = .unknown }
                    for rule in c.coverageRules where rule.predicate == s.predicate { for cv in coverage where cv.sourceID == rule.source && applicable(cv, s) { deps[i].insert(cv.objectID) } }
                }
            case .fresh:
                guard let s = e.selector, let p = e.freshParams else { values[i] = .invalid; break }
                let r = resolve(s); deps[i].formUnion(r.atoms.map { $0.objectID })
                switch r.res {
                case .none: values[i] = .unknown
                case .conflict: values[i] = .conflict; conflictIDs.formUnion(r.atoms.map { $0.objectID })
                case .value:
                    // the freshest agreeing observation (greatest observed value, then smallest ID) represents the value
                    let obs = r.perSourceSelected.sorted { ($1.observed.value, $1.objectID.hex) < ($0.observed.value, $0.objectID.hex) }.first!.observed
                    if obs.kind != p.kind || ctx.epoch.kind != p.kind || ctx.timeConfidence.rawValue < p.minConf { values[i] = .unknown }
                    else {
                        values[i] = Truth.fresh(evalValue: ctx.epoch.value, evalUncertainty: UInt64(ctx.epoch.uncertainty), obsValue: obs.value, obsUncertainty: UInt64(obs.uncertainty), maxAge: p.maxAge)
                        if values[i] == .true { let b = obs.value &+ p.maxAge; boundary = min(boundary ?? b, b) }
                    }
                }
            case .authSource:
                guard let s = e.selector, let role = e.role else { values[i] = .invalid; break }
                let r = resolve(s); deps[i].formUnion(r.atoms.map { $0.objectID })
                if r.sourceConflict { values[i] = .conflict; conflictIDs.formUnion(r.atoms.map { $0.objectID }) }
                else if r.perSourceSelected.isEmpty { values[i] = .unknown }
                else { values[i] = r.perSourceSelected.allSatisfy { trust.hasRole($0.sourceID, role, at: $0.observed) } ? .true : .false }
            case .covered:
                guard let s = e.selector, let src = e.sourceID else { values[i] = .invalid; break }
                let st = coverageStatus(s, source: src)
                values[i] = st.gapFree ? .true : (st.gap ? .false : .unknown)
                for cv in coverage where cv.sourceID == src && applicable(cv, s) { deps[i].insert(cv.objectID) }
            }
        }
        let rootIdx = flat.count - 1
        var rootVals = [values[rootIdx]]
        for b in c.globalBlockerNodeIDs { for (i, n) in flat.enumerated() where n.expr.nodeID == b && n.expr.op == .block { rootVals.append(values[i]) } }
        out.rootValue = Truth.and(rootVals)
        out.state = ResultState(out.rootValue)
        out.freshnessBoundary = boundary ?? ctx.epoch.value
        out.nodeValues = flat.enumerated().map { ($1.expr.nodeID, values[$0]) }
        for (i, n) in flat.enumerated() { out.nodeDependencies[n.expr.nodeID.hex, default: []] = ascending(Array(deps[i].union(out.nodeDependencies[n.expr.nodeID.hex] ?? []))) }
        out.conflictingEvidence = ascending(Array(conflictIDs))
        out.consultedCoverage = ascending(Array(coverageUsed))

        // ---- residual: replace TRUE/FALSE nodes with CONST (bottom-up; unreplaced nodes keep their original node_id)
        var res = [Expr](); res.reserveCapacity(flat.count)
        for (i, n) in flat.enumerated() {
            // spec/05 12.7: ONLY obligation nodes are replaced; AND/OR/NOT/THRESHOLD/BLOCK keep their node IDs.
            if (values[i] == .true || values[i] == .false), n.expr.op?.isEvidenceLeaf == true { res.append(Expr.const(values[i])); continue }
            var e = n.expr; var next = 0; var newArgs: [Arg] = []
            for a in e.args { if case .child = a { newArgs.append(.child(res[n.children[next]])); next += 1 } else { newArgs.append(a) } }
            e.args = newArgs; res.append(e)
        }
        out.residual = res[rootIdx]
        let selectorsInContract = Set(flat.flatMap { $0.expr.selectorsUsed })
        out.consultedEvidence = ascending(admitted.filter { selectorsInContract.contains(Selector(entity: $0.entityID, predicate: $0.predicateID)) }.map { $0.objectID })
        // spec/05 12.9: required_dependencies = contract ID + authorization_context IDs of every cited evidence atom
        out.requiredDependencies = ascending(Array(Set([c.contractID].filter { !$0.isEmpty } + admitted.filter { out.consultedEvidence.contains($0.objectID) }.map { $0.authorizationContext })))
        out.satisfiedNodeIDs = ascending(Array(Set(zip(flat, values).filter { $0.0.expr.op?.isEvidenceLeaf == true && $0.1 == .true }.map { $0.0.expr.nodeID })))
        return out
    }

    private struct ValueUnit: Hashable { let value: TypedValue; let unit: UInt16 }

    static func inadmissibleReason(_ a: EvidenceAtom, _ c: Contract, _ trust: WorkspaceTrust, known: Set<Data>, inactive: Set<Data>) -> String? {
        guard a.workspace == trust.workspaceID else { return "workspace mismatch" }
        guard a.origin == a.sourceID else { return "envelope origin != payload source" }
        if !c.scope.entityIDs.isEmpty, !c.scope.entityIDs.contains(a.entityID) { return "entity outside contract scope" }
        guard trust.isActive(a.sourceID, at: a.observed) || trust.isAuthority(a.sourceID) else { return "source not an active workspace member" }
        let rules = c.sourceRules.filter { $0.predicate == a.predicateID }
        guard !rules.isEmpty else { return "no source rule for predicate (opaque evidence)" }
        guard rules.contains(where: { trust.hasRole(a.sourceID, $0.role, at: a.observed) }) else { return "source lacks role for predicate" }
        guard a.confirmation == Confirmation.observed.rawValue || a.confirmation == Confirmation.confirmed.rawValue else { return "CANDIDATE evidence is never admissible" }
        guard a.unitID <= UnitID.maxWorkspaceDefined else { return "reserved unit id (256..65535)" }
        for d in a.dependencies + [a.authorizationContext] { guard known.contains(d) else { return "missing dependency \(d.hex.prefix(8))" }; guard !inactive.contains(d) else { return "dependency invalidated" } }
        guard !inactive.contains(a.objectID) else { return "invalidated" }
        return nil
    }
}
