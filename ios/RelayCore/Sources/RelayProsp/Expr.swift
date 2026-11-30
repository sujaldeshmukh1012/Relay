import Foundation
import RelayProtocol

public enum Op: UInt8, CaseIterable, Sendable {
    case const = 0, and, or, not, eq, ne, lt, le, gt, ge, threshold, present, fresh, authSource, covered, block
    public var isComparison: Bool { (4...9).contains(rawValue) }
    public var isOrdering: Bool { (6...9).contains(rawValue) }
    /// Leaves that consume evidence (counted as obligations).
    public var isEvidenceLeaf: Bool { isComparison || (11...14).contains(rawValue) }
}

public struct Selector: Equatable, Hashable, Sendable {
    public var entity: Data
    public var predicate: UInt32
    public init(entity: Data, predicate: UInt32) { self.entity = entity; self.predicate = predicate }
    public init(cbor v: CBOR) throws {
        guard v.mapValue?.count == 2, let e = v[0]?.bytesValue, e.count == 32, let p = v[1]?.uintValue, p <= UInt64(UInt32.max) else { throw RelayError(.invalidObject, "selector") }
        entity = e; predicate = UInt32(p)
    }
    public var cbor: CBOR { .intMap([(0, .bytes(entity)), (1, .uint(UInt64(predicate)))]) }
}

public enum Term: Equatable, Sendable {
    case selector(Selector)
    case literal(TypedValue, unit: UInt16)
    init(cbor v: CBOR) throws {
        guard let a = v.arrayValue else { throw RelayError(.invalidObject, "term") }
        if a.count == 1 { self = .selector(try Selector(cbor: a[0])) }
        else if a.count == 2, let u = a[1].uintValue, u <= 65535 { self = .literal(try TypedValue(cbor: a[0]), unit: UInt16(u)) }
        else { throw RelayError(.invalidObject, "term arity") }
    }
    var cbor: CBOR {
        switch self { case .selector(let s): return .array([s.cbor]); case .literal(let v, let u): return .array([v.cbor, .uint(UInt64(u))]) }
    }
}

public enum Arg: Equatable, Sendable { case child(Expr), raw(CBOR) }

/// Expression node `[operator_id, node_id, arguments...]`.
public struct Expr: Equatable, Sendable {
    public var opRaw: UInt8
    public var nodeID: Data
    public var args: [Arg]

    public init(op: UInt8, nodeID: Data, args: [Arg]) { opRaw = op; self.nodeID = nodeID; self.args = args }
    public var op: Op? { Op(rawValue: opRaw) }

    public var cbor: CBOR { .array([.uint(UInt64(opRaw)), .bytes(nodeID)] + args.map { a in
        switch a { case .child(let e): return e.cbor; case .raw(let r): return r } }) }
    public var encoded: Data { CBOREncoder.encode(cbor) }
    public var residualHash: Data { Hash.sha256(encoded) }

    /// first16(SHA-256(canonical CBOR of [operator_id, arguments...]))
    public static func computeNodeID(op: UInt8, args: [Arg]) -> Data {
        let a: [CBOR] = [.uint(UInt64(op))] + args.map { x in switch x { case .child(let e): return e.cbor; case .raw(let r): return r } }
        return Hash.sha256(CBOREncoder.encode(.array(a))).prefix(16).rebased
    }

    // Constructors
    public static func make(_ op: Op, _ args: [Arg]) -> Expr { Expr(op: op.rawValue, nodeID: computeNodeID(op: op.rawValue, args: args), args: args) }
    public static func const(_ v: VerificationValue) -> Expr { make(.const, [.raw(.uint(UInt64(v.rawValue)))]) }
    public static func and(_ c: [Expr]) -> Expr { make(.and, c.map { .child($0) }) }
    public static func or(_ c: [Expr]) -> Expr { make(.or, c.map { .child($0) }) }
    public static func not(_ c: Expr) -> Expr { make(.not, [.child(c)]) }
    public static func block(_ c: Expr) -> Expr { make(.block, [.child(c)]) }
    public static func threshold(k: Int, _ c: [Expr]) -> Expr { make(.threshold, [.raw(.uint(UInt64(k)))] + c.map { .child($0) }) }
    public static func compare(_ op: Op, _ l: Term, _ r: Term) -> Expr { make(op, [.raw(l.cbor), .raw(r.cbor)]) }
    public static func present(_ s: Selector) -> Expr { make(.present, [.raw(s.cbor)]) }
    public static func fresh(_ s: Selector, maxAge: UInt64, kind: EpochKind, minConfidence: TimeConfidence) -> Expr {
        make(.fresh, [.raw(s.cbor), .raw(.uint(maxAge)), .raw(.uint(UInt64(kind.rawValue))), .raw(.uint(UInt64(minConfidence.rawValue)))])
    }
    public static func authSource(_ s: Selector, role: UInt32) -> Expr { make(.authSource, [.raw(s.cbor), .raw(.uint(UInt64(role)))]) }
    public static func covered(_ s: Selector, source: Data) -> Expr { make(.covered, [.raw(s.cbor), .raw(.bytes(source))]) }

    // Accessors
    public var children: [Expr] { args.compactMap { if case .child(let e) = $0 { return e }; return nil } }
    func raw(_ i: Int) -> CBOR? { guard i < args.count, case .raw(let r) = args[i] else { return nil }; return r }
    public var constValue: VerificationValue? { raw(0)?.uintValue.flatMap { VerificationValue(rawValue: UInt8($0)) } }
    public var thresholdK: Int? { raw(0)?.uintValue.map { Int($0) } }
    public var terms: (Term, Term)? { guard let a = raw(0), let b = raw(1), let l = try? Term(cbor: a), let r = try? Term(cbor: b) else { return nil }; return (l, r) }
    public var selector: Selector? { raw(0).flatMap { try? Selector(cbor: $0) } }
    public var freshParams: (maxAge: UInt64, kind: UInt8, minConf: UInt8)? {
        guard let m = raw(1)?.uintValue, let k = raw(2)?.uintValue, let c = raw(3)?.uintValue else { return nil }; return (m, UInt8(k), UInt8(c))
    }
    public var role: UInt32? { raw(1)?.uintValue.map { UInt32($0) } }
    public var sourceID: Data? { raw(1)?.bytesValue }

    // MARK: parsing with structural validation

    public struct ParseStats { public var nodes = 0, maxDepth = 0, obligations = 0, predicates: Set<UInt32> = [] }

    /// Parse and validate arities (spec/05 section 3, registry/operators.csv) with bounded nodes and depth.
    public static func parse(_ v: CBOR, maxNodes: Int = RelayConstants.maxExpressionNodes, maxDepth: Int = RelayConstants.maxExpressionDepth,
                             verifyNodeIDs: Bool = true) throws -> (Expr, ParseStats) {
        var stats = ParseStats()
        // Explicit stack (no recursion on remote-controlled depth).
        struct Frame { var cbor: [CBOR]; var next: Int; var built: [Arg]; var depth: Int }
        func header(_ a: [CBOR]) throws -> (UInt8, Data) {
            guard a.count >= 2, let o = a[0].uintValue, o <= 255, let n = a[1].bytesValue, n.count == 16 else { throw RelayError(.invalidObject, "expression node header") }
            return (UInt8(o), n)
        }
        func isNode(_ c: CBOR) -> Bool { if let a = c.arrayValue, a.count >= 2, a[0].uintValue != nil, a[1].bytesValue?.count == 16 { return true }; return false }
        func finish(_ f: Frame) throws -> Expr {
            let (opRaw, nid) = try header(f.cbor)
            let e = Expr(op: opRaw, nodeID: nid, args: f.built)
            try e.checkArity()
            if verifyNodeIDs, computeNodeID(op: opRaw, args: f.built) != nid { throw RelayError(.invalidObject, "node_id mismatch") }
            return e
        }
        func childArgIndexes(_ opRaw: UInt8, _ count: Int) -> Set<Int> {
            // which argument positions are child expressions
            switch Op(rawValue: opRaw) {
            case .and, .or: return Set(0..<count)
            case .not, .block: return [0]
            case .threshold: return Set(1..<max(count, 1))
            default: return []
            }
        }
        guard let root = v.arrayValue else { throw RelayError(.invalidObject, "expression") }
        var stack = [Frame(cbor: root, next: 2, built: [], depth: 1)]
        _ = try header(root)
        stats.nodes = 1; stats.maxDepth = 1
        guard maxDepth >= 1, maxNodes >= 1 else { throw RelayError(.limitExceeded, "limits") }
        while true {
            var top = stack.removeLast()
            let (opRaw, _) = try header(top.cbor)
            let argc = top.cbor.count - 2
            let kids = childArgIndexes(opRaw, argc)
            if top.next < top.cbor.count {
                let argIdx = top.next - 2
                let c = top.cbor[top.next]; top.next += 1
                if kids.contains(argIdx) {
                    guard isNode(c), let ca = c.arrayValue else { throw RelayError(.invalidObject, "child is not an expression node") }
                    stats.nodes += 1
                    guard stats.nodes <= maxNodes else { throw RelayError(.limitExceeded, "more than \(maxNodes) nodes") }
                    let d = top.depth + 1
                    guard d <= maxDepth else { throw RelayError(.limitExceeded, "depth > \(maxDepth)") }
                    stats.maxDepth = max(stats.maxDepth, d)
                    _ = try header(ca)
                    stack.append(top)
                    stack.append(Frame(cbor: ca, next: 2, built: [], depth: d))
                } else {
                    top.built.append(.raw(c)); stack.append(top)
                }
            } else {
                let e = try finish(top)
                if let op = e.op {
                    if op.isEvidenceLeaf { stats.obligations += 1 }
                    for s in e.selectorsUsed { stats.predicates.insert(s.predicate) }
                }
                if stack.isEmpty { return (e, stats) }
                stack[stack.count - 1].built.append(.child(e))
            }
        }
    }

    /// Selectors referenced directly by this node.
    public var selectorsUsed: [Selector] {
        guard let op else { return [] }
        if op.isComparison, let (l, r) = terms {
            return [l, r].compactMap { if case .selector(let s) = $0 { return s }; return nil }
        }
        if [.present, .fresh, .authSource, .covered].contains(op), let s = selector { return [s] }
        return []
    }

    func checkArity() throws {
        func bad(_ s: String) -> RelayError { RelayError(.invalidObject, "operator \(opRaw): \(s)") }
        guard let op else { return } // unknown operator: opaque; evaluates UNSUPPORTED
        let kids = children.count, raws = args.count - kids
        switch op {
        case .const:
            guard args.count == 1, let v = raw(0)?.uintValue, v <= 6 else { throw bad("CONST needs one value 0..6") }
        case .and, .or:
            guard (2...32).contains(kids), raws == 0 else { throw bad("2..32 children") }
        case .not, .block:
            guard kids == 1, raws == 0 else { throw bad("one child") }
        case .eq, .ne, .lt, .le, .gt, .ge:
            guard args.count == 2, kids == 0, terms != nil else { throw bad("two terms") }
        case .threshold:
            guard raws == 1, case .raw = args.first!, thresholdK != nil, (1...32).contains(kids) else { throw bad("k then 1..32 children") }
            // all children after k
        case .present:
            guard args.count == 1, selector != nil else { throw bad("selector") }
        case .fresh:
            guard args.count == 4, selector != nil, let p = freshParams, p.kind <= 2, p.minConf <= 2 else { throw bad("selector,max_age,epoch_kind,min_confidence") }
        case .authSource:
            guard args.count == 2, selector != nil, raw(1)?.uintValue.map({ $0 <= UInt64(UInt32.max) }) == true else { throw bad("selector,role") }
        case .covered:
            guard args.count == 2, selector != nil, sourceID?.count == 32 else { throw bad("selector,source") }
        }
    }

    /// Visit nodes in postorder with an explicit stack, returning flat nodes with child indexes.
    public struct FlatNode { public let expr: Expr; public let children: [Int] }
    public func flatten() -> [FlatNode] {
        var out: [FlatNode] = []
        var stack: [(Expr, Int, [Int])] = [(self, 0, [])]
        while !stack.isEmpty {
            var top = stack.removeLast()
            let kids = top.0.children
            if top.1 < kids.count {
                let c = kids[top.1]; top.1 += 1
                stack.append(top); stack.append((c, 0, []))
            } else {
                out.append(FlatNode(expr: top.0, children: top.2))
                if !stack.isEmpty { stack[stack.count - 1].2.append(out.count - 1) }
            }
        }
        return out
    }
}
