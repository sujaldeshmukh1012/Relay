import Foundation
import RelayProtocol

public typealias V = VerificationValue

/// Exact truth tables of spec/05 section 2-3. Pure functions over verification values.
public enum Truth {
    static func firstPresent(_ vals: [V], _ order: [V]) -> V {
        for o in order where vals.contains(o) { return o }
        return .invalid // empty input is a malformed node
    }
    /// AND: INVALID, CONFLICT, UNSUPPORTED, FALSE, STALE, UNKNOWN, TRUE
    public static func and(_ v: [V]) -> V { firstPresent(v, [.invalid, .conflict, .unsupported, .false, .stale, .unknown, .true]) }
    /// OR: INVALID, CONFLICT, UNSUPPORTED, TRUE, STALE, UNKNOWN, FALSE
    public static func or(_ v: [V]) -> V { firstPresent(v, [.invalid, .conflict, .unsupported, .true, .stale, .unknown, .false]) }
    /// NOT and BLOCK swap TRUE/FALSE and propagate every other value.
    public static func swap(_ v: V) -> V { v == .true ? .false : (v == .false ? .true : v) }

    public static func threshold(k: Int, _ v: [V]) -> V {
        for o in [V.invalid, .conflict, .unsupported] where v.contains(o) { return o }
        let n = v.count
        guard k >= 1, k <= n else { return .invalid }
        if v.filter({ $0 == .true }).count >= k { return .true }
        if v.filter({ $0 == .false }).count > n - k { return .false }
        if v.contains(.stale) { return .stale }
        return .unknown
    }

    // MARK: comparison

    /// Exact rational ordering of `c*10^e` values with no floating point and no overflow.
    public static func compareFixed(_ a: (c: Int64, e: Int), _ b: (c: Int64, e: Int)) -> Int {
        func sign(_ c: Int64) -> Int { c > 0 ? 1 : (c < 0 ? -1 : 0) }
        let sa = sign(a.c), sb = sign(b.c)
        if sa != sb { return sa < sb ? -1 : 1 }
        if sa == 0 { return 0 }
        func norm(_ x: (c: Int64, e: Int)) -> (digits: [UInt8], mag: Int) {
            var s = Array(String(x.c.magnitude).utf8)
            var e = x.e
            while s.count > 1, s.last == UInt8(ascii: "0") { s.removeLast(); e += 1 }
            return (s, s.count + e) // order of magnitude
        }
        let na = norm(a), nb = norm(b)
        var r: Int
        if na.mag != nb.mag { r = na.mag < nb.mag ? -1 : 1 }
        else {
            r = 0
            for i in 0..<max(na.digits.count, nb.digits.count) {
                let x = i < na.digits.count ? na.digits[i] : UInt8(ascii: "0"), y = i < nb.digits.count ? nb.digits[i] : UInt8(ascii: "0")
                if x != y { r = x < y ? -1 : 1; break }
            }
        }
        return sa > 0 ? r : -r
    }

    static func cmpValues(_ l: TypedValue, _ r: TypedValue) -> Int {
        switch (l, r) {
        case (.bool(let a), .bool(let b)): return a == b ? 0 : (!a ? -1 : 1)
        case (.int(let a), .int(let b)): return a == b ? 0 : (a < b ? -1 : 1)
        case (.fixed(let c1, let e1), .fixed(let c2, let e2)): return compareFixed((c1, Int(e1)), (c2, Int(e2)))
        case (.text(let a), .text(let b)): return Array(a.utf8).lexicographicallyPrecedes(Array(b.utf8)) ? -1 : (Array(a.utf8) == Array(b.utf8) ? 0 : 1)
        case (.bytes(let a), .bytes(let b)): return [UInt8](a).lexicographicallyPrecedes([UInt8](b)) ? -1 : ([UInt8](a) == [UInt8](b) ? 0 : 1)
        default: return 0
        }
    }

    /// What a comparison term resolved to.
    public enum TermState: Equatable, Sendable { case value(TypedValue, unit: UInt16), unknown, conflict }

    /// Comparison order: (1) INVALID on type/unit mismatch or ordering op on bool/tstr/bstr; (2) CONFLICT; (3) UNKNOWN; (4) exact compare.
    public static func compare(_ op: Op, _ l: TermState, _ r: TermState) -> V {
        func known(_ t: TermState) -> (TypedValue, UInt16)? { if case .value(let v, let u) = t { return (v, u) }; return nil }
        let kl = known(l), kr = known(r)
        if op.isOrdering {
            for k in [kl, kr] { if let (v, _) = k, [0, 3, 4].contains(v.tag) { return .invalid } }
        }
        if let (lv, lu) = kl, let (rv, ru) = kr, lv.tag != rv.tag || lu != ru { return .invalid }
        if l == .conflict || r == .conflict { return .conflict }
        guard let (lv, _) = kl, let (rv, _) = kr else { return .unknown }
        let c = cmpValues(lv, rv)
        let t: Bool
        switch op {
        case .eq: t = c == 0
        case .ne: t = c != 0
        case .lt: t = c < 0
        case .le: t = c <= 0
        case .gt: t = c > 0
        case .ge: t = c >= 0
        default: return .invalid
        }
        return t ? .true : .false
    }

    /// FRESH interval arithmetic with exact (Decimal) signed integers.
    public static func fresh(evalValue: UInt64, evalUncertainty: UInt64 = 0, obsValue: UInt64, obsUncertainty: UInt64 = 0, maxAge: UInt64) -> V {
        let ev = Decimal(evalValue), eu = Decimal(evalUncertainty), ov = Decimal(obsValue), ou = Decimal(obsUncertainty)
        let ageMin = (ev - eu) - (ov + ou)
        let ageMax = (ev + eu) - (ov - ou)
        let m = Decimal(maxAge)
        if ageMax < 0 { return .invalid }
        if ageMin < 0 && ageMax >= 0 { return .unknown }
        if ageMax <= m { return .true }
        if ageMin > m { return .stale }
        return .unknown
    }
}
