import Foundation

/// CBOR data model restricted to the RELAY v1 profile: no floats, no tags, no simple values other than
/// false/true/null, definite lengths only.
public enum CBOR: Hashable, Sendable {
    case uint(UInt64)
    case nint(Int64) // strictly negative
    case bytes(Data)
    case text(String)
    case array([CBOR])
    case map([CBOR: CBOR])
    case bool(Bool)
    case null

    public static func int(_ v: Int64) -> CBOR { v >= 0 ? .uint(UInt64(v)) : .nint(v) }
    public static func int(_ v: Int) -> CBOR { int(Int64(v)) }
    /// Map with small integer keys.
    public static func intMap(_ pairs: [(Int, CBOR)]) -> CBOR {
        var d: [CBOR: CBOR] = [:]
        for (k, v) in pairs { d[.int(k)] = v }
        return .map(d)
    }

    public var uintValue: UInt64? { if case .uint(let v) = self { return v }; return nil }
    public var intValue: Int64? {
        switch self {
        case .uint(let v): return v <= UInt64(Int64.max) ? Int64(v) : nil
        case .nint(let v): return v
        default: return nil
        }
    }
    public var bytesValue: Data? { if case .bytes(let v) = self { return v }; return nil }
    public var textValue: String? { if case .text(let v) = self { return v }; return nil }
    public var arrayValue: [CBOR]? { if case .array(let v) = self { return v }; return nil }
    public var mapValue: [CBOR: CBOR]? { if case .map(let v) = self { return v }; return nil }
    public var boolValue: Bool? { if case .bool(let v) = self { return v }; return nil }
    public var isNull: Bool { if case .null = self { return true }; return false }

    /// Map lookup by integer key.
    public subscript(key: Int) -> CBOR? {
        if case .map(let m) = self { return m[.int(key)] }
        return nil
    }
}

// MARK: - Encoder (RFC 8949 4.2.1 deterministic)

public enum CBOREncoder {
    public static func encode(_ v: CBOR) -> Data {
        var out = [UInt8]()
        write(v, into: &out)
        return Data(out)
    }

    static func head(_ major: UInt8, _ n: UInt64, into out: inout [UInt8]) {
        let m = major << 5
        if n < 24 { out.append(m | UInt8(n)) }
        else if n <= 0xff { out.append(m | 24); out.append(UInt8(n)) }
        else if n <= 0xffff { out.append(m | 25); out.append(UInt8(n >> 8)); out.append(UInt8(n & 0xff)) }
        else if n <= 0xffff_ffff {
            out.append(m | 26)
            for s in stride(from: 24, through: 0, by: -8) { out.append(UInt8((n >> UInt64(s)) & 0xff)) }
        } else {
            out.append(m | 27)
            for s in stride(from: 56, through: 0, by: -8) { out.append(UInt8((n >> UInt64(s)) & 0xff)) }
        }
    }

    static func write(_ v: CBOR, into out: inout [UInt8]) {
        switch v {
        case .uint(let n): head(0, n, into: &out)
        case .nint(let n): head(1, UInt64(bitPattern: ~n), into: &out)
        case .bytes(let d): head(2, UInt64(d.count), into: &out); out.append(contentsOf: d)
        case .text(let s): let u = Array(s.utf8); head(3, UInt64(u.count), into: &out); out.append(contentsOf: u)
        case .array(let a): head(4, UInt64(a.count), into: &out); for x in a { write(x, into: &out) }
        case .map(let m):
            var items: [([UInt8], [UInt8])] = []
            items.reserveCapacity(m.count)
            for (k, val) in m {
                var kb = [UInt8](); write(k, into: &kb)
                var vb = [UInt8](); write(val, into: &vb)
                items.append((kb, vb))
            }
            items.sort { $0.0.lexicographicallyPrecedes($1.0) }
            head(5, UInt64(m.count), into: &out)
            for (k, val) in items { out.append(contentsOf: k); out.append(contentsOf: val) }
        case .bool(let b): out.append(b ? 0xf5 : 0xf4)
        case .null: out.append(0xf6)
        }
    }
}

// MARK: - Strict canonical decoder

public struct CBORLimits: Sendable {
    public var maxDepth: Int
    public var maxItems: Int
    public var maxBytes: Int
    /// Defaults: object records are <= 4096 bytes. Depth 20 allows a depth-16 expression inside envelope+payload (see ISSUES IOS-002).
    public static let object = CBORLimits(maxDepth: 20, maxItems: 128, maxBytes: 8192)
    public static let container = CBORLimits(maxDepth: 20, maxItems: 1024, maxBytes: 4 * 1024 * 1024)
    public init(maxDepth: Int, maxItems: Int, maxBytes: Int) {
        self.maxDepth = maxDepth; self.maxItems = maxItems; self.maxBytes = maxBytes
    }
}

public enum CBORDecoder {
    /// Decode one complete CBOR item. Rejects non-shortest integers/lengths, indefinite items, floats, tags,
    /// unsorted or duplicate map keys, trailing bytes, invalid UTF-8 and non-NFC text. Never normalises:
    /// finishes with a byte-for-byte re-encode comparison.
    public static func decode(_ data: Data, limits: CBORLimits = .object) throws -> CBOR {
        guard data.count <= limits.maxBytes else { throw RelayError(.limitExceeded, "cbor too large") }
        let b = [UInt8](data)
        var pos = 0
        let v = try read(b, &pos, depth: 0, limits)
        guard pos == b.count else { throw RelayError(.invalidObject, "trailing bytes") }
        guard CBOREncoder.encode(v) == data else { throw RelayError(.invalidCanonicalEncoding, "re-encode mismatch") }
        return v
    }

    private static func read(_ b: [UInt8], _ i: inout Int, depth: Int, _ lim: CBORLimits) throws -> CBOR {
        guard depth <= lim.maxDepth else { throw RelayError(.invalidObject, "nesting too deep") }
        guard i < b.count else { throw RelayError(.invalidObject, "truncated") }
        let ib = b[i]; i += 1
        let major = ib >> 5, ai = ib & 31
        var n: UInt64
        if ai < 24 { n = UInt64(ai) }
        else if ai >= 24 && ai <= 27 {
            let sz = 1 << Int(ai - 24)
            guard i + sz <= b.count else { throw RelayError(.invalidObject, "truncated") }
            n = 0
            for k in 0..<sz { n = (n << 8) | UInt64(b[i + k]) }
            i += sz
            let lo: UInt64 = [24, 256, 65536, 4294967296][Int(ai - 24)]
            if n < lo { throw RelayError(.invalidCanonicalEncoding, "non-shortest") }
        } else { throw RelayError(.invalidCanonicalEncoding, "indefinite or reserved") }

        switch major {
        case 0: return .uint(n)
        case 1:
            guard n <= UInt64(Int64.max) else { throw RelayError(.invalidObject, "int below int64") }
            return .nint(Int64(bitPattern: ~n))
        case 2, 3:
            guard n <= UInt64(b.count - i) else { throw RelayError(.invalidObject, "length exceeds input") }
            let len = Int(n)
            let d = Data(b[i..<(i + len)]); i += len
            if major == 2 { return .bytes(d) }
            guard let s = String(data: d, encoding: .utf8) else { throw RelayError(.invalidObject, "invalid utf-8") }
            // Compare scalars, not Swift String equality (which is canonical-equivalence based).
            if Array(s.unicodeScalars) != Array(s.precomposedStringWithCanonicalMapping.unicodeScalars) {
                throw RelayError(.invalidObject, "text not NFC")
            }
            return .text(s)
        case 4:
            guard n <= UInt64(lim.maxItems) else { throw RelayError(.limitExceeded, "array too long") }
            guard n <= UInt64(b.count - i) else { throw RelayError(.invalidObject, "truncated array") }
            var a = [CBOR](); a.reserveCapacity(Int(n))
            for _ in 0..<Int(n) { a.append(try read(b, &i, depth: depth + 1, lim)) }
            return .array(a)
        case 5:
            guard n <= UInt64(lim.maxItems) else { throw RelayError(.limitExceeded, "map too long") }
            guard n * 2 <= UInt64(b.count - i) else { throw RelayError(.invalidObject, "truncated map") }
            var m = [CBOR: CBOR](); var prev: [UInt8]? = nil
            for _ in 0..<Int(n) {
                let s = i
                let k = try read(b, &i, depth: depth + 1, lim)
                let kb = Array(b[s..<i])
                if m[k] != nil { throw RelayError(.invalidObject, "duplicate map key") }
                if let p = prev, !p.lexicographicallyPrecedes(kb) { throw RelayError(.invalidCanonicalEncoding, "map keys unsorted") }
                prev = kb
                m[k] = try read(b, &i, depth: depth + 1, lim)
            }
            return .map(m)
        case 7:
            if ai == 20 { return .bool(false) }
            if ai == 21 { return .bool(true) }
            if ai == 22 { return .null }
            throw RelayError(.invalidCanonicalEncoding, "forbidden simple/float")
        default:
            throw RelayError(.invalidCanonicalEncoding, "tag not permitted")
        }
    }
}
