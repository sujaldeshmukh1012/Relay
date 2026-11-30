import Foundation
import CryptoKit

public enum Hash {
    public static func sha256(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
    public static func sha256(_ parts: Data...) -> Data {
        var h = SHA256(); for p in parts { h.update(data: p) }; return Data(h.finalize())
    }
    public static func hmacSHA256(key: Data, message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }
}

/// 256-bit big-endian helpers for ECDSA low-S handling.
public enum P256Order {
    /// n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    public static let n = Data(hex: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")!
    /// floor(n/2)
    public static let halfN = Data(hex: "7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8")!

    static func cmp(_ a: Data, _ b: Data) -> Int {
        for (x, y) in zip(a, b) { if x != y { return x < y ? -1 : 1 } }
        return 0
    }
    public static func isZero(_ a: Data) -> Bool { a.allSatisfy { $0 == 0 } }
    public static func inRange(_ a: Data) -> Bool { a.count == 32 && !isZero(a) && cmp(a, n) < 0 }
    public static func isLowS(_ s: Data) -> Bool { cmp(s, halfN) <= 0 }
    /// n - s for 0 < s < n.
    public static func negate(_ s: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        let nb = [UInt8](n), sb = [UInt8](s)
        for i in stride(from: 31, through: 0, by: -1) {
            var d = Int(nb[i]) - Int(sb[i]) - borrow
            if d < 0 { d += 256; borrow = 1 } else { borrow = 0 }
            out[i] = UInt8(d)
        }
        return Data(out)
    }
}

/// Public P-256 key in the RELAY COSE_Key profile `{1:2,-1:1,-2:x,-3:y}`.
public struct COSEKey: Equatable, Sendable {
    public let x: Data
    public let y: Data
    public let publicKey: P256.Signing.PublicKey

    public static func == (a: COSEKey, b: COSEKey) -> Bool { a.x == b.x && a.y == b.y }

    /// Validates coordinates are 32 bytes and the point lies on P-256 (CryptoKit rejects off-curve/infinity).
    public init(x: Data, y: Data) throws {
        guard x.count == 32, y.count == 32 else { throw RelayError(.invalidSignature, "coordinate length") }
        var raw = Data([0x04]); raw.append(x); raw.append(y)
        do { publicKey = try P256.Signing.PublicKey(x963Representation: raw) }
        catch { throw RelayError(.invalidSignature, "public key not on P-256") }
        self.x = x; self.y = y
    }

    public init(publicKey pk: P256.Signing.PublicKey) {
        let raw = pk.x963Representation // 0x04 || x || y
        self.x = Data(raw[1..<33]); self.y = Data(raw[33..<65]); self.publicKey = pk
    }

    public init(cbor v: CBOR) throws {
        guard let m = v.mapValue, m.count == 4, v[1] == .uint(2), v[-1] == .uint(1),
              let x = v[-2]?.bytesValue, let y = v[-3]?.bytesValue
        else { throw RelayError(.invalidObject, "malformed COSE_Key") }
        try self.init(x: x, y: y)
    }

    public init(encoded: Data) throws { try self.init(cbor: try CBORDecoder.decode(encoded)) }

    public var cbor: CBOR { .intMap([(1, .uint(2)), (-1, .uint(1)), (-2, .bytes(x)), (-3, .bytes(y))]) }
    public var encoded: Data { CBOREncoder.encode(cbor) }
    public var deviceID: Data { Hash.sha256(encoded) }
}

/// A device's signing identity. Software P-256 key; persisted by an IdentityStore (Keychain or file).
public struct DeviceIdentity: Sendable {
    public let privateKey: P256.Signing.PrivateKey
    public let coseKey: COSEKey
    public var deviceID: Data { coseKey.deviceID }

    public init(privateKey: P256.Signing.PrivateKey) {
        self.privateKey = privateKey
        self.coseKey = COSEKey(publicKey: privateKey.publicKey)
    }
    public static func generate() -> DeviceIdentity { DeviceIdentity(privateKey: P256.Signing.PrivateKey()) }

    /// ECDSA over an already-computed SHA-256 digest (no second hash). Returns raw r||s, low-S normalised.
    public func signDigest(_ digest: Data) throws -> Data {
        guard digest.count == 32 else { throw RelayError(.invalidSignature, "digest length") }
        let d = try PrehashedDigest(digest)
        let sig = try privateKey.signature(for: d)
        return Self.normalizeLowS(sig.rawRepresentation)
    }

    public static func normalizeLowS(_ raw: Data) -> Data {
        let r = raw.prefix(32), s = Data(raw.suffix(32))
        if P256Order.isLowS(s) { return Data(raw) }
        var out = Data(r); out.append(P256Order.negate(s)); return out
    }
}

public enum ES256 {
    /// Verify a raw r||s signature over an already-computed digest. Rejects zero/out-of-range r/s and high-S.
    public static func verifyDigest(_ digest: Data, signature: Data, key: COSEKey) throws {
        guard signature.count == 64, digest.count == 32 else { throw RelayError(.invalidSignature, "length") }
        let r = signature.prefix(32), s = Data(signature.suffix(32))
        guard P256Order.inRange(Data(r)), P256Order.inRange(s) else { throw RelayError(.invalidSignature, "r/s out of range") }
        guard P256Order.isLowS(s) else { throw RelayError(.invalidSignature, "high-S") }
        guard let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
              let d = try? PrehashedDigest(digest),
              key.publicKey.isValidSignature(sig, for: d)
        else { throw RelayError(.invalidSignature, "verification failed") }
    }
}

/// A caller-supplied 32-byte SHA-256 digest, so CryptoKit signs/verifies the digest as-is (prehashed API, no second hash).
struct PrehashedDigest: Digest {
    static var byteCount: Int { 32 }
    let bytes: [UInt8]
    init(_ data: Data) throws {
        guard data.count == 32 else { throw RelayError(.invalidSignature, "digest length") }
        bytes = [UInt8](data)
    }
    func makeIterator() -> IndexingIterator<[UInt8]> { bytes.makeIterator() }
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try bytes.withUnsafeBytes(body) }
    var description: String { "RawDigest32(\(Data(bytes).hex))" }
}
