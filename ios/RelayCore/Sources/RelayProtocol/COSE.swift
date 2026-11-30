import Foundation

public struct COSESign1: Equatable, Sendable {
    public let protected: Data   // canonical CBOR bytes of {1:-7,3:"application/relay+cbor",4:device_id}
    public let payload: Data     // canonical immutable object bytes
    public let signature: Data   // raw r||s, 64 bytes
    public let kid: Data

    public init(protected: Data, payload: Data, signature: Data, kid: Data) {
        self.protected = protected; self.payload = payload; self.signature = signature; self.kid = kid
    }

    /// Untagged COSE_Sign1 array bytes (MIP-1 transmitters omit tag 18).
    public var encoded: Data {
        CBOREncoder.encode(.array([.bytes(protected), .map([:]), .bytes(payload), .bytes(signature)]))
    }
}

public enum COSE {
    public static let contentType = "application/relay+cbor"

    public static func protectedHeader(deviceID: Data) -> Data {
        CBOREncoder.encode(.intMap([(1, .int(-7)), (3, .text(contentType)), (4, .bytes(deviceID))]))
    }

    /// Canonical `['Signature1', protected, h'', payload]`.
    public static func sigStructure(protected: Data, payload: Data) -> Data {
        CBOREncoder.encode(.array([.text("Signature1"), .bytes(protected), .bytes(Data()), .bytes(payload)]))
    }

    public static func sign(payload: Data, identity: DeviceIdentity) throws -> COSESign1 {
        let prot = protectedHeader(deviceID: identity.deviceID)
        let digest = Hash.sha256(sigStructure(protected: prot, payload: payload))
        let sig = try identity.signDigest(digest)
        return COSESign1(protected: prot, payload: payload, signature: sig, kid: identity.deviceID)
    }

    /// Parse and structurally validate (no signature check). Accepts optional CBOR tag 18.
    public static func parse(_ bytes: Data) throws -> COSESign1 {
        var b = bytes
        if b.first == 0xd2 { b = Data(b.dropFirst()) }
        let v = try CBORDecoder.decode(b)
        guard let a = v.arrayValue, a.count == 4,
              let prot = a[0].bytesValue, let unprot = a[1].mapValue, let payload = a[2].bytesValue,
              let sig = a[3].bytesValue
        else { throw RelayError(.invalidObject, "COSE_Sign1 shape") }
        guard unprot.isEmpty else { throw RelayError(.invalidObject, "unprotected header must be empty") }
        guard sig.count == 64 else { throw RelayError(.invalidObject, "signature length") }
        let ph = try CBORDecoder.decode(prot)
        guard let pm = ph.mapValue, pm.count == 3, ph[1] == .int(-7), ph[3] == .text(contentType),
              let kid = ph[4]?.bytesValue, kid.count == 32
        else { throw RelayError(.invalidObject, "protected header fields") }
        return COSESign1(protected: prot, payload: payload, signature: sig, kid: kid)
    }

    public static func verify(_ s: COSESign1, key: COSEKey) throws {
        guard key.deviceID == s.kid else { throw RelayError(.invalidSignature, "key does not bind to kid") }
        let digest = Hash.sha256(sigStructure(protected: s.protected, payload: s.payload))
        try ES256.verifyDigest(digest, signature: s.signature, key: key)
    }
}
