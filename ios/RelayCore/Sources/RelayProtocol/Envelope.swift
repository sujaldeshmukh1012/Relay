import Foundation

public struct Epoch: Equatable, Hashable, Sendable {
    public var kind: UInt8
    public var value: UInt64
    public var uncertainty: UInt32
    public init(kind: EpochKind, value: UInt64, uncertainty: UInt32 = 0) { self.kind = kind.rawValue; self.value = value; self.uncertainty = uncertainty }
    public init(rawKind: UInt8, value: UInt64, uncertainty: UInt32) { kind = rawKind; self.value = value; self.uncertainty = uncertainty }
    public init(cbor v: CBOR) throws {
        guard let m = v.mapValue, m.count == 3, let k = v[0]?.uintValue, k <= 2, let val = v[1]?.uintValue,
              let u = v[2]?.uintValue, u <= UInt64(UInt32.max)
        else { throw RelayError(.invalidObject, "epoch") }
        kind = UInt8(k); value = val; uncertainty = UInt32(u)
    }
    public var cbor: CBOR { .intMap([(0, .uint(UInt64(kind))), (1, .uint(value)), (2, .uint(UInt64(uncertainty)))]) }
}

public struct Envelope: Equatable, Sendable {
    public var messageType: UInt16
    public var workspaceID: Data
    public var originDeviceID: Data
    public var sequence: UInt64
    public var payload: CBOR
    public var audience: [Data]?
    public var notBefore: Epoch?
    public var expires: Epoch?

    public init(type: MessageType, workspaceID: Data, origin: Data, sequence: UInt64, payload: CBOR,
                audience: [Data]? = nil, notBefore: Epoch? = nil, expires: Epoch? = nil) {
        self.messageType = type.rawValue; self.workspaceID = workspaceID; self.originDeviceID = origin
        self.sequence = sequence; self.payload = payload; self.audience = audience.map { $0.sorted { $0.lexicographicallyPrecedes($1) } }
        self.notBefore = notBefore; self.expires = expires
    }
    init(rawType: UInt16, workspaceID: Data, origin: Data, sequence: UInt64, payload: CBOR, audience: [Data]?, notBefore: Epoch?, expires: Epoch?) {
        messageType = rawType; self.workspaceID = workspaceID; originDeviceID = origin; self.sequence = sequence
        self.payload = payload; self.audience = audience; self.notBefore = notBefore; self.expires = expires
    }

    public var type: MessageType? { MessageType(rawValue: messageType) }

    public var cbor: CBOR {
        var p: [(Int, CBOR)] = [
            (0, .array([.uint(1), .uint(0)])), (1, .uint(UInt64(messageType))), (2, .bytes(workspaceID)),
            (3, .bytes(originDeviceID)), (4, .uint(sequence)), (5, .uint(1)), (6, payload), (10, .uint(0)),
        ]
        if let a = audience {
            p.append((7, a.count == 1 ? .bytes(a[0]) : .array(a.map { .bytes($0) })))
        }
        if let nb = notBefore { p.append((8, nb.cbor)) }
        if let e = expires { p.append((9, e.cbor)) }
        return .intMap(p)
    }
    public var canonicalBytes: Data { CBOREncoder.encode(cbor) }
    public var objectID: Data { Hash.sha256(canonicalBytes) }

    /// Parse the immutable object map. Applies envelope schema (PROTOCOL_CONSTANTS section 5).
    public static func parse(_ v: CBOR) throws -> Envelope {
        guard let m = v.mapValue else { throw RelayError(.invalidObject, "envelope not a map") }
        for k in m.keys {
            guard let ku = k.uintValue else { throw RelayError(.invalidObject, "envelope key type") }
            if ku > 10 && ku < 128 { throw RelayError(.unsupportedSchema, "unknown envelope key \(ku)") }
            if ku >= 256 { throw RelayError(.invalidObject, "envelope key out of registry") }
        }
        // Optional keys 128..255 are discarded on reconstruction.
        guard let proto = v[0]?.arrayValue, proto == [.uint(1), .uint(0)] else {
            throw RelayError(.unsupportedProtocol, "protocol must be [1,0]")
        }
        guard let mt = v[1]?.uintValue, mt <= 0xffff else { throw RelayError(.invalidObject, "message_type") }
        guard let ws = v[2]?.bytesValue, ws.count == 32 else { throw RelayError(.invalidObject, "workspace_id") }
        guard let origin = v[3]?.bytesValue, origin.count == 32 else { throw RelayError(.invalidObject, "origin_device_id") }
        guard let seq = v[4]?.uintValue else { throw RelayError(.invalidObject, "sequence") }
        guard let sv = v[5]?.uintValue, sv == 1 else { throw RelayError(.unsupportedSchema, "schema_version") }
        guard let payload = v[6], payload.mapValue != nil else { throw RelayError(.invalidObject, "payload") }
        guard let ef = v[10]?.uintValue, ef == 0 else { throw RelayError(.unsupportedSchema, "extension_flags") }
        var aud: [Data]? = nil
        if let a = v[7] {
            if let one = a.bytesValue, one.count == 32 { aud = [one] }
            else if let arr = a.arrayValue, (1...16).contains(arr.count) {
                var list = [Data]()
                for e in arr { guard let b = e.bytesValue, b.count == 32 else { throw RelayError(.invalidObject, "audience") }; list.append(b) }
                for i in 1..<max(list.count, 1) where !list[i - 1].lexicographicallyPrecedes(list[i]) {
                    throw RelayError(.invalidObject, "audience not sorted unique")
                }
                aud = list
            } else { throw RelayError(.invalidObject, "audience") }
        }
        let nb = try v[8].map { try Epoch(cbor: $0) }
        let ex = try v[9].map { try Epoch(cbor: $0) }
        return Envelope(rawType: UInt16(mt), workspaceID: ws, origin: origin, sequence: seq, payload: payload,
                        audience: aud, notBefore: nb, expires: ex)
    }
}

/// A fully validated (canonical, bound, signature-verified, schema-checked) signed object.
/// Instances only come from `create` (local signing) or `parse` (verification), so holding one proves validation.
public struct SignedObject: Equatable, Sendable {
    public let envelope: Envelope
    public let objectBytes: Data
    public let objectID: Data
    public let cose: COSESign1
    /// Outer transfer record `{0:object_id,1:bstr(cose_sign1)}`.
    public let transferRecord: Data

    public var messageType: UInt16 { envelope.messageType }
    public var type: MessageType? { envelope.type }
    public var payload: CBOR { envelope.payload }
    public var origin: Data { envelope.originDeviceID }

    public static func == (a: SignedObject, b: SignedObject) -> Bool { a.objectID == b.objectID }

    public static func record(objectID: Data, cose: Data) -> Data {
        CBOREncoder.encode(.intMap([(0, .bytes(objectID)), (1, .bytes(cose))]))
    }

    public static func create(_ env: Envelope, identity: DeviceIdentity) throws -> SignedObject {
        guard env.originDeviceID == identity.deviceID else { throw RelayError(.invalidObject, "origin != signer") }
        try PayloadSchema.validate(type: env.messageType, payload: env.payload)
        let bytes = env.canonicalBytes
        let cose = try COSE.sign(payload: bytes, identity: identity)
        let id = Hash.sha256(bytes)
        let rec = record(objectID: id, cose: cose.encoded)
        let limit = (env.type?.isSessionControl ?? false) ? RelayConstants.maxControlRecord : RelayConstants.maxDurableRecord
        guard rec.count <= limit else { throw RelayError(rec.count > RelayConstants.maxDurableRecord ? .objectTooLarge : .limitExceeded, "record \(rec.count) bytes") }
        return SignedObject(envelope: env, objectBytes: bytes, objectID: id, cose: cose, transferRecord: rec)
    }

    /// Validation order (spec/03 section 2, IMPLEMENTATION_GUIDE section 3): bounds; CBOR syntax; deterministic
    /// encoding; protected header; key/device-ID binding; envelope/payload schema; object-ID recomputation;
    /// low-S signature. Time/trust/authorisation are applied by the caller (`ObjectPolicy`).
    public static func parse(transferRecord: Data, keyResolver: (Data) -> COSEKey?) throws -> SignedObject {
        guard transferRecord.count <= RelayConstants.maxDurableRecord else { throw RelayError(.objectTooLarge, "\(transferRecord.count) bytes") }
        let outer = try CBORDecoder.decode(transferRecord)
        guard let om = outer.mapValue, om.count == 2, let claimedID = outer[0]?.bytesValue, claimedID.count == 32,
              let coseBytes = outer[1]?.bytesValue
        else { throw RelayError(.invalidObject, "transfer record shape") }
        let cose = try COSE.parse(coseBytes)
        let objVal = try CBORDecoder.decode(cose.payload)
        let env = try Envelope.parse(objVal)
        // Optional keys 128..255 are discarded in `env`; signed original bytes stay authoritative.
        guard cose.kid == env.originDeviceID else { throw RelayError(.invalidObject, "kid != origin_device_id") }
        guard let t = MessageType(rawValue: env.messageType) else { throw RelayError(.unsupportedSchema, "message type \(env.messageType)") }
        if t.isSessionControl && transferRecord.count > RelayConstants.maxControlRecord {
            throw RelayError(.limitExceeded, "control record > 3072")
        }
        // Key lookup. HELLO carries its own key (self-signed).
        let key: COSEKey
        if t == .hello {
            guard let kv = env.payload[5] else { throw RelayError(.invalidObject, "HELLO missing key") }
            key = try COSEKey(cbor: kv)
            guard key.deviceID == env.originDeviceID else { throw RelayError(.invalidObject, "HELLO key/device-ID mismatch") }
        } else {
            guard let k = keyResolver(env.originDeviceID) else { throw RelayError(.unauthorizedSource, "unknown signer key") }
            key = k
        }
        try PayloadSchema.validate(type: env.messageType, payload: env.payload)
        let computed = Hash.sha256(cose.payload)
        guard computed == claimedID else { throw RelayError(.invalidObject, "object id mismatch") }
        try COSE.verify(cose, key: key)
        return SignedObject(envelope: env, objectBytes: cose.payload, objectID: computed, cose: cose, transferRecord: transferRecord)
    }
}

/// Time context for envelope validity checks. MIP-1 devices without trusted wall time only compare WORKSPACE_EPOCH.
public struct TimeContext: Sendable {
    public var workspaceEpoch: UInt64?
    public var trustedUnixMs: UInt64?
    public init(workspaceEpoch: UInt64? = nil, trustedUnixMs: UInt64? = nil) { self.workspaceEpoch = workspaceEpoch; self.trustedUnixMs = trustedUnixMs }

    public enum Validity: Equatable, Sendable { case valid, expired, notYetValid, inactiveUnknownTime }

    public func validity(of env: Envelope) -> Validity {
        func cmp(_ e: Epoch) -> Int? {
            switch EpochKind(rawValue: e.kind) {
            case .workspaceEpoch: guard let w = workspaceEpoch else { return nil }; return w < e.value ? -1 : (w == e.value ? 0 : 1)
            case .unixMs: guard let u = trustedUnixMs else { return nil }; return u < e.value ? -1 : (u == e.value ? 0 : 1)
            default: return nil
            }
        }
        if let nb = env.notBefore { guard let c = cmp(nb) else { return .inactiveUnknownTime }; if c < 0 { return .notYetValid } }
        if let ex = env.expires { guard let c = cmp(ex) else { return .inactiveUnknownTime }; if c > 0 { return .expired } }
        return .valid
    }
}
