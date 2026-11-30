import Foundation

extension CBOR {
    public func req(_ k: Int) throws -> CBOR { guard let v = self[k] else { throw RelayError(.invalidObject, "missing \(k)") }; return v }
    public func reqBytes(_ k: Int) throws -> Data { guard let v = try req(k).bytesValue else { throw RelayError(.invalidObject, "field \(k) type") }; return v }
    public func reqUInt(_ k: Int) throws -> UInt64 { guard let v = try req(k).uintValue else { throw RelayError(.invalidObject, "field \(k) type") }; return v }
}

// MARK: HELLO

public struct HelloPayload: Sendable {
    public var versions: [[UInt64]] = [[1, 0, 0]]
    public var sessionNonce: Data
    public var temporaryID: Data
    public var coarseCapabilities: UInt64
    public var maxFragmentPayload: UInt16
    public var publicKey: COSEKey
    public var role: UInt8 // 0 initiator, 1 responder

    public init(sessionNonce: Data, temporaryID: Data, coarse: UInt64, maxFragmentPayload: UInt16, publicKey: COSEKey, role: UInt8) {
        self.sessionNonce = sessionNonce; self.temporaryID = temporaryID; coarseCapabilities = coarse
        self.maxFragmentPayload = maxFragmentPayload; self.publicKey = publicKey; self.role = role
    }
    public init(payload p: CBOR) throws {
        versions = (try p.req(0)).arrayValue!.map { $0.arrayValue!.map { $0.uintValue! } }
        sessionNonce = try p.reqBytes(1); temporaryID = try p.reqBytes(2); coarseCapabilities = try p.reqUInt(3)
        maxFragmentPayload = UInt16(try p.reqUInt(4)); publicKey = try COSEKey(cbor: try p.req(5)); role = UInt8(try p.reqUInt(6))
    }
    public var cbor: CBOR {
        .intMap([(0, .array(versions.map { .array($0.map { .uint($0) }) })), (1, .bytes(sessionNonce)), (2, .bytes(temporaryID)),
                 (3, .uint(coarseCapabilities)), (4, .uint(UInt64(maxFragmentPayload))), (5, publicKey.cbor), (6, .uint(UInt64(role)))])
    }
    /// Highest common minor for major 1, or nil (UNSUPPORTED_PROTOCOL).
    public static func selectVersion(local: [[UInt64]], remote: [[UInt64]]) -> (major: UInt64, minor: UInt64)? {
        var best: (UInt64, UInt64)? = nil
        for l in local { for r in remote where l[0] == r[0] {
            let lo = max(l[1], r[1]), hi = min(l[2], r[2])
            if lo <= hi, best == nil || (l[0], hi) > (best!.0, best!.1) { best = (l[0], hi) }
        } }
        return best.map { (major: $0.0, minor: $0.1) }
    }
}

// MARK: AUTH

public struct AuthChallengePayload: Sendable {
    public var challenge: Data, helloTranscriptHash: Data, workspaceID: Data, credentialID: Data
    public init(challenge: Data, helloTranscriptHash: Data, workspaceID: Data, credentialID: Data) {
        self.challenge = challenge; self.helloTranscriptHash = helloTranscriptHash; self.workspaceID = workspaceID; self.credentialID = credentialID
    }
    public init(payload p: CBOR) throws {
        challenge = try p.reqBytes(0); helloTranscriptHash = try p.reqBytes(1); workspaceID = try p.reqBytes(2); credentialID = try p.reqBytes(3)
    }
    public var cbor: CBOR { .intMap([(0, .bytes(challenge)), (1, .bytes(helloTranscriptHash)), (2, .bytes(workspaceID)), (3, .bytes(credentialID))]) }
}

public struct AuthResponsePayload: Sendable {
    public var challengeObjectID: Data, authSignature: Data, membershipCredential: Data, policyEpoch: UInt64
    public init(challengeObjectID: Data, authSignature: Data, membershipCredential: Data, policyEpoch: UInt64) {
        self.challengeObjectID = challengeObjectID; self.authSignature = authSignature
        self.membershipCredential = membershipCredential; self.policyEpoch = policyEpoch
    }
    public init(payload p: CBOR) throws {
        challengeObjectID = try p.reqBytes(0); authSignature = try p.reqBytes(1); membershipCredential = try p.reqBytes(2); policyEpoch = try p.reqUInt(3)
    }
    public var cbor: CBOR { .intMap([(0, .bytes(challengeObjectID)), (1, .bytes(authSignature)), (2, .bytes(membershipCredential)), (3, .uint(policyEpoch))]) }
}

/// Handshake derivations (PROTOCOL_CONSTANTS sections 11-12).
public enum Handshake {
    /// SHA-256(canonical(initiator HELLO object) || canonical(responder HELLO object) || 0x01 || 0x00)
    public static func transcriptHash(initiatorHello: Data, responderHello: Data) -> Data {
        Hash.sha256(initiatorHello, responderHello, Data([0x01, 0x00]))
    }
    /// Digest that is signed (once-hashed; the signature API must not hash again).
    public static func authDigest(initiatorNonce: Data, responderNonce: Data, challenge: Data, transcriptHash: Data,
                                  workspaceID: Data, challengeObjectID: Data) -> Data {
        Hash.sha256(Data("RELAY-AUTH-1".utf8), initiatorNonce, responderNonce, challenge, transcriptHash, workspaceID, challengeObjectID)
    }
    public static func sessionID(initiatorNonce: Data, responderNonce: Data) -> UInt32 {
        let h = Hash.sha256(initiatorNonce, responderNonce)
        return h.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }
    public static func sessionIDBytes(_ id: UInt32) -> Data { Data([UInt8(id >> 24), UInt8((id >> 16) & 0xff), UInt8((id >> 8) & 0xff), UInt8(id & 0xff)]) }
    /// first16(SHA-256(object_id || sender_device_id || session_id_be))
    public static func transferID(objectID: Data, senderDeviceID: Data, sessionID: UInt32) -> Data {
        Hash.sha256(objectID, senderDeviceID, sessionIDBytes(sessionID)).prefix(16).rebased
    }
}

/// Discovery privacy (spec/04 section 2). temporary_id = first16(HMAC(secret, boot_nonce || window_be)).
public enum Discovery {
    public static func temporaryID(secret: Data, bootNonce: Data, monotonicSeconds: UInt64) -> Data {
        var w = Data(); var win = (monotonicSeconds / 900).bigEndian
        withUnsafeBytes(of: &win) { w.append(contentsOf: $0) }
        return Hash.hmacSHA256(key: secret, message: bootNonce + w).prefix(16).rebased
    }
    public struct AdvertHint: Equatable, Sendable { public let major: UInt8; public let temporaryIDPrefix: Data; public let capabilityLow16: UInt16 }
    /// Parse the 13-byte service-data hint `marker[2] major[1] temp_id_prefix[8] capability_low16[2]`. Hint only.
    public static func parseHint(_ d: Data) -> AdvertHint? {
        guard d.count == 13, d.prefix(2) == RelayConstants.discoveryMarker else { return nil }
        let b = [UInt8](d)
        return AdvertHint(major: b[2], temporaryIDPrefix: Data(b[3..<11]), capabilityLow16: (UInt16(b[11]) << 8) | UInt16(b[12]))
    }
}

/// Default retry policy (spec/02 section 7).
public enum RetryPolicy {
    public static func delayMs(attempt: UInt8, objectID: Data, peerID: Data) -> UInt64 {
        let base = min(300, 1 << min(Int(attempt), 8)) // seconds
        let h = Hash.sha256(objectID, peerID, Data([attempt]))
        let jitter = ((UInt64(h[0]) << 8) | UInt64(h[1])) % 1000
        return UInt64(base) * 1000 + jitter
    }
}

// MARK: Control payloads

public struct InventoryEntry: Equatable, Sendable {
    public var id: Data, type: UInt16, size: UInt32, priority: UInt8, expires: Epoch?
    public init(id: Data, type: UInt16, size: UInt32, priority: UInt8, expires: Epoch?) { self.id = id; self.type = type; self.size = size; self.priority = priority; self.expires = expires }
}
public struct InventoryPayload: Sendable {
    public var page: UInt32, final: Bool, entries: [InventoryEntry]
    public init(page: UInt32, final: Bool, entries: [InventoryEntry]) { self.page = page; self.final = final; self.entries = entries.sorted { $0.id.lexicographicallyPrecedes($1.id) } }
    public init(payload p: CBOR) throws {
        page = UInt32(try p.reqUInt(0)); final = try p.req(1).boolValue!
        entries = try (try p.req(2)).arrayValue!.map { e in
            let a = e.arrayValue!
            return InventoryEntry(id: a[0].bytesValue!, type: UInt16(a[1].uintValue!), size: UInt32(a[2].uintValue!), priority: UInt8(a[3].uintValue!),
                                  expires: a[4].isNull ? nil : try Epoch(cbor: a[4]))
        }
    }
    public var cbor: CBOR {
        .intMap([(0, .uint(UInt64(page))), (1, .bool(final)),
                 (2, .array(entries.map { .array([.bytes($0.id), .uint(UInt64($0.type)), .uint(UInt64($0.size)), .uint(UInt64($0.priority)), $0.expires?.cbor ?? .null]) }))])
    }
}
public struct ObjectRequestPayload: Sendable {
    public var ids: [Data]; public var resume: [(Data, UInt32)]
    public init(ids: [Data], resume: [(Data, UInt32)] = []) {
        self.ids = ids.sorted { $0.lexicographicallyPrecedes($1) }
        self.resume = resume.filter { r in ids.contains(r.0) }.sorted { $0.0.lexicographicallyPrecedes($1.0) }
    }
    public init(payload p: CBOR) throws {
        ids = try p.req(0).arrayValue!.map { $0.bytesValue! }
        resume = try p.req(1).arrayValue!.map { ($0.arrayValue![0].bytesValue!, UInt32($0.arrayValue![1].uintValue!)) }
        // resume entries only for requested ids; at most 16 ids per request (spec section 7 limit).
        guard ids.count <= RelayConstants.maxRequestIDsPerRequest else { throw RelayError(.limitExceeded, "OBJECT_REQUEST ids > 16") }
        guard resume.allSatisfy({ r in ids.contains(r.0) }) else { throw RelayError(.invalidObject, "resume for unrequested id") }
    }
    public var cbor: CBOR {
        .intMap([(0, .array(ids.map { .bytes($0) })), (1, .array(resume.map { .array([.bytes($0.0), .uint(UInt64($0.1))]) }))])
    }
}
public struct AckPayload: Sendable {
    public var objectID: Data, status: AckStatus, relay: Bool, storedEpoch: Epoch, destinationID: Data?
    public init(objectID: Data, status: AckStatus, relay: Bool, storedEpoch: Epoch, destinationID: Data? = nil) {
        self.objectID = objectID; self.status = status; self.relay = relay; self.storedEpoch = storedEpoch; self.destinationID = destinationID
    }
    public init(payload p: CBOR) throws {
        objectID = try p.reqBytes(0); status = AckStatus(rawValue: UInt8(try p.reqUInt(1)))!; relay = try p.req(2).boolValue!
        storedEpoch = try Epoch(cbor: try p.req(3)); destinationID = try p.req(4).bytesValue
    }
    public var cbor: CBOR { .intMap([(0, .bytes(objectID)), (1, .uint(UInt64(status.rawValue))), (2, .bool(relay)), (3, storedEpoch.cbor), (4, destinationID.map { .bytes($0) } ?? .null)]) }
}
public struct ErrorPayload: Sendable {
    public var code: UInt16, offendingID: Data?, retryable: Bool, detail: UInt16
    public init(code: RelayErrorCode, offendingID: Data? = nil, retryable: Bool = false, detail: UInt16 = 0) {
        self.code = code.rawValue; self.offendingID = offendingID; self.retryable = retryable; self.detail = detail
    }
    public init(payload p: CBOR) throws {
        code = UInt16(try p.reqUInt(0)); offendingID = try p.req(1).bytesValue; retryable = try p.req(2).boolValue!; detail = UInt16(try p.reqUInt(3))
    }
    public var cbor: CBOR { .intMap([(0, .uint(UInt64(code))), (1, offendingID.map { .bytes($0) } ?? .null), (2, .bool(retryable)), (3, .uint(UInt64(detail)))]) }
}
public struct SessionClosePayload: Sendable {
    public var reason: UInt16, lastReceivedSequence: UInt64
    public init(reason: UInt16, lastReceivedSequence: UInt64) { self.reason = reason; self.lastReceivedSequence = lastReceivedSequence }
    public init(payload p: CBOR) throws { reason = UInt16(try p.reqUInt(0)); lastReceivedSequence = try p.reqUInt(1) }
    public var cbor: CBOR { .intMap([(0, .uint(UInt64(reason))), (1, .uint(lastReceivedSequence))]) }
}
public struct MessagePayload: Sendable {
    public var body: String, replyTo: Data?
    public init(body: String, replyTo: Data? = nil) { self.body = body; self.replyTo = replyTo }
    public init(payload p: CBOR) throws { body = try p.req(1).textValue!; replyTo = p[2]?.bytesValue }
    public var cbor: CBOR { .intMap([(0, .uint(0)), (1, .text(body)), (2, replyTo.map { .bytes($0) } ?? .null)]) }
}

public struct WorkspaceUpdatePayload: Sendable {
    public var updateType: WorkspaceUpdateType, policyEpoch: UInt64, subjectID: Data, roles: UInt32
    public var validFrom: Epoch, validUntil: Epoch?, replacementKey: COSEKey?, reason: UInt16
    public init(type: WorkspaceUpdateType, policyEpoch: UInt64, subjectID: Data, roles: UInt32, validFrom: Epoch, validUntil: Epoch?,
                replacementKey: COSEKey? = nil, reason: UInt16 = 0) {
        updateType = type; self.policyEpoch = policyEpoch; self.subjectID = subjectID; self.roles = roles
        self.validFrom = validFrom; self.validUntil = validUntil; self.replacementKey = replacementKey; self.reason = reason
    }
    public init(payload p: CBOR) throws {
        guard let t = WorkspaceUpdateType(rawValue: UInt8(try p.reqUInt(0))) else { throw RelayError(.invalidObject, "update_type") }
        updateType = t; policyEpoch = try p.reqUInt(1); subjectID = try p.reqBytes(2); roles = UInt32(try p.reqUInt(3))
        validFrom = try Epoch(cbor: try p.req(4)); validUntil = p[5]?.isNull == false ? try Epoch(cbor: p[5]!) : nil
        replacementKey = p[6]?.isNull == false ? try COSEKey(cbor: p[6]!) : nil; reason = UInt16(try p.reqUInt(7))
    }
    public var cbor: CBOR {
        .intMap([(0, .uint(UInt64(updateType.rawValue))), (1, .uint(policyEpoch)), (2, .bytes(subjectID)), (3, .uint(UInt64(roles))),
                 (4, validFrom.cbor), (5, validUntil?.cbor ?? .null), (6, replacementKey?.cbor ?? .null), (7, .uint(UInt64(reason)))])
    }
}

/// Typed evidence value (PROTOCOL_CONSTANTS section 7).
public enum TypedValue: Equatable, Hashable, Sendable {
    case bool(Bool), int(Int64), fixed(coefficient: Int64, exponent: Int8), text(String), bytes(Data)
    public init(cbor v: CBOR) throws {
        guard let a = v.arrayValue, a.count == 2, let t = a[0].uintValue else { throw RelayError(.invalidObject, "typed value") }
        switch t {
        case 0: self = .bool(a[1].boolValue!)
        case 1: self = .int(a[1].intValue!)
        case 2: let f = a[1].arrayValue!; self = .fixed(coefficient: f[0].intValue!, exponent: Int8(f[1].intValue!))
        case 3: self = .text(a[1].textValue!)
        case 4: self = .bytes(a[1].bytesValue!)
        default: throw RelayError(.invalidObject, "typed value tag")
        }
    }
    public var cbor: CBOR {
        switch self {
        case .bool(let b): return .array([.uint(0), .bool(b)])
        case .int(let i): return .array([.uint(1), .int(i)])
        case .fixed(let c, let e): return .array([.uint(2), .array([.int(c), .int(Int64(e))])])
        case .text(let s): return .array([.uint(3), .text(s)])
        case .bytes(let b): return .array([.uint(4), .bytes(b)])
        }
    }
    /// Type tag used by comparison rules.
    public var tag: Int { switch self { case .bool: return 0; case .int: return 1; case .fixed: return 2; case .text: return 3; case .bytes: return 4 } }
    /// Canonical fixed-point constructor (zero => exponent 0; strip trailing zeros up to exponent 9 cap rules).
    public static func fixedCanonical(_ coefficient: Int64, _ exponent: Int8) -> TypedValue {
        if coefficient == 0 { return .fixed(coefficient: 0, exponent: 0) }
        var c = coefficient, e = Int(exponent)
        while c % 10 == 0 && e < 9 { c /= 10; e += 1 }
        return .fixed(coefficient: c, exponent: Int8(e))
    }
}
