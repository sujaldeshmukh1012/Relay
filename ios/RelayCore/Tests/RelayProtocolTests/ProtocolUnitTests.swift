import XCTest
@testable import RelayProtocol

/// Category: unit.
final class CBORUnitTests: XCTestCase {
    func hex(_ s: String) -> Data { Data(hex: s)! }

    func testShortestIntegerEncodings() {
        let cases: [(UInt64, String)] = [(0, "00"), (23, "17"), (24, "1818"), (255, "18ff"), (256, "190100"), (65535, "19ffff"), (65536, "1a00010000"),
                                         (4294967295, "1affffffff"), (4294967296, "1b0000000100000000"), (UInt64.max, "1bffffffffffffffff")]
        for (v, h) in cases { XCTAssertEqual(CBOREncoder.encode(.uint(v)).hex, h) }
        XCTAssertEqual(CBOREncoder.encode(.int(-1)).hex, "20")
        XCTAssertEqual(CBOREncoder.encode(.int(-24)).hex, "37")
        XCTAssertEqual(CBOREncoder.encode(.int(-25)).hex, "3818")
        XCTAssertEqual(CBOREncoder.encode(.int(Int64.min)).hex, "3b7fffffffffffffff")
    }
    func testMapKeysSortedBytewiseNotLengthFirst() {
        // key 24 encodes as 1818, key -1 as 20: bytewise order puts 0x18.. before 0x20 (length-first would put -1 first).
        let m = CBOR.intMap([(-1, .uint(0)), (24, .uint(1)), (0, .uint(2))])
        XCTAssertEqual(CBOREncoder.encode(m).hex, "a3" + "00" + "02" + "1818" + "01" + "20" + "00")
    }
    func testRejectsEveryNonCanonicalForm() {
        let bad: [(String, RelayErrorCode)] = [
            ("1817", .invalidCanonicalEncoding), ("1900ff", .invalidCanonicalEncoding), ("9f01ff", .invalidCanonicalEncoding),
            ("bf0001ff", .invalidCanonicalEncoding), ("5f4161ff", .invalidCanonicalEncoding), ("7f6161ff", .invalidCanonicalEncoding),
            ("fb3ff0000000000000", .invalidCanonicalEncoding), ("f93c00", .invalidCanonicalEncoding), ("f7", .invalidCanonicalEncoding),
            ("c074323031332d30332d32315432303a30343a30305a", .invalidCanonicalEncoding),   // tag
            ("a200010002", .invalidObject),                          // duplicate keys
            ("a2020001 00".replacingOccurrences(of: " ", with: ""), .invalidCanonicalEncoding), // unsorted keys
            ("6365cc81", .invalidObject),                            // non-NFC
            ("62c328", .invalidObject),                              // invalid UTF-8
            ("00 00".replacingOccurrences(of: " ", with: ""), .invalidObject), // trailing bytes
            ("1a0001", .invalidObject), ("8301", .invalidObject),   // truncated
        ]
        for (h, code) in bad {
            XCTAssertThrowsError(try CBORDecoder.decode(hex(h)), h) { XCTAssertEqual(($0 as? RelayError)?.code, code, h) }
        }
    }
    func testNFCComparisonUsesScalarsNotSwiftStringEquality() throws {
        // Swift treats "e\u{301}" == "\u{e9}"; the decoder must still reject the decomposed form.
        XCTAssertEqual("e\u{301}", "\u{e9}")
        XCTAssertThrowsError(try CBORDecoder.decode(hex("6365cc81")))
        XCTAssertNoThrow(try CBORDecoder.decode(hex("62c3a9")))
    }
    func testNestingAndLengthBounds() {
        var deep = CBOR.uint(1); for _ in 0..<40 { deep = .array([deep]) }
        XCTAssertThrowsError(try CBORDecoder.decode(CBOREncoder.encode(deep)))
        XCTAssertThrowsError(try CBORDecoder.decode(hex("9b00000000ffffffff")), "huge declared array must fail before allocation")
        XCTAssertThrowsError(try CBORDecoder.decode(hex("5b00000000ffffffff")), "huge declared bstr")
        XCTAssertThrowsError(try CBORDecoder.decode(Data(repeating: 0, count: 9000)), "over max bytes")
    }
    func testRoundTripProperty() throws {
        var rng = SystemRandomNumberGeneratorSeeded(seed: 42)
        func gen(_ d: Int) -> CBOR {
            switch Int.random(in: 0..<(d > 3 ? 5 : 8), using: &rng) {
            case 0: return .uint(UInt64.random(in: 0...UInt64.max, using: &rng) >> Int.random(in: 0..<64, using: &rng))
            case 1: return .int(-Int64.random(in: 1...Int64.max, using: &rng) >> Int64.random(in: 0..<63, using: &rng) | -1)
            case 2: return .bytes(Data((0..<Int.random(in: 0..<20, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }))
            case 3: return .text(String((0..<Int.random(in: 0..<10, using: &rng)).map { _ in Character(UnicodeScalar(UInt8.random(in: 0x20...0x7e, using: &rng))) }))
            case 4: return Bool.random(using: &rng) ? .bool(Bool.random(using: &rng)) : .null
            case 5: return .array((0..<Int.random(in: 0..<4, using: &rng)).map { _ in gen(d + 1) })
            default:
                var m: [CBOR: CBOR] = [:]
                for _ in 0..<Int.random(in: 0..<4, using: &rng) { m[.uint(UInt64.random(in: 0...300, using: &rng))] = gen(d + 1) }
                return .map(m)
            }
        }
        for _ in 0..<500 { let v = gen(0); let e = CBOREncoder.encode(v); XCTAssertEqual(try CBORDecoder.decode(e), v); XCTAssertEqual(CBOREncoder.encode(try CBORDecoder.decode(e)), e) }
    }
    /// Parser boundedness / fuzz: random and mutated inputs never crash; any accepted input re-encodes identically.
    func testFuzzDecoderNeverCrashesAndAcceptsOnlyCanonical() throws {
        var rng = SystemRandomNumberGeneratorSeeded(seed: 7)
        let seed = CBOREncoder.encode(.intMap([(0, .array([.uint(1), .uint(0)])), (1, .text("fuzz")), (2, .bytes(Data(repeating: 9, count: 40))), (3, .null)]))
        var accepted = 0
        for i in 0..<20_000 {
            var b = [UInt8](seed)
            if i % 2 == 0 { for _ in 0..<Int.random(in: 1...4, using: &rng) { b[Int.random(in: 0..<b.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng) } }
            else { b = (0..<Int.random(in: 0..<64, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) } }
            if let v = try? CBORDecoder.decode(Data(b)) { accepted += 1; XCTAssertEqual(CBOREncoder.encode(v), Data(b)) }
        }
        print("CBOR fuzz: 20000 inputs, \(accepted) accepted (all re-encode identically)")
        for cut in 0..<seed.count { XCTAssertThrowsError(try CBORDecoder.decode(seed.prefix(cut))) }
    }
}

/// Deterministic RNG so property/fuzz tests are reproducible.
struct SystemRandomNumberGeneratorSeeded: RandomNumberGenerator {
    var state: UInt64
    init(seed: UInt64) { state = seed &+ 0x9E3779B97F4A7C15 }
    mutating func next() -> UInt64 {
        state &+= 0x9E3779B97F4A7C15
        var z = state; z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9; z = (z ^ (z >> 27)) &* 0x94D049BB133111EB; return z ^ (z >> 31)
    }
}

final class ObjectUnitTests: XCTestCase {
    let id = DeviceIdentity.generate()
    let ws = Data(repeating: 0x11, count: 32)

    func msg(_ body: String, seq: UInt64 = 1) throws -> SignedObject {
        try SignedObject.create(Envelope(type: .message, workspaceID: ws, origin: id.deviceID, sequence: seq, payload: MessagePayload(body: body).cbor), identity: id)
    }
    func parse(_ rec: Data) throws -> SignedObject { try SignedObject.parse(transferRecord: rec) { $0 == self.id.deviceID ? self.id.coseKey : nil } }

    func testCreateParseRoundTripAndLowS() throws {
        for i in 0..<50 {
            let o = try msg("m\(i)", seq: UInt64(i))
            XCTAssertTrue(P256Order.isLowS(Data(o.cose.signature.suffix(32))))
            let p = try parse(o.transferRecord)
            XCTAssertEqual(p.objectID, o.objectID); XCTAssertEqual(p.objectID, Hash.sha256(o.objectBytes))
        }
    }
    func testLowSNormalisation() {
        let nMinus1 = Data(hex: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550")! // n-1: high
        XCTAssertTrue(P256Order.isLowS(P256Order.halfN)); XCTAssertFalse(P256Order.isLowS(nMinus1))
        let sig = Data(repeating: 1, count: 32) + nMinus1
        let norm = DeviceIdentity.normalizeLowS(sig)
        XCTAssertEqual(Data(norm.prefix(32)), Data(repeating: 1, count: 32))
        XCTAssertEqual(Data(norm.suffix(32)), Data(hex: "0000000000000000000000000000000000000000000000000000000000000001")!)
        XCTAssertEqual(DeviceIdentity.normalizeLowS(norm), norm, "already low-S is unchanged")
        XCTAssertEqual(P256Order.negate(P256Order.negate(nMinus1)), nMinus1)
    }
    func testRejectsHighS() throws {
        let o = try msg("x")
        var sig = o.cose.signature
        sig = Data(sig.prefix(32)) + P256Order.negate(Data(sig.suffix(32)))
        let forged = COSESign1(protected: o.cose.protected, payload: o.cose.payload, signature: sig, kid: o.cose.kid)
        XCTAssertThrowsError(try COSE.verify(forged, key: id.coseKey)) { XCTAssertEqual(($0 as? RelayError)?.code, .invalidSignature) }
    }
    func testRejectsZeroAndOutOfRangeRS() throws {
        let o = try msg("x")
        let zero = Data(repeating: 0, count: 32), ff = Data(repeating: 0xff, count: 32)
        let r = Data(o.cose.signature.prefix(32)), sv = Data(o.cose.signature.suffix(32))
        let sigs: [Data] = [zero + sv, r + zero, ff + sv, r + ff]
        for sig in sigs {
            let bad = COSESign1(protected: o.cose.protected, payload: o.cose.payload, signature: sig, kid: o.cose.kid)
            XCTAssertThrowsError(try COSE.verify(bad, key: id.coseKey))
        }
    }
    func testTaggedAndUntaggedCOSEBothAccepted() throws {
        let o = try msg("x")
        let tagged = SignedObject.record(objectID: o.objectID, cose: Data([0xd2]) + o.cose.encoded)
        XCTAssertEqual(try parse(tagged).objectID, o.objectID)
    }
    func testWrongKeyAndUnknownKey() throws {
        let o = try msg("x"); let other = DeviceIdentity.generate()
        XCTAssertThrowsError(try SignedObject.parse(transferRecord: o.transferRecord) { _ in other.coseKey }) { XCTAssertEqual(($0 as? RelayError)?.code, .invalidSignature) }
        XCTAssertThrowsError(try SignedObject.parse(transferRecord: o.transferRecord) { _ in nil }) { XCTAssertEqual(($0 as? RelayError)?.code, .unauthorizedSource) }
    }
    func testSizeLimits() throws {
        let big = Data(repeating: 0, count: 4097)
        XCTAssertThrowsError(try SignedObject.parse(transferRecord: big) { _ in nil }) { XCTAssertEqual(($0 as? RelayError)?.code, .objectTooLarge) }
        XCTAssertNoThrow(try msg(String(repeating: "a", count: 1024)), "max-size 1024-byte MESSAGE fits a 4096-byte durable record")
        // a signed control record over 3072 bytes is LIMIT_EXCEEDED
        let h = HelloPayload(sessionNonce: Data(repeating: 1, count: 32), temporaryID: Data(repeating: 2, count: 16), coarse: Capabilities.iosCoarse(), maxFragmentPayload: 64, publicKey: id.coseKey, role: 0)
        XCTAssertNoThrow(try SignedObject.create(Envelope(type: .hello, workspaceID: RelayConstants.zeroWorkspace, origin: id.deviceID, sequence: 0, payload: h.cbor), identity: id))
    }
    func testSchemaRejections() throws {
        func create(_ type: UInt16, _ p: CBOR) -> RelayError? { do { try PayloadSchema.validate(type: type, payload: p); return nil } catch { return error as? RelayError } }
        XCTAssertEqual(create(768, .intMap([(0, .uint(0)), (1, .text("x")), (2, .null), (5, .uint(1))]))?.code, .unsupportedSchema)    // unknown key 0..127
        XCTAssertNil(create(768, .intMap([(0, .uint(0)), (1, .text("x")), (2, .null), (200, .uint(1))])))                                   // optional 128..255 ignored
        XCTAssertEqual(create(768, .intMap([(0, .uint(0)), (1, .text("x")), (2, .null), (300, .uint(1))]))?.code, .invalidObject)
        XCTAssertEqual(create(768, .intMap([(0, .uint(0)), (2, .null)]))?.code, .invalidObject)                                             // missing field
        XCTAssertEqual(create(768, .intMap([(0, .uint(0)), (1, .text("caf\u{e9}")), (2, .null)]))?.code, .invalidObject)                   // MIP-1 ASCII rule
        XCTAssertEqual(create(768, .intMap([(0, .uint(1)), (1, .text("x")), (2, .null)]))?.code, .invalidObject)
        XCTAssertEqual(create(768, .intMap([(0, .uint(0)), (1, .text(String(repeating: "a", count: 1025))), (2, .null)]))?.code, .invalidObject)
        XCTAssertNil(create(768, .intMap([(0, .uint(0)), (1, .text("line1\nline2")), (2, .null)])))                                          // LF allowed
        XCTAssertEqual(create(512, .intMap([]))?.code, .unsupportedSchema)                                                                 // AI types not MIP-1
    }
    func testEnvelopeRules() throws {
        let base = try msg("x").envelope
        func tweak(_ f: (inout [CBOR: CBOR]) -> Void) -> RelayError? {
            var m = base.cbor.mapValue!; f(&m)
            do { _ = try Envelope.parse(.map(m)); return nil } catch { return error as? RelayError }
        }
        XCTAssertNil(tweak { _ in })
        XCTAssertEqual(tweak { $0[.uint(10)] = .uint(1) }?.code, .unsupportedSchema)
        XCTAssertEqual(tweak { $0[.uint(5)] = .uint(2) }?.code, .unsupportedSchema)
        XCTAssertEqual(tweak { $0[.uint(0)] = .array([.uint(1), .uint(1)]) }?.code, .unsupportedProtocol)
        XCTAssertEqual(tweak { $0[.uint(11)] = .uint(1) }?.code, .unsupportedSchema)
        XCTAssertNil(tweak { $0[.uint(200)] = .uint(1) })
        XCTAssertEqual(tweak { $0.removeValue(forKey: .uint(4)) }?.code, .invalidObject)
        XCTAssertEqual(tweak { $0[.uint(7)] = .array([]) }?.code, .invalidObject)
        let a = Data(repeating: 2, count: 32), b = Data(repeating: 1, count: 32)
        XCTAssertEqual(tweak { $0[.uint(7)] = .array([.bytes(a), .bytes(b)]) }?.code, .invalidObject, "audience must be sorted")
        XCTAssertNil(tweak { $0[.uint(7)] = .array([.bytes(b), .bytes(a)]) })
        XCTAssertNil(tweak { $0[.uint(7)] = .bytes(a) })
    }
    func testEpochValidity() throws {
        var env = try msg("x").envelope
        env.expires = Epoch(kind: .workspaceEpoch, value: 5)
        XCTAssertEqual(TimeContext(workspaceEpoch: 5).validity(of: env), .valid)
        XCTAssertEqual(TimeContext(workspaceEpoch: 6).validity(of: env), .expired)
        env.expires = Epoch(kind: .unixMs, value: 5)
        XCTAssertEqual(TimeContext(workspaceEpoch: 1).validity(of: env), .inactiveUnknownTime, "no trusted wall clock => inactive, never valid/expired")
        XCTAssertEqual(TimeContext(trustedUnixMs: 9).validity(of: env), .expired)
    }
}

final class DerivationUnitTests: XCTestCase {
    func testRetryDelayFormula() {
        let o = Data(repeating: 1, count: 32), p = Data(repeating: 2, count: 32)
        for attempt: UInt8 in 0...12 {
            let d = RetryPolicy.delayMs(attempt: attempt, objectID: o, peerID: p)
            let base = UInt64(min(300, 1 << min(Int(attempt), 8))) * 1000
            XCTAssertTrue(d >= base && d < base + 1000, "attempt \(attempt): \(d)")
        }
        XCTAssertEqual(RetryPolicy.delayMs(attempt: 8, objectID: o, peerID: p) / 1000, 256)
        XCTAssertEqual(RetryPolicy.delayMs(attempt: 200, objectID: o, peerID: p) / 1000, 256)
        let h = Hash.sha256(o, p, Data([3])); let j = ((UInt64(h[0]) << 8) | UInt64(h[1])) % 1000
        XCTAssertEqual(RetryPolicy.delayMs(attempt: 3, objectID: o, peerID: p), 8000 + j)
    }
    func testDiscoveryTemporaryIDAndHint() {
        let s = Data(repeating: 3, count: 32), b = Data(repeating: 4, count: 16)
        let t0 = Discovery.temporaryID(secret: s, bootNonce: b, monotonicSeconds: 0)
        XCTAssertEqual(t0.count, 16)
        XCTAssertEqual(t0, Discovery.temporaryID(secret: s, bootNonce: b, monotonicSeconds: 899))
        XCTAssertNotEqual(t0, Discovery.temporaryID(secret: s, bootNonce: b, monotonicSeconds: 900))
        var w = Data(); var win = UInt64(1).bigEndian; withUnsafeBytes(of: &win) { w.append(contentsOf: $0) }
        XCTAssertEqual(Discovery.temporaryID(secret: s, bootNonce: b, monotonicSeconds: 900), Hash.hmacSHA256(key: s, message: b + w).prefix(16))
        let hint = Data([0x52, 0x4c, 1]) + t0.prefix(8) + Data([0x07, 0x00])
        XCTAssertEqual(Discovery.parseHint(hint)?.major, 1); XCTAssertEqual(Discovery.parseHint(hint)?.capabilityLow16, 0x0700)
        XCTAssertNil(Discovery.parseHint(hint.dropLast()))
    }
    func testHelloVersionSelection() {
        XCTAssertEqual(HelloPayload.selectVersion(local: [[1, 0, 0]], remote: [[1, 0, 2]])?.minor, 0)
        XCTAssertNil(HelloPayload.selectVersion(local: [[1, 0, 0]], remote: [[2, 0, 0]]))
        XCTAssertEqual(HelloPayload.selectVersion(local: [[1, 0, 3]], remote: [[1, 1, 5]])?.minor, 3)
    }
    func testFixedPointCanonicalForm() {
        XCTAssertNil(try? PayloadSchema.validate(type: 259, payload: .intMap([])))
        func ok(_ c: Int64, _ e: Int64) -> Bool { PayloadSchema.check(.array([.int(c), .int(e)]), .fixedPoint) }
        XCTAssertTrue(ok(15, -1)); XCTAssertTrue(ok(0, 0)); XCTAssertFalse(ok(0, 1)); XCTAssertFalse(ok(10, 0)); XCTAssertTrue(ok(10, 9)); XCTAssertFalse(ok(1, 10)); XCTAssertFalse(ok(1, -10))
        XCTAssertEqual(TypedValue.fixedCanonical(1500, -3), .fixed(coefficient: 15, exponent: -1))
    }
    func testCapabilityManifestAndNegotiation() throws {
        let id = Data(repeating: 1, count: 32)
        var local = CapabilitiesInfo(deviceID: id, coarse: Capabilities.iosCoarse())
        var remote = CapabilitiesInfo(deviceID: Data(repeating: 2, count: 32), coarse: (1 << 0) | (1 << 1) | (1 << 2) | (1 << 17), maxFragmentPayload: 128)
        XCTAssertEqual(try CapabilitiesInfo(payload: local.cbor).cbor, local.cbor)
        let lim = try Capabilities.negotiate(local: local, remote: remote)
        XCTAssertEqual(lim.maxFragmentPayload, 64) // minimum of both
        remote.profileIDs = [2]
        XCTAssertThrowsError(try Capabilities.negotiate(local: local, remote: remote))
        remote.profileIDs = [1]; remote.operatorBits = Data([0xff, 0x7f])
        XCTAssertThrowsError(try Capabilities.negotiate(local: local, remote: remote))
        remote.operatorBits = Data([0xff, 0xff]); remote.maxObjectRecord = 2048
        XCTAssertThrowsError(try Capabilities.negotiate(local: local, remote: remote))
        remote.maxObjectRecord = 4096; remote.availableTransports = 0
        XCTAssertThrowsError(try Capabilities.negotiate(local: local, remote: remote), "no common available transport")
        local.supportedMessageTypes = Capabilities.mip1MessageTypeBitset
        XCTAssertEqual(Capabilities.mip1MessageTypeBitset.count, 97)
        XCTAssertTrue(Capabilities.bitIsSet(Capabilities.mip1MessageTypeBitset, 770)); XCTAssertFalse(Capabilities.bitIsSet(Capabilities.mip1MessageTypeBitset, 512))
        // a CAPABILITIES payload that breaks a projection rule is rejected as INVALID_OBJECT by the schema layer
        var broken = local; broken.supportedTransports = 3
        XCTAssertThrowsError(try CapabilitiesInfo(payload: broken.cbor)) { XCTAssertEqual(($0 as? RelayError)?.code, .invalidObject) }
    }
}

final class TrustUnitTests: XCTestCase {
    let authority = DeviceIdentity.generate(), dev = DeviceIdentity.generate(), ws = Data(repeating: 0x42, count: 32)

    func update(_ type: WorkspaceUpdateType, epoch: UInt64, subject: COSEKey, roles: UInt32 = 3, from: UInt64 = 0, until: UInt64? = nil, seq: UInt64) throws -> SignedObject {
        let p = WorkspaceUpdatePayload(type: type, policyEpoch: epoch, subjectID: subject.deviceID, roles: roles, validFrom: Epoch(kind: .workspaceEpoch, value: from),
                                       validUntil: until.map { Epoch(kind: .workspaceEpoch, value: $0) }, replacementKey: type == .enroll ? subject : nil)
        return try SignedObject.create(Envelope(type: .workspaceUpdate, workspaceID: ws, origin: authority.deviceID, sequence: seq, payload: p.cbor), identity: authority)
    }
    func testEnrollRevokeAndCredentialChecks() throws {
        var t = WorkspaceTrust(workspaceID: ws, authorityKeys: [authority.coseKey], currentEpoch: 5)
        let enroll = try update(.enroll, epoch: 1, subject: dev.coseKey, from: 0, until: 10, seq: 1)
        try t.add(update: enroll)
        XCTAssertTrue(t.isActive(dev.deviceID)); XCTAssertTrue(t.hasRole(dev.deviceID, Roles.verify)); XCTAssertFalse(t.hasRole(dev.deviceID, Roles.contractApprover))
        XCTAssertNotNil(t.knownKeys[dev.deviceID])
        XCTAssertNoThrow(try t.validateSessionCredential(enroll.cose.encoded, peerDeviceID: dev.deviceID, claimedPolicyEpoch: 1))
        XCTAssertThrowsError(try t.validateSessionCredential(enroll.cose.encoded, peerDeviceID: dev.deviceID, claimedPolicyEpoch: 2))
        XCTAssertThrowsError(try t.validateSessionCredential(enroll.cose.encoded, peerDeviceID: authority.deviceID, claimedPolicyEpoch: 1), "subject must match HELLO device")
        var expired = t
        try expired.add(update: try update(.policyEpoch, epoch: 11, subject: dev.coseKey, seq: 2))
        XCTAssertFalse(expired.isActive(dev.deviceID), "expired credential"); XCTAssertThrowsError(try expired.validateSessionCredential(enroll.cose.encoded, peerDeviceID: dev.deviceID, claimedPolicyEpoch: 1)) { XCTAssertEqual(($0 as? RelayError)?.code, .expiredObject) }
        try t.add(update: try update(.revoke, epoch: 2, subject: dev.coseKey, seq: 2))
        XCTAssertFalse(t.isActive(dev.deviceID)); XCTAssertEqual(t.policyEpoch, 2)
        XCTAssertThrowsError(try t.validateSessionCredential(enroll.cose.encoded, peerDeviceID: dev.deviceID, claimedPolicyEpoch: 1))
    }
    func testOnlyPinnedAuthorityMayIssue() throws {
        var t = WorkspaceTrust(workspaceID: ws, authorityKeys: [authority.coseKey])
        let rogue = DeviceIdentity.generate()
        let p = WorkspaceUpdatePayload(type: .enroll, policyEpoch: 1, subjectID: dev.deviceID, roles: 3, validFrom: Epoch(kind: .workspaceEpoch, value: 0), validUntil: nil, replacementKey: dev.coseKey)
        let o = try SignedObject.create(Envelope(type: .workspaceUpdate, workspaceID: ws, origin: rogue.deviceID, sequence: 1, payload: p.cbor), identity: rogue)
        XCTAssertThrowsError(try t.add(update: o)) { XCTAssertEqual(($0 as? RelayError)?.code, .unauthorizedSource) }
        let other = Data(repeating: 9, count: 32)
        let wrongWS = try SignedObject.create(Envelope(type: .workspaceUpdate, workspaceID: other, origin: authority.deviceID, sequence: 1, payload: p.cbor), identity: authority)
        XCTAssertThrowsError(try t.add(update: wrongWS)) { XCTAssertEqual(($0 as? RelayError)?.code, .untrustedWorkspace) }
    }
    func testCompetingUpdatesSmallestObjectIDWinsAndMarksConflict() throws {
        var t = WorkspaceTrust(workspaceID: ws, authorityKeys: [authority.coseKey])
        let a = try update(.enroll, epoch: 3, subject: dev.coseKey, roles: 0x03, seq: 1), b = try update(.enroll, epoch: 3, subject: dev.coseKey, roles: 0x13, seq: 2)
        try t.add(update: a); try t.add(update: b)
        XCTAssertTrue(t.policyConflicted)
        let winner = [a, b].min { $0.objectID.lexicographicallyPrecedes($1.objectID) }!
        XCTAssertEqual(t.membership(of: dev.deviceID)?.credentialObjectID, winner.objectID)
    }
}
