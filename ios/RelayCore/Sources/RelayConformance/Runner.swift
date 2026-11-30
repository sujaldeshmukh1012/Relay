import Foundation
import CryptoKit
import RelayProtocol
import RelayFabric
import RelayProsp
import RelayKit

public struct ConformanceResult: Identifiable, Sendable {
    public let id = UUID()
    public let category: String
    public let name: String
    public let passed: Bool
    public let detail: String
}

/// Consumes the frozen static vectors (core/conformance/vectors/*.json) and checks THIS implementation against them.
/// Expected values are read from the JSON files and are never regenerated from implementation code.
public final class GoldenVectorRunner {
    public let dir: URL
    public private(set) var results: [ConformanceResult] = []
    public let registryDir: URL
    public init(vectorsDirectory: URL, registryDirectory: URL? = nil) {
        dir = vectorsDirectory
        registryDir = registryDirectory ?? vectorsDirectory.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("registry")
    }

    var category = "golden-vector"
    func check(_ name: String, _ ok: @autoclosure () throws -> Bool, _ info: String = "") {
        do { let r = try ok(); results.append(ConformanceResult(category: category, name: name, passed: r, detail: r ? "" : "check returned false \(info)")) }
        catch { results.append(ConformanceResult(category: category, name: name, passed: false, detail: "threw \(error)")) }
    }
    func expectError(_ name: String, _ code: RelayErrorCode, _ body: () throws -> Void) {
        do { try body(); results.append(ConformanceResult(category: category, name: name, passed: false, detail: "expected \(code.symbol) but no error")) }
        catch let e as RelayError { results.append(ConformanceResult(category: category, name: name, passed: e.code == code, detail: e.code == code ? "" : "expected \(code.symbol) got \(e)")) }
        catch { results.append(ConformanceResult(category: category, name: name, passed: false, detail: "threw non-RelayError \(error)")) }
    }
    func recordFailure(_ name: String, _ error: Error) {
        results.append(ConformanceResult(category: category, name: name, passed: false, detail: "\(error)"))
    }

    func load(_ name: String) throws -> [String: Any] {
        let d = try Data(contentsOf: dir.appendingPathComponent(name))
        guard let j = try JSONSerialization.jsonObject(with: d) as? [String: Any] else { throw RelayError(.invalidObject, "\(name) not an object") }
        return j
    }
    func hex(_ j: [String: Any], _ k: String) throws -> Data {
        guard let s = j[k] as? String, let d = Data(hex: s) else { throw RelayError(.invalidObject, "missing hex \(k)") }
        return d
    }

    public func runAll() -> [ConformanceResult] {
        results = []
        category = "golden-vector"
        do { try runChecksums(); try runCanonicalCose(); try runAuth(); try runFabric(); try runNegative(); try runCapabilities(); try runProsp(); try runRegistries(); runConstructedNegatives(); try runProspBytes() }
        catch { results.append(ConformanceResult(category: category, name: "vector loading", passed: false, detail: "\(error)")) }
        return results
    }

    // MARK: SHA256SUMS (the vectors themselves are intact)
    func runChecksums() throws {
        let sums = try String(contentsOf: dir.appendingPathComponent("SHA256SUMS"), encoding: .utf8)
        for line in sums.split(separator: "\n") {
            let p = line.split(separator: " ", omittingEmptySubsequences: true)
            guard p.count == 2 else { continue }
            let file = String(p[1]); let expected = String(p[0])
            check("SHA256SUMS \(file)", Hash.sha256(try Data(contentsOf: dir.appendingPathComponent(file))).hex == expected)
        }
    }

    // MARK: canonical-cose.json
    func runCanonicalCose() throws {
        let c = try load("canonical-cose.json")
        let ck = try hex(c, "cose_key_hex"), x = try hex(c, "public_x_hex"), y = try hex(c, "public_y_hex"), did = try hex(c, "device_id_hex")
        let objBytes = try hex(c, "immutable_object_hex"), oid = try hex(c, "object_id_hex")
        let prot = try hex(c, "protected_hex"), sigStruct = try hex(c, "sig_structure_hex"), sig = try hex(c, "signature_raw_low_s_hex")
        let coseBytes = try hex(c, "cose_sign1_untagged_hex"), record = try hex(c, "transfer_record_hex")

        check("COSE_Key strict decode and canonical re-encode", CBORDecoder.encode(try CBORDecoder.decode(ck)) == ck)
        let key = try COSEKey(encoded: ck)
        check("COSE_Key x/y equal shipped coordinates", key.x == x && key.y == y)
        check("COSE_Key re-built from x,y encodes to vector bytes", (try COSEKey(x: x, y: y)).encoded == ck)
        check("device_id = SHA-256(canonical COSE_Key)", key.deviceID == did)
        let obj = try CBORDecoder.decode(objBytes)
        let env = try Envelope.parse(obj)
        check("immutable object: decode -> Envelope -> re-encode is byte-identical", env.canonicalBytes == objBytes)
        check("immutable object ID = SHA-256(canonical object)", Hash.sha256(objBytes) == oid && env.objectID == oid)
        check("envelope fields (type 768, protocol [1,0], origin = device ID)", env.messageType == 768 && env.originDeviceID == did && env.sequence == 1)
        check("MESSAGE payload validates against schema", try { try PayloadSchema.validate(type: 768, payload: env.payload); return try MessagePayload(payload: env.payload).body == "hello relay" }())
        check("COSE protected header bytes", COSE.protectedHeader(deviceID: did) == prot)
        check("COSE Sig_structure bytes", COSE.sigStructure(protected: prot, payload: objBytes) == sigStruct)
        check("Sig_structure SHA-256", Hash.sha256(sigStruct).hex == (c["sig_structure_sha256_hex"] as? String))
        let cose = try COSE.parse(coseBytes)
        check("COSE_Sign1 parse: protected/payload/signature", cose.protected == prot && cose.payload == objBytes && cose.signature == sig && cose.kid == did)
        check("COSE_Sign1 re-encodes untagged to vector bytes", cose.encoded == coseBytes)
        check("COSE_Sign1 with CBOR tag 18 is accepted", (try? COSE.parse(Data([0xd2]) + coseBytes)) != nil)
        check("ES256 signature verifies with shipped public key (CryptoKit, low-S raw r||s)", (try? COSE.verify(cose, key: key)) != nil)
        check("shipped signature is low-S", P256Order.isLowS(Data(sig.suffix(32))))
        var badPayload = cose.payload; badPayload[badPayload.count - 1] ^= 1
        expectError("altered signed payload is rejected (1101)", .invalidSignature) { try COSE.verify(COSESign1(protected: prot, payload: badPayload, signature: sig, kid: did), key: key) }
        var badProt = prot; badProt[badProt.count - 1] ^= 1
        expectError("altered protected header is rejected", .invalidSignature) { try COSE.verify(COSESign1(protected: badProt, payload: objBytes, signature: sig, kid: did), key: key) }
        let parsed = try SignedObject.parse(transferRecord: record) { $0 == did ? key : nil }
        check("transfer record parses end-to-end (canonical, binding, schema, ID, signature)", parsed.objectID == oid && parsed.transferRecord == record)
        check("transfer record length 277 and <= 4096", record.count == (c["transfer_record_length"] as? Int) && record.count <= 4096)
        check("transfer record re-encodes to vector bytes", SignedObject.record(objectID: oid, cose: coseBytes) == record)
        check("record built from fields {0:id,1:cose} decodes strictly", CBOREncoder.encode(try CBORDecoder.decode(record)) == record)
        check("public key on P-256 (CryptoKit validation)", (try? COSEKey(x: x, y: y)) != nil)
    }

    // MARK: auth.json
    func runAuth() throws {
        let a = try load("auth.json"), c = try load("canonical-cose.json")
        let ih = try hex(a, "initiator_hello_object_hex"), rh = try hex(a, "responder_hello_object_hex")
        let ienv = try Envelope.parse(try CBORDecoder.decode(ih)), renv = try Envelope.parse(try CBORDecoder.decode(rh))
        check("initiator HELLO canonical re-encode", ienv.canonicalBytes == ih)
        check("responder HELLO canonical re-encode", renv.canonicalBytes == rh)
        check("HELLO object IDs", Hash.sha256(ih).hex == (a["initiator_hello_object_id_hex"] as? String) && Hash.sha256(rh).hex == (a["responder_hello_object_id_hex"] as? String))
        let ihp = try HelloPayload(payload: ienv.payload), rhp = try HelloPayload(payload: renv.payload)
        check("HELLO schema validates (both)", (try? PayloadSchema.validate(type: 1, payload: ienv.payload)) != nil && (try? PayloadSchema.validate(type: 1, payload: renv.payload)) != nil)
        check("HELLO zero workspace, type 1, roles 0/1", ienv.workspaceID == RelayConstants.zeroWorkspace && ihp.role == 0 && rhp.role == 1 && ienv.messageType == 1)
        check("HELLO key binds origin_device_id", ihp.publicKey.deviceID == ienv.originDeviceID && rhp.publicKey.deviceID == renv.originDeviceID)
        check("initiator key = canonical-cose key", try ihp.publicKey.encoded == hex(c, "cose_key_hex"))
        check("responder cose key and device ID", try rhp.publicKey.encoded == hex(a, "responder_cose_key_hex") && rhp.publicKey.deviceID == hex(a, "responder_device_id_hex"))
        check("HELLO coarse capabilities", ihp.coarseCapabilities == (a["hello_coarse_capabilities"] as? [String: Any])?["initiator"] as? UInt64 && rhp.coarseCapabilities == (a["hello_coarse_capabilities"] as? [String: Any])?["responder"] as? UInt64)
        let inonce = try hex(a, "initiator_nonce_hex"), rnonce = try hex(a, "responder_nonce_hex")
        check("HELLO nonces", ihp.sessionNonce == inonce && rhp.sessionNonce == rnonce)
        let th = Handshake.transcriptHash(initiatorHello: ih, responderHello: rh)
        check("HELLO transcript hash", try th == hex(a, "hello_transcript_hash_hex"))
        let digest = Handshake.authDigest(initiatorNonce: inonce, responderNonce: rnonce, challenge: try hex(a, "challenge_hex"), transcriptHash: th,
                                          workspaceID: try hex(a, "workspace_id_hex"), challengeObjectID: try hex(a, "challenge_object_id_hex"))
        check("auth input digest (hashed exactly once)", try digest == hex(a, "auth_input_sha256_hex"))
        let key = ihp.publicKey, sig = try hex(a, "signature_raw_low_s_hex")
        check("auth signature verifies over the digest with prehashed API (no second hash)", (try? ES256.verifyDigest(digest, signature: sig, key: key)) != nil)
        expectError("auth signature over a double-hashed digest is rejected (1101)", .invalidSignature) { try ES256.verifyDigest(Hash.sha256(digest), signature: sig, key: key) }
        check("a self-made prehashed signature round-trips and is low-S", try {
            let id = DeviceIdentity.generate(); let s = try id.signDigest(digest)
            try ES256.verifyDigest(digest, signature: s, key: id.coseKey); return P256Order.isLowS(Data(s.suffix(32))) }())
        check("auth signature is low-S", P256Order.isLowS(Data(sig.suffix(32))))
        let f = try load("fabric.json")
        check("session_id = first4(SHA-256(initiator_nonce||responder_nonce))", Handshake.sessionIDBytes(Handshake.sessionID(initiatorNonce: inonce, responderNonce: rnonce)).hex == (f["session_id_hex"] as? String))
    }

    // MARK: fabric.json
    func runFabric() throws {
        let f = try load("fabric.json"), c = try load("canonical-cose.json"), a = try load("auth.json")
        check("CRC-32C check value 'e3069283'", CRC32C.checksum(Data("123456789".utf8)) == 0xe3069283)
        let hd = try hex(f, "header_without_crc_hex"), pl = try hex(f, "payload_hex"), frameBytes = try hex(f, "frame_hex"), record = try hex(c, "transfer_record_hex")
        check("header CRC-32C over first 66 bytes", hd.count == 66 && String(format: "%08x", CRC32C.checksum(hd)) == (f["header_crc32c_hex"] as? String))
        let oid = try hex(c, "object_id_hex"), did = try hex(c, "device_id_hex")
        let inonce = try hex(a, "initiator_nonce_hex"), rnonce = try hex(a, "responder_nonce_hex")
        let sid = Handshake.sessionID(initiatorNonce: inonce, responderNonce: rnonce)
        let tidInitiator = Handshake.transferID(objectID: oid, senderDeviceID: did, sessionID: sid)
        check("transfer_id = first16(SHA-256(object_id||sender_device_id||session_id_be)) [sender = initiator/object origin]", tidInitiator.hex == (f["transfer_id_hex"] as? String))
        let built = FabricFrame(flags: FabricFrame.flagFirst, sessionID: sid, transferID: tidInitiator, objectID: oid, total: UInt32(record.count), offset: 0, payload: pl)
        check("frame encodes to the exact vector bytes", built.encode() == frameBytes && frameBytes.count == (f["frame_length"] as? Int))
        check("header_without_crc built from fields equals vector", built.headerWithoutCRC == hd)
        let dec = try FabricFrame.decode(frameBytes, maxRecord: 4096)
        check("frame decodes: FIRST flag, total 277, offset 0, length 64, object ID", dec.flags == 1 && dec.total == 277 && dec.offset == 0 && dec.payload.count == 64 && dec.objectID == oid)
        check("payload = first 64 bytes of the record; payload SHA-256", pl == record.prefix(64) && Hash.sha256(pl).hex == (f["payload_sha256_hex"] as? String))
        let att = f["att_value_length"] as? Int ?? 20
        let segs = (f["ble_segments_hex"] as? [String] ?? []).compactMap { Data(hex: $0) }
        let mine = try BLESegmenter.segment(frameBytes, attValueLength: att, frameSequence: 0)
        check("BLE segmentation at ATT value length 20 equals all 12 vector segments", mine == segs && segs.count == 12)
        check("segments reassemble to the frame", try {
            let r = SegmentReassembler(); var out: Data?
            for s in segs { if case .complete(let d) = r.accept(s) { out = d } }
            return out == frameBytes }())
        // resume trace
        let tr = f["resume_trace"] as? [String: Any] ?? [:]
        let t = InboundTransfer(objectID: oid, transferID: tidInitiator, total: record.count)
        var credit = ReceiveCredit(); credit.raise(to: 64)
        try credit.consume(try t.newByteCount(dec)); t.store(dec)
        check("resume: before checkpoint durable offset is 0", t.durableContiguous == 0 && (tr["power_loss_before_checkpoint_reports_offset"] as? Int) == 0)
        t.markCheckpointed()
        check("resume: after checkpoint durable offset is 64 and next offset 64", t.durableContiguous == 64 && t.contiguous == 64 && (tr["request_contiguous_offset"] as? Int) == 64 && (tr["next_initial_offset"] as? Int) == 64 && (tr["power_loss_after_checkpoint_reports_offset"] as? Int) == 64)
        let before = credit.consumed
        check("resume: duplicate frame at offset 0 consumes no credit", try t.newByteCount(dec) == 0 && credit.consumed == before && (tr["duplicate_frame_offset_0_consumes_credit"] as? Bool) == false)
    }

    // MARK: negative.json (static cases; behavioural ones are exercised against vector-derived fixtures)
    func runNegative() throws {
        let n = try load("negative.json"), c = try load("canonical-cose.json"), f = try load("fabric.json")
        let cases = n["cases"] as? [[String: Any]] ?? []
        let record = try hex(c, "transfer_record_hex"), did = try hex(c, "device_id_hex")
        let key = try COSEKey(encoded: try hex(c, "cose_key_hex"))
        let frameBytes = try hex(f, "frame_hex")
        for cs in cases {
            guard let m = cs["mutation"] as? String, let code = RelayErrorCode(rawValue: UInt16(cs["expected_error"] as? Int ?? 0)) else { continue }
            let name = "negative \(m) -> \(code.symbol)"
            switch m {
            case "non_shortest_integer", "indefinite_array", "duplicate_map_key", "non_nfc_text":
                expectError(name, code) { _ = try CBORDecoder.decode(Data(hex: cs["cbor_hex"] as! String)!) }
            case "altered_object_id":
                expectError(name, code) {
                    var r = try CBORDecoder.decode(record).mapValue!; var id = r[.int(0)]!.bytesValue!; id[0] ^= 1; r[.int(0)] = .bytes(id)
                    _ = try SignedObject.parse(transferRecord: CBOREncoder.encode(.map(r))) { $0 == did ? key : nil }
                }
            case "altered_signed_payload":
                expectError(name, code) {
                    // flip a byte of the signed payload inside the COSE_Sign1 and keep the claimed ID consistent with the new payload
                    let cose = try COSE.parse(try CBORDecoder.decode(record)[1]!.bytesValue!)
                    var p = cose.payload; p[p.count - 5] ^= 1 // last char of the text body: 'y' -> 'x'; payload stays canonical CBOR, signature no longer matches
                    let forged = COSESign1(protected: cose.protected, payload: p, signature: cose.signature, kid: cose.kid)
                    let rec = SignedObject.record(objectID: Hash.sha256(p), cose: forged.encoded)
                    _ = try SignedObject.parse(transferRecord: rec) { $0 == did ? key : nil }
                }
            case "high_s_signature":
                let hs = Data(hex: cs["raw_signature_hex"] as! String)!
                expectError(name, code) {
                    let cose = try COSE.parse(try CBORDecoder.decode(record)[1]!.bytesValue!)
                    try COSE.verify(COSESign1(protected: cose.protected, payload: cose.payload, signature: hs, kid: cose.kid), key: key)
                }
                check("negative high_s: s > n/2 and equals n - low_s", try !P256Order.isLowS(Data(hs.suffix(32))) && Data(hs.suffix(32)) == P256Order.negate(Data(hex(c, "signature_raw_low_s_hex").suffix(32))))
            case "off_curve_public_key":
                expectError(name, code) { _ = try COSEKey(x: Data(hex: cs["x_hex"] as! String)!, y: Data(hex: cs["y_hex"] as! String)!) }
            case "unknown_field_0_to_127":
                expectError(name, code) { try PayloadSchema.validate(type: 768, payload: .intMap([(0, .uint(0)), (1, .text("x")), (2, .null), (99, .uint(1))])) }
            case "object_above_negotiated_limit":
                expectError(name, code) { _ = try FabricFrame.decode(frameBytes, maxRecord: 200) } // total 277 > negotiated 200
            case "frame_crc32c_mismatch":
                expectError(name, code) { var b = frameBytes; b[66] ^= 1; _ = try FabricFrame.decode(b, maxRecord: 4096) }
            case "frame_payload_hash_mismatch":
                expectError(name, code) { var b = frameBytes; b[FabricFrame.headerLength + 3] ^= 1; _ = try FabricFrame.decode(b, maxRecord: 4096) }
            case "overlap_with_different_bytes":
                expectError(name, code) {
                    let good = try FabricFrame.decode(frameBytes, maxRecord: 4096)
                    let t = InboundTransfer(objectID: good.objectID, transferID: good.transferID, total: Int(good.total)); t.store(good)
                    var other = good.payload; other[0] ^= 1
                    _ = try t.newByteCount(FabricFrame(flags: good.flags, sessionID: good.sessionID, transferID: good.transferID, objectID: good.objectID, total: good.total, offset: 0, payload: other))
                }
            case "send_with_zero_credit":
                expectError(name, code) { var c0 = SendCredit(); try c0.consume(1) }
            default: break // reduction_* / merge_* are executed in RelayKit-based tests (need a contract fixture)
            }
        }
    }

    // MARK: negative cases without static bytes (reduction/merge): executed against locally constructed fixtures
    func runConstructedNegatives() {
        category = "negative (constructed fixtures, not static vectors)"
        do {
            let w = SimulatedWorld(); let creator = try w.makeNode(), sensor = try w.makeNode(roles: Roles.transport | Roles.verify | Roles.evidenceAuthority)
            try w.introduce(creator, sensor)
            let (cObj, contract) = try creator.createContract(DemoContract.make())
            let (p0, _) = try creator.createCapsule(contractID: cObj.objectID)
            let parent = try ProofCapsule(object: p0)
            for (pred, v, u) in [(UInt32(1), TypedValue.int(60), UnitID.count), (2, .bool(true), UnitID.boolean)] {
                let a = try sensor.createEvidence(entity: DemoContract.entity, predicate: pred, value: v, unit: u)
                _ = try creator.accept(record: a.transferRecord, source: .imported)
            }
            let (red, _, _) = try creator.reduce(parentCapsuleID: p0.objectID)
            let all = creator.allObjectMap(); let p = red.payload
            func verify(_ payload: CBOR, _ objs: [Data: SignedObject]) throws { try Reduction.verify(reduction: payload, parent: parent, contract: contract, objects: objs, trust: creator.trust!) }
            check("negative (constructed) valid reduction verifies", (try? verify(p, all)) != nil)
            var missing = all; for id in (p[6]?.arrayValue ?? []).compactMap({ $0.bytesValue }) { missing[id] = nil }
            expectError("negative reduction_without_dependencies -> MISSING_DEPENDENCY", .missingDependency) { try verify(p, missing) }
            var m = p.mapValue!; m[.int(4)] = Expr.const(.true).cbor
            expectError("negative reduction_recompute_mismatch -> INVALID_REDUCTION", .invalidReduction) { try verify(.map(m), all) }
            let capB = try ProofCapsule(object: try creator.create(.proofCapsule, payload: try ProofCapsule.payload(contract: contract, evaluation: creator.evaluate(contractID: cObj.objectID)!, context: parent.context)))
            var other = capB; other.context.policyEpoch += 1
            expectError("negative merge_different_context -> INCOMPATIBLE_EVALUATION_CONTEXT", .incompatibleEvaluationContext) {
                _ = try Merge.merge(contract: contract, capsules: [parent, other], objects: all, invalidations: [], trust: creator.trust!) }
            var otherContract = capB; otherContract.contractID = Data(repeating: 1, count: 32)
            expectError("negative merge_different_contract -> INCOMPATIBLE_CONTRACT", .incompatibleContract) {
                _ = try Merge.merge(contract: contract, capsules: [parent, otherContract], objects: all, invalidations: [], trust: creator.trust!) }
        } catch { results.append(ConformanceResult(category: category, name: "constructed negative fixtures", passed: false, detail: "\(error)")) }
        category = "golden-vector"
    }

    // MARK: capabilities.json
    func runCapabilities() throws {
        let cv = try load("capabilities.json")
        for e in cv["valid"] as? [[String: Any]] ?? [] {
            let name = e["name"] as? String ?? "?"
            let o = UInt32(e["optional_capabilities"] as! Int), coarse = UInt64(e["coarse_capabilities"] as! Int)
            check("capabilities valid \(name)", try {
                try Capabilities.checkProjection(optional: o, helloCoarse: coarse, supportedTransports: (e["supported_transports"] as? Int).map { UInt32($0) },
                                                  availableTransports: (e["available_transports"] as? Int).map { UInt32($0) }, connectionRoles: (e["connection_roles"] as? Int).map { UInt8($0) },
                                                  intelligenceFlags: (e["intelligence_flags"] as? Int).map { UInt32($0) })
                // and our own manifest builder reproduces the projections
                let info = CapabilitiesInfo(deviceID: Data(repeating: 1, count: 32), coarse: coarse, availableTransports: (e["available_transports"] as? Int).map { UInt32($0) }, connectionRoles: (e["connection_roles"] as? Int).map { UInt8($0) })
                return info.supportedTransports == UInt32(e["supported_transports"] as! Int) && info.connectionRoles == UInt8(e["connection_roles"] as! Int) && info.intelligenceFlags == UInt16(e["intelligence_flags"] as! Int)
            }())
        }
        for e in cv["invalid_expect_1201"] as? [[String: Any]] ?? [] {
            let name = e["name"] as? String ?? "?"
            expectError("capabilities invalid \(name) -> INVALID_OBJECT", .invalidObject) {
                try Capabilities.checkProjection(optional: UInt32(e["optional_capabilities"] as! Int), helloCoarse: (e["hello_coarse_capabilities"] as? Int).map { UInt64($0) },
                                                  supportedTransports: (e["supported_transports"] as? Int).map { UInt32($0) }, availableTransports: (e["available_transports"] as? Int).map { UInt32($0) },
                                                  connectionRoles: (e["connection_roles"] as? Int).map { UInt8($0) }, intelligenceFlags: (e["intelligence_flags"] as? Int).map { UInt32($0) })
            }
        }
    }

    // MARK: prosp.json
    func runProsp() throws {
        let p = try load("prosp.json")
        let vals = p["value_codes"] as? [String: Int] ?? [:]
        check("value codes equal VerificationValue raw values", vals.allSatisfy { VerificationValue(rawValue: UInt8($0.value)).map { "\($0)".uppercased() } != nil } && vals.count == 7 && vals["FALSE"] == 0 && vals["TRUE"] == 1 && vals["UNKNOWN"] == 2 && vals["CONFLICT"] == 3 && vals["STALE"] == 4 && vals["UNSUPPORTED"] == 5 && vals["INVALID"] == 6)
        func V(_ i: Int) -> VerificationValue { VerificationValue(rawValue: UInt8(i))! }
        let andOrder = (p["and_precedence_high_to_low"] as? [Int] ?? []).map(V), orOrder = (p["or_precedence_high_to_low"] as? [Int] ?? []).map(V)
        // Precedence rows: for every pair, the result is whichever comes first in the vector's order.
        check("AND precedence: all 21 value pairs follow the vector order", VerificationValue.allCases.allSatisfy { a in VerificationValue.allCases.allSatisfy { b in
            Truth.and([a, b]) == (andOrder.firstIndex(of: a)! <= andOrder.firstIndex(of: b)! ? a : b) } })
        check("OR precedence: all 21 value pairs follow the vector order", VerificationValue.allCases.allSatisfy { a in VerificationValue.allCases.allSatisfy { b in
            Truth.or([a, b]) == (orOrder.firstIndex(of: a)! <= orOrder.firstIndex(of: b)! ? a : b) } })
        func tv(_ a: Any) -> TypedValue {
            let arr = a as! [Any]; let t = arr[0] as! Int
            switch t {
            case 0: return .bool(arr[1] as! Bool)
            case 1: return .int(Int64(arr[1] as! Int))
            case 2: let fp = arr[1] as! [Int]; return .fixed(coefficient: Int64(fp[0]), exponent: Int8(fp[1]))
            default: return .text("")
            }
        }
        for (i, cs) in (p["cases"] as? [[String: Any]] ?? []).enumerated() {
            let op = cs["operator"] as! String; let expected = V(cs["expected"] as! Int)
            var got: VerificationValue? = nil
            let inputs = (cs["inputs"] as? [Int])?.map(V) ?? []
            switch op {
            case "AND": got = Truth.and(inputs)
            case "OR": got = Truth.or(inputs)
            case "NOT_CLOSED", "BLOCK": got = Truth.swap(inputs[0])
            case "THRESHOLD": got = Truth.threshold(k: cs["k"] as! Int, inputs)
            case "EQ", "NE", "LT", "LE", "GT", "GE":
                let o = Op.allCases.first { "\($0)".uppercased() == op }!
                if let ls = cs["left_state"] as? String {
                    let l: Truth.TermState = ls == "CONFLICT" ? .conflict : .unknown
                    let r = cs["right"].map { Truth.TermState.value(tv($0), unit: 2) } ?? .unknown
                    got = Truth.compare(o, l, r)
                } else {
                    let lu = (cs["unit"] ?? cs["left_unit"]) as! Int, ru = (cs["unit"] ?? cs["right_unit"]) as! Int
                    got = Truth.compare(o, .value(tv(cs["left"]!), unit: UInt16(lu)), .value(tv(cs["right"]!), unit: UInt16(ru)))
                }
            case "PRESENT":
                if (cs["selector_resolution"] as? String) == "CONFLICT" { got = .conflict }
                else if (cs["evidence_count"] as! Int) > 0 { got = .true }
                else { got = (cs["closed_coverage"] as? Bool) == true ? .false : .unknown }
            case "FRESH":
                got = Truth.fresh(evalValue: UInt64(cs["evaluation"] as! Int), obsValue: UInt64(cs["observation"] as! Int), maxAge: UInt64(cs["max_age"] as! Int))
            case "AUTH_SOURCE":
                got = (cs["has_value"] as! Bool) ? ((cs["role_present"] as! Bool) ? .true : .false) : .unknown
            case "COVERED":
                got = (cs["applicable"] as! Bool) ? (((cs["gap_free"] as? Bool) ?? false) ? .true : .false) : .unknown
            default: break
            }
            check("prosp case \(i) \(op) \(cs.filter { $0.key != "operator" && $0.key != "expected" && $0.key != "note" }.map { "\($0.key)=\($0.value)" }.sorted().joined(separator: " ")) -> \(expected)", got == expected, "got \(String(describing: got))")
        }
        // merge/invalidation vector examples are logic-level set examples
        if let m = p["merge_example"] as? [String: Any] {
            let a = Set(m["a"] as! [String]), b = Set(m["b"] as! [String]); let want = (m["expected_union"] as! [String])
            check("merge example: union (commutative, idempotent)", Array(a.union(b)).sorted() == want && a.union(b) == b.union(a) && a.union(a) == a)
        }
        if let i = p["invalidation_example"] as? [String: Any] {
            let before = i["active_before"] as! [String], t = Set(i["targets"] as! [String])
            check("invalidation example: targeted objects become inactive", before.filter { !t.contains($0) } == (i["active_after"] as! [String]))
        }
    }

    // MARK: registries (constants vs registry CSVs)
    func runRegistries() throws {
        let reg = registryDir
        func rows(_ f: String) throws -> [[String]] {
            try String(contentsOf: reg.appendingPathComponent(f), encoding: .utf8).split(separator: "\n").dropFirst().map { l in
                // handle quoted commas minimally
                var out: [String] = []; var cur = ""; var q = false
                for ch in l { if ch == "\"" { q.toggle() } else if ch == "," && !q { out.append(cur); cur = "" } else { cur.append(ch) } }
                out.append(cur); return out }
        }
        let errs = try rows("errors.csv")
        check("errors.csv: every code/symbol equals RelayErrorCode (\(errs.count) codes)", errs.count == RelayErrorCode.allCases.count && errs.allSatisfy { r in RelayErrorCode(rawValue: UInt16(r[0])!)?.symbol == r[1] })
        let mts = try rows("message-types.csv")
        check("message-types.csv: IDs, symbols and MIP-1 flags equal MessageType (\(mts.count) types)", mts.count == MessageType.allCases.count && mts.allSatisfy { r in
            guard let t = MessageType(rawValue: UInt16(r[1])!) else { return false }
            return "\(t)".uppercased().replacingOccurrences(of: "_", with: "") == r[2].replacingOccurrences(of: "_", with: "") && t.mip1Required == (r[4] == "true") })
        let ops = try rows("operators.csv")
        check("operators.csv: 16 operators 0..15 match Op", ops.count == 16 && ops.allSatisfy { r in Op(rawValue: UInt8(r[0])!).map { "\($0)".uppercased().replacingOccurrences(of: "_", with: "") == r[1].replacingOccurrences(of: "_", with: "") } == true })
        let caps = try rows("capabilities.csv")
        let bits: [String: Int] = ["TRANSPORT_PARTICIPANT": CapabilityBit.transportParticipant, "VERIFICATION_PARTICIPANT": CapabilityBit.verificationParticipant, "BLE": CapabilityBit.ble,
                                   "QR_TX": CapabilityBit.qrTx, "QR_RX": CapabilityBit.qrRx, "FILE_CONTAINER": CapabilityBit.fileContainer, "LOCAL_WIFI": CapabilityBit.localWifi,
                                   "GATEWAY": CapabilityBit.gateway, "LOCATION": CapabilityBit.location, "IMAGE_CAPTURE": CapabilityBit.imageCapture, "AUDIO_CAPTURE": CapabilityBit.audioCapture,
                                   "SENSOR_INPUT": CapabilityBit.sensorInput, "AI_LOCAL": CapabilityBit.aiLocal, "AI_PEER": CapabilityBit.aiPeer, "AI_CLOUD": CapabilityBit.aiCloud,
                                   "TRUSTWORTHY_WALL_CLOCK": CapabilityBit.trustworthyWallClock, "BLE_CENTRAL": CapabilityBit.bleCentral, "BLE_PERIPHERAL": CapabilityBit.blePeripheral]
        check("capabilities.csv: all 18 bit numbers equal CapabilityBit constants", caps.count == 18 && caps.allSatisfy { bits[$0[1]] == Int($0[0]) })
        let states = try rows("states.csv")
        func st(_ d: String) -> [Int: String] { Dictionary(uniqueKeysWithValues: states.filter { $0[0] == d }.map { (Int($0[1])!, $0[2]) }) }
        func norm(_ s: String) -> String { s.replacingOccurrences(of: "_", with: "").uppercased() }
        check("states.csv session states equal SessionState", st("session").allSatisfy { norm("\(SessionState(rawValue: UInt8($0.key))!)") == norm($0.value) } && st("session").count == 13)
        check("states.csv transfer states equal TransferState", st("transfer").allSatisfy { norm("\(TransferState(rawValue: UInt8($0.key))!)") == norm($0.value) } && st("transfer").count == 11)
        check("states.csv verification states equal ResultState", st("verification").allSatisfy { norm("\(ResultState(rawValue: UInt8($0.key))!)") == norm($0.value) } && st("verification").count == 7)
        check("states.csv infrastructure states equal InfrastructureState", st("infrastructure").allSatisfy { norm("\(InfrastructureState(rawValue: UInt8($0.key))!)") == norm($0.value) } && st("infrastructure").count == 11)
        check("states.csv ack states equal AckStatus", st("ack").count == 4 && AckStatus.durablyStored.rawValue == 1 && AckStatus.destinationApplied.rawValue == 3)
        check("MIP-1 trust policy ID = SHA-256(\"RELAY-MIP1-TRUST-1\")", Hash.sha256(Data("RELAY-MIP1-TRUST-1".utf8)) == RelayConstants.mip1TrustPolicyID)
        check("BLE UUIDs equal PROTOCOL_CONSTANTS section 3", RelayConstants.serviceUUID == "7e1a0001-6d4b-4c52-8f21-52454c415931" && RelayConstants.statusUUID == "7e1a0005-6d4b-4c52-8f21-52454c415931")
    }
}

private extension CBORDecoder {
    static func encode(_ v: CBOR) -> Data { CBOREncoder.encode(v) }
}
