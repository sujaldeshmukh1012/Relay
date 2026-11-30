import Foundation

/// Declarative payload schema (PROTOCOL_CONSTANTS section 7). All listed fields are required (nullable ones are
/// still encoded). Keys 0..127 unlisted -> UNSUPPORTED_SCHEMA; keys 128..255 ignored; others INVALID_OBJECT.
indirect enum SK {
    case uint(UInt64)                    // 0...max
    case uintRange(UInt64, UInt64)
    case int64
    case int8Range(Int64, Int64)
    case bool
    case null
    case bstr(Int, Int)                  // byte length range
    case tstr(Int, Int)                  // MIP-1 ASCII text, byte length range
    case array(SK, Int, Int)
    case sortedArray(SK, Int, Int)       // sorted strictly ascending, unique (scalar bstr or tuple whose first element is bstr)
    case tuple([SK])
    case nullable(SK)
    case map                             // any map (deep checks elsewhere)
    case epoch, scope, evalContext, fixedPoint, typedValue, expression, refList
    case emptyArray
}

public enum PayloadSchema {
    static let bstr32 = SK.bstr(32, 32)

    static func fields(for t: MessageType) -> [Int: SK]? {
        switch t {
        case .hello:
            return [0: .array(.tuple([.uint(255), .uint(255), .uint(255)]), 1, 4), 1: bstr32, 2: .bstr(16, 16), 3: .uint(.max),
                    4: .uintRange(64, 65535), 5: .map, 6: .uint(1)]
        case .capabilities:
            return [0: bstr32, 1: .sortedArray(.uint(65535), 0, 64), 2: .bstr(97, 97), 3: .uint(0xffff_ffff), 4: .uint(0xffff_ffff),
                    5: .uint(255), 6: .uint(65535), 7: .uint(0xffff_ffff), 8: .uint(255), 9: .bstr(2, 2), 10: .uint(65535),
                    11: .uint(255), 12: .uint(65535), 13: .uint(65535), 14: .uint(65535), 15: .uint(65535), 16: .uint(65535),
                    17: .uint(65535), 18: .uint(0xffff_ffff), 19: .uint(.max)]
        case .authChallenge: return [0: bstr32, 1: bstr32, 2: bstr32, 3: bstr32]
        case .authResponse: return [0: bstr32, 1: .bstr(64, 64), 2: .bstr(1, 2048), 3: .uint(.max)]
        case .inventory:
            return [0: .uint(0xffff_ffff), 1: .bool,
                    2: .sortedArray(.tuple([bstr32, .uint(65535), .uint(0xffff_ffff), .uint(255), .nullable(.epoch)]), 0, 128)]
        case .objectRequest:
            return [0: .sortedArray(bstr32, 1, 64), 1: .sortedArray(.tuple([bstr32, .uint(0xffff_ffff)]), 0, 64)]
        case .ack: return [0: bstr32, 1: .uint(3), 2: .bool, 3: .epoch, 4: .nullable(bstr32)]
        case .error: return [0: .uint(65535), 1: .nullable(bstr32), 2: .bool, 3: .uint(65535)]
        case .sessionClose: return [0: .uint(65535), 1: .uint(.max)]
        case .missionContract:
            return [0: .uint(0xffff_ffff), 1: .tstr(1, 256), 2: .scope, 3: .expression,
                    4: .array(.tuple([.uint(0xffff_ffff), .uint(0xffff_ffff)]), 0, 32),
                    5: .array(.tuple([.uint(0xffff_ffff), .uint(.max), .uint(255), .uint(255)]), 0, 32),
                    6: .array(.tuple([.uint(0xffff_ffff), bstr32, .bool]), 0, 32), 7: bstr32, 8: .emptyArray,
                    9: .tuple([.uint(65535), .uint(255), .uint(65535)]), 10: .array(.bstr(16, 16), 0, 32)]
        case .proofCapsule:
            return [0: bstr32, 1: .uint(0xffff_ffff), 2: .scope, 3: .evalContext, 4: .expression,
                    5: .array(.bstr(16, 16), 0, 128), 6: .array(.bstr(16, 16), 0, 128), 7: .refList, 8: .refList, 9: .refList,
                    10: .refList, 11: .refList, 12: .nullable(.epoch), 13: .uint(255)]
        case .witnessRequest:
            return [0: bstr32, 1: .array(.bstr(16, 16), 1, 32), 2: .array(.uint(0xffff_ffff), 1, 32), 3: .array(bstr32, 0, 32),
                    4: .nullable(.tuple([.uint(0xffff_ffff), .uint(.max), .uint(255), .uint(255)])),
                    5: .nullable(.tuple([.uint(0xffff_ffff), bstr32, .bool])), 6: .uint(0xffff_ffff), 7: .epoch]
        case .evidenceAtom:
            return [0: bstr32, 1: .uint(0xffff_ffff), 2: .typedValue, 3: .uint(65535), 4: bstr32, 5: .uint(.max), 6: .epoch,
                    7: .null, 8: .uint(2), 9: bstr32, 10: .refList, 11: bstr32]
        case .coverageAttestation:
            return [0: bstr32, 1: .scope, 2: .uint(.max), 3: .uint(.max), 4: .epoch, 5: .epoch, 6: bstr32,
                    7: .array(.tuple([.uint(.max), .uint(.max)]), 0, 32)]
        case .proofReduction:
            return [0: bstr32, 1: bstr32, 2: .evalContext, 3: bstr32, 4: .expression, 5: .array(.bstr(16, 16), 1, 128),
                    6: .refList, 7: .refList, 8: .refList]
        case .proofMerge:
            return [0: bstr32, 1: .evalContext, 2: .sortedArray(bstr32, 2, 16), 3: .refList, 4: .refList, 5: .refList, 6: bstr32]
        case .invalidation:
            return [0: .sortedArray(bstr32, 1, 64), 1: .scope, 2: .uint(65535), 3: .refList, 4: .epoch, 5: .refList, 6: .uint(0)]
        case .verificationResult:
            return [0: bstr32, 1: .scope, 2: .evalContext, 3: .uint(6), 4: .uint(6), 5: .refList, 6: .refList, 7: .refList,
                    8: .nullable(bstr32), 9: .epoch]
        case .message: return [0: .uint(0), 1: .tstr(0, 1024), 2: .nullable(bstr32)]
        case .workspaceUpdate:
            return [0: .uint(4), 1: .uint(.max), 2: bstr32, 3: .uint(0xffff_ffff), 4: .epoch, 5: .nullable(.epoch), 6: .nullable(.map),
                    7: .uint(65535)]
        case .objectTransfer, .aiRequest, .aiResponse, .aiCancel, .attachmentReference: return nil
        }
    }

    /// Validate `payload` against the registry for `type`.
    public static func validate(type rawType: UInt16, payload: CBOR) throws {
        guard let t = MessageType(rawValue: rawType) else { throw RelayError(.unsupportedSchema, "unknown message type") }
        guard let spec = fields(for: t) else { throw RelayError(.unsupportedSchema, "type \(t) has no MIP-1 schema") }
        guard let m = payload.mapValue else { throw RelayError(.invalidObject, "payload not a map") }
        for k in m.keys {
            guard let ku = k.uintValue else { throw RelayError(.invalidObject, "payload key type") }
            if ku <= 127 { if spec[Int(ku)] == nil { throw RelayError(.unsupportedSchema, "unknown payload key \(ku)") } }
            else if ku > 255 { throw RelayError(.invalidObject, "payload key \(ku) outside registry") }
        }
        for (k, kind) in spec {
            guard let v = m[.int(k)] else { throw RelayError(.invalidObject, "missing payload field \(k)") }
            guard check(v, kind) else { throw RelayError(.invalidObject, "field \(k) violates schema") }
        }
        try crossChecks(t, payload)
    }

    static func isASCIIText(_ s: String) -> Bool { s.utf8.allSatisfy { ($0 >= 0x20 && $0 <= 0x7e) || $0 == 0x0a } }

    static func check(_ v: CBOR, _ k: SK) -> Bool {
        switch k {
        case .uint(let max): if let u = v.uintValue { return u <= max }; return false
        case .uintRange(let lo, let hi): if let u = v.uintValue { return u >= lo && u <= hi }; return false
        case .int64: return v.intValue != nil
        case .int8Range(let lo, let hi): if let i = v.intValue { return i >= lo && i <= hi }; return false
        case .bool: return v.boolValue != nil
        case .null: return v.isNull
        case .bstr(let lo, let hi): if let b = v.bytesValue { return b.count >= lo && b.count <= hi }; return false
        case .tstr(let lo, let hi): if let s = v.textValue { return s.utf8.count >= lo && s.utf8.count <= hi && isASCIIText(s) }; return false
        case .array(let e, let lo, let hi):
            guard let a = v.arrayValue, a.count >= lo, a.count <= hi else { return false }
            return a.allSatisfy { check($0, e) }
        case .sortedArray(let e, let lo, let hi):
            guard let a = v.arrayValue, a.count >= lo, a.count <= hi, a.allSatisfy({ check($0, e) }) else { return false }
            func key(_ x: CBOR) -> Data? { x.bytesValue ?? x.arrayValue?.first?.bytesValue ?? x.uintValue.map { Data(withUnsafeBytes(of: $0.bigEndian) { Data($0) }) } }
            let keys = a.compactMap(key)
            guard keys.count == a.count else { return false }
            for i in 1..<max(keys.count, 1) where !keys[i - 1].lexicographicallyPrecedes(keys[i]) { return false }
            return true
        case .tuple(let ks):
            guard let a = v.arrayValue, a.count == ks.count else { return false }
            return zip(a, ks).allSatisfy { check($0, $1) }
        case .nullable(let e): return v.isNull || check(v, e)
        case .map: return v.mapValue != nil
        case .epoch: return (try? Epoch(cbor: v)) != nil
        case .scope:
            guard v.mapValue?.count == 2, let id = v[0]?.bytesValue, id.count == 32, let ents = v[1] else { return false }
            return check(ents, .sortedArray(.bstr(32, 32), 0, 32))
        case .evalContext:
            guard v.mapValue?.count == 5, let sc = v[0], check(sc, .scope), let ep = v[1], check(ep, .epoch),
                  let tc = v[2]?.uintValue, tc <= 2, v[3]?.uintValue != nil, let tp = v[4]?.bytesValue, tp.count == 32 else { return false }
            return true
        case .fixedPoint:
            guard let a = v.arrayValue, a.count == 2, let c = a[0].intValue, let e = a[1].intValue, (-9...9).contains(e) else { return false }
            if c == 0 { return e == 0 }
            return c % 10 != 0 || e == 9
        case .typedValue:
            guard let a = v.arrayValue, a.count == 2, let t = a[0].uintValue else { return false }
            switch t {
            case 0: return a[1].boolValue != nil
            case 1: return a[1].intValue != nil
            case 2: return check(a[1], .fixedPoint)
            case 3: return check(a[1], .tstr(0, 128))
            case 4: return check(a[1], .bstr(0, 256))
            default: return false
            }
        case .expression:
            guard let a = v.arrayValue, a.count >= 2, let op = a[0].uintValue, op <= 255, let nid = a[1].bytesValue, nid.count == 16 else { return false }
            return true
        case .refList: return check(v, .sortedArray(.bstr(32, 32), 0, 64))
        case .emptyArray: return v.arrayValue?.isEmpty == true
        }
    }

    /// Cross-field checks that do not fit the declarative table.
    static func crossChecks(_ t: MessageType, _ p: CBOR) throws {
        switch t {
        case .coverageAttestation:
            // gaps sorted, non-overlapping, start<end
            var prevEnd: UInt64 = 0; var first = true
            for g in p[7]?.arrayValue ?? [] {
                guard let a = g.arrayValue, let s = a[0].uintValue, let e = a[1].uintValue, s < e || s == e else { throw RelayError(.invalidObject, "gap") }
                if !first && s < prevEnd { throw RelayError(.invalidObject, "gaps overlap/unsorted") }
                prevEnd = e; first = false
            }
        case .hello:
            for ver in p[0]?.arrayValue ?? [] {
                let a = ver.arrayValue!; if a[1].uintValue! > a[2].uintValue! { throw RelayError(.invalidObject, "version range") }
            }
            _ = try Capabilities.validateHello(coarse: p[3]!.uintValue!)
        case .capabilities:
            try Capabilities.validateCapabilitiesPayload(p)
        default: break
        }
    }
}
