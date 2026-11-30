import Foundation
import RelayProtocol

public enum CRC32C {
    private static let table: [UInt32] = (0..<256).map { i -> UInt32 in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? (c >> 1) ^ 0x82f63b78 : c >> 1 }
        return c
    }
    public static func checksum(_ d: Data) -> UInt32 {
        var c: UInt32 = 0xffff_ffff
        for b in d { c = table[Int((c ^ UInt32(b)) & 0xff)] ^ (c >> 8) }
        return ~c
    }
}

/// Fabric frame: 70-byte big-endian header, payload, payload_sha256[32] (PROTOCOL_CONSTANTS section 11).
public struct FabricFrame: Equatable, Sendable {
    public static let headerLength = 70
    public static let flagFirst: UInt8 = 0x01, flagFinal: UInt8 = 0x02, flagRetransmit: UInt8 = 0x04

    public var flags: UInt8
    public var sessionID: UInt32
    public var transferID: Data   // 16
    public var objectID: Data     // 32
    public var total: UInt32
    public var offset: UInt32
    public var payload: Data

    public init(flags: UInt8, sessionID: UInt32, transferID: Data, objectID: Data, total: UInt32, offset: UInt32, payload: Data) {
        self.flags = flags; self.sessionID = sessionID; self.transferID = transferID; self.objectID = objectID
        self.total = total; self.offset = offset; self.payload = payload
    }

    static func be32(_ v: UInt32) -> Data { Data([UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]) }
    static func rd32(_ b: [UInt8], _ i: Int) -> UInt32 { (UInt32(b[i]) << 24) | (UInt32(b[i + 1]) << 16) | (UInt32(b[i + 2]) << 8) | UInt32(b[i + 3]) }

    public var headerWithoutCRC: Data {
        var h = Data()
        h.append(RelayConstants.fabricMagic); h.append(RelayConstants.frameVersion); h.append(flags)
        h.append(Self.be32(sessionID)); h.append(transferID); h.append(objectID)
        h.append(Self.be32(total)); h.append(Self.be32(offset))
        h.append(UInt8(payload.count >> 8)); h.append(UInt8(payload.count & 0xff))
        return h
    }

    public func encode() -> Data {
        var d = headerWithoutCRC
        d.append(Self.be32(CRC32C.checksum(d)))
        d.append(payload)
        d.append(Hash.sha256(payload))
        return d
    }

    /// Decode and validate. `maxRecord` is the negotiated max_object_record; `total` is checked before anything is allocated.
    public static func decode(_ data: Data, maxRecord: Int) throws -> FabricFrame {
        let b = [UInt8](data)
        guard b.count >= headerLength + 32 else { throw RelayError(.fragmentIntegrityFailed, "frame too short") }
        guard Data(b[0..<2]) == RelayConstants.fabricMagic, b[2] == RelayConstants.frameVersion else { throw RelayError(.invalidObject, "bad magic/version") }
        guard b[3] & ~(flagFirst | flagFinal | flagRetransmit) == 0 else { throw RelayError(.invalidObject, "reserved flag bits") }
        guard CRC32C.checksum(Data(b[0..<66])) == rd32(b, 66) else { throw RelayError(.fragmentIntegrityFailed, "header CRC-32C") }
        let length = (Int(b[64]) << 8) | Int(b[65])
        guard b.count == headerLength + length + 32 else { throw RelayError(.fragmentIntegrityFailed, "length != received payload bytes") }
        let total = rd32(b, 56), offset = rd32(b, 60)
        guard Int(total) <= maxRecord else { throw RelayError(.objectTooLarge, "total \(total) > \(maxRecord)") }
        guard total > 0, UInt64(offset) + UInt64(length) <= UInt64(total), length > 0 else { throw RelayError(.fragmentIntegrityFailed, "offset+length > total") }
        let payload = Data(b[headerLength..<(headerLength + length)])
        guard Hash.sha256(payload) == Data(b[(headerLength + length)...]) else { throw RelayError(.fragmentIntegrityFailed, "payload SHA-256") }
        let first = b[3] & flagFirst != 0, final = b[3] & flagFinal != 0
        guard first == (offset == 0), final == (UInt64(offset) + UInt64(length) == UInt64(total)) else {
            throw RelayError(.fragmentIntegrityFailed, "FIRST/FINAL flags disagree with offset")
        }
        return FabricFrame(flags: b[3], sessionID: rd32(b, 4), transferID: Data(b[8..<24]), objectID: Data(b[24..<56]),
                           total: total, offset: offset, payload: payload)
    }
}

// MARK: - BLE segmentation (constants section 11)

public enum BLESegmenter {
    /// Split `value` into GATT values of at most `attValueLength` bytes, each with the 5-byte segment header.
    public static func segment(_ value: Data, attValueLength: Int, frameSequence: UInt16) throws -> [Data] {
        guard attValueLength >= RelayConstants.minATTValueLength else { throw RelayError(.limitExceeded, "ATT value length < 20") }
        let cap = attValueLength - RelayConstants.segmentHeaderLength
        let count = max(1, (value.count + cap - 1) / cap)
        guard count <= 255 else { throw RelayError(.limitExceeded, "value needs \(count) segments") }
        var out = [Data]()
        for i in 0..<count {
            let lo = i * cap, hi = min(value.count, lo + cap)
            var s = Data([(i == 0 ? 1 : 0) | (i == count - 1 ? 2 : 0), UInt8(frameSequence >> 8), UInt8(frameSequence & 0xff), UInt8(i), UInt8(count)])
            s.append(value.subdata(in: (value.startIndex + lo)..<(value.startIndex + hi)))
            out.append(s)
        }
        return out
    }
}

/// Per characteristic/direction sender state: frame_sequence starts at 0 and wraps modulo 65536.
public struct SegmentSender: Sendable {
    public private(set) var nextSequence: UInt16 = 0
    public init() {}
    public mutating func segments(for value: Data, attValueLength: Int) throws -> [Data] {
        let s = try BLESegmenter.segment(value, attValueLength: attValueLength, frameSequence: nextSequence)
        nextSequence &+= 1
        return s
    }
}

/// At most one segmented value is in assembly per characteristic/direction.
public final class SegmentReassembler {
    public enum Result: Equatable { case incomplete, complete(Data), discarded(String) }
    private var seq: UInt16 = 0
    private var count = 0
    private var nextIndex = 0
    private var buffer = Data()
    private var active = false
    public private(set) var discardedValues = 0
    public init() {}

    public func accept(_ seg: Data) -> Result {
        let b = [UInt8](seg)
        guard b.count >= RelayConstants.segmentHeaderLength else { return drop("short segment") }
        let flags = b[0], sq = (UInt16(b[1]) << 8) | UInt16(b[2]), idx = Int(b[3]), cnt = Int(b[4])
        guard flags & ~0x03 == 0, cnt >= 1, idx < cnt, (flags & 1 != 0) == (idx == 0), (flags & 2 != 0) == (idx == cnt - 1) else { return drop("bad header") }
        if idx == 0 {
            if active { discardedValues += 1 } // an older incomplete value is discarded
            active = true; seq = sq; count = cnt; nextIndex = 0; buffer = Data()
        } else {
            guard active, sq == seq, cnt == count, idx == nextIndex else { return drop("missing/out-of-order segment") }
        }
        buffer.append(contentsOf: b[5...])
        nextIndex = idx + 1
        if nextIndex == count { active = false; return .complete(buffer) }
        return .incomplete
    }
    private func drop(_ why: String) -> Result { active = false; buffer = Data(); discardedValues += 1; return .discarded(why) }
}

// MARK: - Credit / status (constants section 11)

public struct TransferAckEntry: Equatable, Sendable {
    public var transferID: Data
    public var contiguousOffset: UInt32
    /// `[start,end)` ranges, sorted and non-overlapping.
    public var missing: [Range<UInt32>]
    public init(transferID: Data, contiguousOffset: UInt32, missing: [Range<UInt32>]) { self.transferID = transferID; self.contiguousOffset = contiguousOffset; self.missing = missing }
}

public struct CreditStatus: Equatable, Sendable {
    public var sessionID: UInt32
    public var creditBytes: UInt64
    public var maxConcurrent: UInt64
    public var acks: [TransferAckEntry]
    public init(sessionID: UInt32, creditBytes: UInt64, maxConcurrent: UInt64, acks: [TransferAckEntry]) {
        self.sessionID = sessionID; self.creditBytes = creditBytes; self.maxConcurrent = maxConcurrent; self.acks = acks
    }
    public var cbor: CBOR {
        .intMap([(0, .uint(UInt64(sessionID))), (1, .uint(creditBytes)), (2, .uint(maxConcurrent)),
                 (3, .array(acks.map { .array([.bytes($0.transferID), .uint(UInt64($0.contiguousOffset)),
                                              .array($0.missing.map { .array([.uint(UInt64($0.lowerBound)), .uint(UInt64($0.upperBound))]) })]) }))])
    }
    public func encode() -> Data { CBOREncoder.encode(cbor) }
    public static func decode(_ d: Data) throws -> CreditStatus {
        let v = try CBORDecoder.decode(d)
        guard v.mapValue?.count == 4, let sid = v[0]?.uintValue, sid <= UInt64(UInt32.max), let credit = v[1]?.uintValue,
              let mc = v[2]?.uintValue, let acks = v[3]?.arrayValue, acks.count <= 32 else { throw RelayError(.invalidObject, "status shape") }
        var entries = [TransferAckEntry]()
        for a in acks {
            guard let t = a.arrayValue, t.count == 3, let tid = t[0].bytesValue, tid.count == 16, let c = t[1].uintValue, c <= UInt64(UInt32.max),
                  let rs = t[2].arrayValue else { throw RelayError(.invalidObject, "status ack") }
            var ranges = [Range<UInt32>](); var prevEnd: UInt64 = 0
            for r in rs {
                guard let p = r.arrayValue, p.count == 2, let s = p[0].uintValue, let e = p[1].uintValue, s < e, e <= UInt64(UInt32.max), s >= prevEnd
                else { throw RelayError(.invalidObject, "missing ranges unsorted/overlapping") }
                ranges.append(UInt32(s)..<UInt32(e)); prevEnd = e
            }
            entries.append(TransferAckEntry(transferID: tid, contiguousOffset: UInt32(c), missing: ranges))
        }
        return CreditStatus(sessionID: UInt32(sid), creditBytes: credit, maxConcurrent: mc, acks: entries)
    }
}

/// Sender-side credit (PROTOCOL_CONSTANTS 14.2): `credit_bytes` is a cumulative, nondecreasing per-session total of
/// first-transmission payload bytes. Initial credit is zero. A lower or repeated value is ignored.
public struct SendCredit: Sendable {
    public private(set) var limit: UInt64 = 0
    public private(set) var firstTimeSent: UInt64 = 0
    public init() {}
    public var available: Int { Int(min(limit - firstTimeSent, UInt64(Int32.max))) }
    public mutating func raise(to credit: UInt64) { if credit > limit { limit = credit } }
    /// First-time bytes only; RETRANSMIT frames never call this.
    public mutating func consume(_ n: Int) throws {
        guard firstTimeSent + UInt64(n) <= limit else { throw RelayError(.flowControlViolation, "first-time bytes would exceed credit (\(available) left)") }
        firstTimeSent += UInt64(n)
    }
}

/// Receiver-side credit: `granted` is the cumulative value advertised; each newly received distinct byte is consumed once.
public struct ReceiveCredit: Sendable {
    public private(set) var granted: Int = 0
    public private(set) var consumed: Int = 0
    public init() {}
    public var outstanding: Int { granted - consumed }
    public mutating func raise(to total: Int) { if total > granted { granted = total } }
    public mutating func consume(_ n: Int) throws {
        guard n <= outstanding else { throw RelayError(.flowControlViolation, "received \(n) new bytes with \(outstanding) credit") }
        consumed += n
    }
}

// MARK: - Byte range bookkeeping

public struct RangeSet: Equatable, Sendable {
    public private(set) var ranges: [Range<UInt32>] = []
    public init() {}
    public mutating func insert(_ r: Range<UInt32>) {
        guard !r.isEmpty else { return }
        var merged = r; var out = [Range<UInt32>]()
        for x in ranges {
            if x.upperBound < merged.lowerBound || x.lowerBound > merged.upperBound { out.append(x) }
            else { merged = min(x.lowerBound, merged.lowerBound)..<max(x.upperBound, merged.upperBound) }
        }
        out.append(merged); out.sort { $0.lowerBound < $1.lowerBound }; ranges = out
    }
    public var contiguousFromZero: UInt32 { if let f = ranges.first, f.lowerBound == 0 { return f.upperBound }; return 0 }
    public func overlapCount(with r: Range<UInt32>) -> UInt32 {
        ranges.reduce(0) { acc, x in let lo = max(x.lowerBound, r.lowerBound), hi = min(x.upperBound, r.upperBound); return acc + (hi > lo ? hi - lo : 0) }
    }
    public func missing(upTo total: UInt32) -> [Range<UInt32>] {
        var out = [Range<UInt32>](); var cursor: UInt32 = 0
        for x in ranges { if x.lowerBound > cursor { out.append(cursor..<min(x.lowerBound, total)) }; cursor = max(cursor, x.upperBound) }
        if cursor < total { out.append(cursor..<total) }
        return out.filter { !$0.isEmpty }
    }
    public mutating func remove(_ r: Range<UInt32>) {
        var out = [Range<UInt32>]()
        for x in ranges {
            if x.upperBound <= r.lowerBound || x.lowerBound >= r.upperBound { out.append(x); continue }
            if x.lowerBound < r.lowerBound { out.append(x.lowerBound..<r.lowerBound) }
            if x.upperBound > r.upperBound { out.append(r.upperBound..<x.upperBound) }
        }
        ranges = out
    }
}
