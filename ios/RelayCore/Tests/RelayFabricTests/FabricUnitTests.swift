import XCTest
@testable import RelayProtocol
@testable import RelayFabric

/// Category: unit (frame, CRC, segmentation, credit, reassembly).
final class FabricUnitTests: XCTestCase {
    let oid = Data(repeating: 7, count: 32), tid = Data(repeating: 8, count: 16)
    func frame(off: UInt32, len: Int, total: UInt32, flags: UInt8? = nil, byte: UInt8 = 1) -> FabricFrame {
        var f: UInt8 = flags ?? 0
        if flags == nil { if off == 0 { f |= 1 }; if off + UInt32(len) == total { f |= 2 } }
        return FabricFrame(flags: f, sessionID: 9, transferID: tid, objectID: oid, total: total, offset: off, payload: Data(repeating: byte, count: len))
    }

    func testCRC32CKnownAnswers() {
        XCTAssertEqual(CRC32C.checksum(Data("123456789".utf8)), 0xe3069283)
        XCTAssertEqual(CRC32C.checksum(Data()), 0)
        XCTAssertEqual(CRC32C.checksum(Data(repeating: 0, count: 32)), 0x8a9136aa)   // RFC 3720 B.4 vector
        XCTAssertEqual(CRC32C.checksum(Data(repeating: 0xff, count: 32)), 0x62a8ab43)
    }
    func testFrameRoundTripAndEveryRejection() throws {
        let f = frame(off: 0, len: 64, total: 200)
        let enc = f.encode()
        XCTAssertEqual(enc.count, 70 + 64 + 32)
        XCTAssertEqual(try FabricFrame.decode(enc, maxRecord: 4096), f)
        func code(_ d: Data, max: Int = 4096) -> RelayErrorCode? { do { _ = try FabricFrame.decode(d, maxRecord: max); return nil } catch { return (error as? RelayError)?.code } }
        for i in 0..<enc.count {  // any single corrupted byte is rejected, never accepted as-is
            var b = enc; b[i] ^= 0x01
            XCTAssertNotNil(code(b), "byte \(i)")
        }
        XCTAssertEqual(code(enc.dropLast()), .fragmentIntegrityFailed)
        XCTAssertEqual(code(Data(enc.prefix(60))), .fragmentIntegrityFailed)
        XCTAssertEqual(code(enc, max: 100), .objectTooLarge)
        var reserved = f; reserved.flags |= 0x08
        XCTAssertEqual(code(reserved.encode()), .invalidObject, "flag bits 3-7 must be zero")
        XCTAssertEqual(code(frame(off: 64, len: 64, total: 200, flags: 0x01).encode()), .fragmentIntegrityFailed, "FIRST only at offset 0")
        XCTAssertEqual(code(frame(off: 0, len: 64, total: 200, flags: 0x03).encode()), .fragmentIntegrityFailed, "FINAL only at the end")
        XCTAssertEqual(code(frame(off: 160, len: 64, total: 200).encode()), .fragmentIntegrityFailed, "offset+length > total")
        XCTAssertNil(code(frame(off: 136, len: 64, total: 200).encode()))
        XCTAssertNil(code(FabricFrame(flags: 0x07, sessionID: 1, transferID: tid, objectID: oid, total: 64, offset: 0, payload: Data(repeating: 1, count: 64)).encode()), "FIRST|FINAL|RETRANSMIT")
    }
    func testSegmentationAtManyATTSizesAndReassembly() throws {
        for att in [20, 23, 27, 100, 185, 247, 512] {
            for size in [1, 14, 15, 16, 70, 166, 500, 1500] {
                let value = Data((0..<size).map { UInt8($0 & 0xff) })
                if (size + att - 6) / (att - 5) > 255 { continue }
                let segs = try BLESegmenter.segment(value, attValueLength: att, frameSequence: 513)
                XCTAssertTrue(segs.allSatisfy { $0.count <= att })
                XCTAssertEqual(segs.count, max(1, (size + att - 6) / (att - 5)))
                let r = SegmentReassembler(); var out: Data?
                for s in segs { if case .complete(let d) = r.accept(s) { out = d } }
                XCTAssertEqual(out, value, "att=\(att) size=\(size)")
            }
        }
        XCTAssertThrowsError(try BLESegmenter.segment(Data(count: 10), attValueLength: 19, frameSequence: 0), "ATT value length below 20 is unsupported")
        XCTAssertThrowsError(try BLESegmenter.segment(Data(count: 255 * 15 + 1), attValueLength: 20, frameSequence: 0))
        var s = SegmentSender(); for _ in 0..<65536 { _ = try s.segments(for: Data([1]), attValueLength: 20) }
        XCTAssertEqual(s.nextSequence, 0, "frame_sequence wraps modulo 65536")
    }
    func testReassemblerDiscardsOnlyBrokenValue() throws {
        let a = try BLESegmenter.segment(Data(repeating: 1, count: 60), attValueLength: 20, frameSequence: 1)
        let b = try BLESegmenter.segment(Data(repeating: 2, count: 60), attValueLength: 20, frameSequence: 2)
        let r = SegmentReassembler()
        XCTAssertEqual(r.accept(a[0]), .incomplete)
        XCTAssertEqual(r.accept(a[2]), .discarded("missing/out-of-order segment"))              // missing segment 1
        XCTAssertEqual(r.accept(a[3]), .discarded("missing/out-of-order segment"))
        var out: Data?; for s in b { if case .complete(let d) = r.accept(s) { out = d } }
        XCTAssertEqual(out, Data(repeating: 2, count: 60), "next value assembles normally")
        // duplicate segment, wrong sequence mid-value, bad flags/counts
        XCTAssertEqual(r.accept(a[0]), .incomplete); XCTAssertEqual(r.accept(a[0]), .incomplete, "second FIRST restarts the value")
        XCTAssertEqual(r.accept(b[1]), .discarded("missing/out-of-order segment"))
        XCTAssertEqual(r.accept(Data([5, 0, 0, 0, 1, 9])), .discarded("bad header"))          // reserved flag bits
        XCTAssertEqual(r.accept(Data([1, 0, 0, 0, 0, 9])), .discarded("bad header"))          // count 0
        XCTAssertEqual(r.accept(Data([0, 0, 0, 1, 2, 9])), .discarded("bad header"))          // FIRST flag missing at index 0? idx=1 w/o LAST flag
        XCTAssertEqual(r.accept(Data([1, 0, 0])), .discarded("short segment"))
        XCTAssertGreaterThan(r.discardedValues, 4)
    }
    func testCreditRules() throws {
        var send = SendCredit()
        XCTAssertThrowsError(try send.consume(1)) { XCTAssertEqual(($0 as? RelayError)?.code, .flowControlViolation) }
        send.raise(to: 100); try send.consume(64); XCTAssertEqual(send.available, 36)
        XCTAssertThrowsError(try send.consume(37)); send.raise(to: 100); XCTAssertEqual(send.available, 36, "repeated cumulative credit is ignored")
        var recv = ReceiveCredit(); XCTAssertThrowsError(try recv.consume(1))
        recv.raise(to: 100); try recv.consume(70); XCTAssertEqual(recv.outstanding, 30); XCTAssertThrowsError(try recv.consume(31))
        // status codec
        let st = CreditStatus(sessionID: 5, creditBytes: 1024, maxConcurrent: 1, acks: [TransferAckEntry(transferID: tid, contiguousOffset: 64, missing: [100..<120, 150..<151])])
        XCTAssertEqual(try CreditStatus.decode(st.encode()), st)
        let unsorted = CreditStatus(sessionID: 5, creditBytes: 0, maxConcurrent: 1, acks: [TransferAckEntry(transferID: tid, contiguousOffset: 0, missing: [10..<20, 15..<30])])
        XCTAssertThrowsError(try CreditStatus.decode(unsorted.encode()), "overlapping missing ranges")
        XCTAssertEqual(CreditStatus(sessionID: 1, creditBytes: 0, maxConcurrent: 1, acks: []).encode().hex, "a4000101000201 0380".replacingOccurrences(of: " ", with: ""))
    }
    func testInboundTransferOverlapAndContiguity() throws {
        let t = InboundTransfer(objectID: oid, transferID: tid, total: 200)
        let f1 = frame(off: 0, len: 64, total: 200), f3 = frame(off: 136, len: 64, total: 200)
        XCTAssertEqual(try t.newByteCount(f3), 64); t.store(f3)
        XCTAssertEqual(t.contiguous, 0); XCTAssertEqual(t.missingRanges(), [0..<136])
        XCTAssertEqual(try t.newByteCount(f1), 64); t.store(f1)
        XCTAssertEqual(t.contiguous, 64); XCTAssertEqual(t.missingRanges(), [64..<136])
        XCTAssertEqual(try t.newByteCount(f1), 0, "exact duplicate is idempotent")
        let overlapSame = frame(off: 32, len: 64, total: 200)
        XCTAssertEqual(try t.newByteCount(overlapSame), 32, "overlap allowed only with matching bytes; only new bytes counted")
        XCTAssertThrowsError(try t.newByteCount(frame(off: 32, len: 64, total: 200, byte: 9))) { XCTAssertEqual(($0 as? RelayError)?.code, .fragmentIntegrityFailed) }
        t.store(overlapSame); t.store(frame(off: 96, len: 40, total: 200)); XCTAssertTrue(t.isComplete)
        let restored = InboundTransfer(objectID: oid, transferID: tid, total: 200, restoredPrefix: Data(repeating: 1, count: 64))
        XCTAssertEqual(restored.durableContiguous, 64); XCTAssertEqual(restored.missingRanges(), [64..<200])
    }
    func testRangeSet() {
        var r = RangeSet(); r.insert(10..<20); r.insert(30..<40); r.insert(20..<30)
        XCTAssertEqual(r.ranges, [10..<40]); XCTAssertEqual(r.contiguousFromZero, 0)
        r.insert(0..<10); XCTAssertEqual(r.contiguousFromZero, 40); XCTAssertEqual(r.missing(upTo: 50), [40..<50])
        r.remove(5..<15); XCTAssertEqual(r.ranges, [0..<5, 15..<40])
    }
    func testSimulatedLinkEnforcesAttLength() throws {
        let p = SimulatedLinkPair(attValueLength: 20)
        XCTAssertThrowsError(try p.a.write(.control, Data(count: 21)))
        XCTAssertNoThrow(try p.a.write(.control, Data(count: 20)))
    }
}
