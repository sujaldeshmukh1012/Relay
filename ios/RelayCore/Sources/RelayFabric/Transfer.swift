import Foundation
import RelayProtocol

/// Receiver-side reassembly of one object transfer.
public final class InboundTransfer {
    public let objectID: Data
    public let transferID: Data
    public let total: Int
    public private(set) var buffer: [UInt8]
    public private(set) var received = RangeSet()
    /// Contiguous prefix that has been checkpointed durably (the only offset ever advertised for resume).
    public private(set) var durableContiguous: UInt32 = 0
    public var lastActivityMs: UInt64 = 0

    public init(objectID: Data, transferID: Data, total: Int, restoredPrefix: Data = Data()) {
        self.objectID = objectID; self.transferID = transferID; self.total = total
        buffer = [UInt8](repeating: 0, count: total)
        if !restoredPrefix.isEmpty, restoredPrefix.count < total {
            for (i, b) in restoredPrefix.enumerated() { buffer[i] = b }
            received.insert(0..<UInt32(restoredPrefix.count)); durableContiguous = UInt32(restoredPrefix.count)
        }
    }

    public var contiguous: UInt32 { received.contiguousFromZero }
    public var isComplete: Bool { Int(contiguous) == total }
    public var record: Data { Data(buffer) }
    public var prefix: Data { Data(buffer[0..<Int(contiguous)]) }
    public func missingRanges() -> [Range<UInt32>] { received.missing(upTo: UInt32(total)) }
    /// Gaps strictly below the highest received byte: frames still in flight beyond it are NOT reported missing.
    public func gapsBelowHighestReceived() -> [Range<UInt32>] {
        guard let hi = received.ranges.last?.upperBound else { return [] }
        return received.missing(upTo: hi)
    }

    /// Bytes of `frame` not already held. Overlap with different bytes aborts (1303).
    public func newByteCount(_ f: FabricFrame) throws -> Int {
        let r = f.offset..<(f.offset + UInt32(f.payload.count))
        let overlap = received.overlapCount(with: r)
        if overlap > 0 {
            for (i, byte) in f.payload.enumerated() {
                let pos = Int(f.offset) + i
                if received.overlapCount(with: UInt32(pos)..<UInt32(pos + 1)) == 1, buffer[pos] != byte {
                    throw RelayError(.fragmentIntegrityFailed, "overlapping bytes differ")
                }
            }
        }
        return f.payload.count - Int(overlap)
    }

    public func store(_ f: FabricFrame) {
        for (i, byte) in f.payload.enumerated() { buffer[Int(f.offset) + i] = byte }
        received.insert(f.offset..<(f.offset + UInt32(f.payload.count)))
    }
    public func markCheckpointed() { durableContiguous = max(durableContiguous, contiguous) }
}

/// Sender-side state for one object.
public final class OutboundTransfer {
    public let objectID: Data
    public let transferID: Data
    public let record: Data
    public var nextOffset: UInt32
    public var retransmitQueue: [Range<UInt32>] = []
    /// Payload bytes for which credit was debited and not yet refunded.
    public var debited = RangeSet()
    public var frameCount = 0
    public var retransmittedBytes = 0
    public var finalSent = false
    public var lastReceiverContiguous: UInt32 = 0
    public init(objectID: Data, transferID: Data, record: Data, startOffset: UInt32) {
        self.objectID = objectID; self.transferID = transferID; self.record = record; nextOffset = min(startOffset, UInt32(record.count))
        lastReceiverContiguous = nextOffset
    }
    public var total: UInt32 { UInt32(record.count) }
}

// MARK: - Abstract transports

public enum Channel: UInt8, Sendable { case control, data, status }
public enum Characteristic: UInt8, Sendable { case control, rx, tx, status }

/// Logical (post-reassembly) message transport used by the session engine.
public protocol Transport: AnyObject {
    var onMessage: ((Channel, Data) -> Void)? { get set }
    var onDisconnect: (() -> Void)? { get set }
    func send(_ channel: Channel, _ message: Data) throws
    func disconnect()
}

/// Attribute-level link: one GATT value at a time, each at most `attValueLength` bytes (no MTU assumption).
public protocol AttributeLink: AnyObject {
    var attValueLength: Int { get }
    var onValue: ((Characteristic, Data) -> Void)? { get set }
    var onDisconnect: (() -> Void)? { get set }
    func write(_ c: Characteristic, _ value: Data) throws
    func disconnect()
}

public enum LinkRole: Sendable { case central, peripheral }

/// Adds the 5-byte BLE segmentation layer on top of an AttributeLink.
public final class SegmentedTransport: Transport {
    public var onMessage: ((Channel, Data) -> Void)?
    public var onDisconnect: (() -> Void)?
    private let link: AttributeLink
    private let role: LinkRole
    private var senders: [Characteristic: SegmentSender] = [:]
    private var assemblers: [Characteristic: SegmentReassembler] = [:]
    public private(set) var segmentsSent = 0, segmentsReceived = 0, bytesSent = 0, bytesReceived = 0

    public init(link: AttributeLink, role: LinkRole) {
        self.link = link; self.role = role
        link.onValue = { [weak self] c, v in self?.receive(c, v) }
        link.onDisconnect = { [weak self] in self?.onDisconnect?() }
    }

    private func outChar(_ ch: Channel) -> Characteristic {
        switch ch { case .control: return .control; case .status: return .status; case .data: return role == .central ? .rx : .tx }
    }
    public func send(_ channel: Channel, _ message: Data) throws {
        let c = outChar(channel)
        var s = senders[c] ?? SegmentSender()
        let segs = try s.segments(for: message, attValueLength: link.attValueLength)
        senders[c] = s
        for seg in segs { try link.write(c, seg); segmentsSent += 1; bytesSent += seg.count }
    }
    private func receive(_ c: Characteristic, _ v: Data) {
        segmentsReceived += 1; bytesReceived += v.count
        let a = assemblers[c] ?? SegmentReassembler(); assemblers[c] = a
        guard case .complete(let value) = a.accept(v) else { return }
        let ch: Channel
        switch c {
        case .control: ch = .control
        case .status: ch = .status
        case .rx: guard role == .peripheral else { return }; ch = .data
        case .tx: guard role == .central else { return }; ch = .data
        }
        onMessage?(ch, value)
    }
    public func disconnect() { link.disconnect() }
    public var discardedValues: Int { assemblers.values.reduce(0) { $0 + $1.discardedValues } }
}

// MARK: - Simulated loopback link (tests only; clearly NOT a physical link)

/// In-memory pair of AttributeLinks. Delivery is queued and driven by `pump()` so tests are deterministic.
/// Fault hooks let tests drop/duplicate/corrupt/reorder values. Everything using it must be labelled "simulated transport".
public final class SimulatedLinkPair {
    public final class End: AttributeLink {
        public let attValueLength: Int
        public var onValue: ((Characteristic, Data) -> Void)?
        public var onDisconnect: (() -> Void)?
        fileprivate weak var pair: SimulatedLinkPair?
        fileprivate let isA: Bool
        public var connected = true
        init(att: Int, isA: Bool) { attValueLength = att; self.isA = isA }
        public func write(_ c: Characteristic, _ value: Data) throws {
            guard connected else { throw RelayError(.communicationInterrupted, "disconnected") }
            guard value.count <= attValueLength else { throw RelayError(.limitExceeded, "value \(value.count) > ATT \(attValueLength)") }
            pair?.enqueue(from: isA, c, value)
        }
        public func disconnect() { pair?.disconnectBoth() }
    }
    public let a: End
    public let b: End
    /// Return nil to drop, or one-or-more values to deliver (duplicate/corrupt/reorder are expressed by the hook).
    public var fault: ((_ fromA: Bool, _ c: Characteristic, _ value: Data, _ index: Int) -> [Data])?
    private var queue: [(toA: Bool, c: Characteristic, v: Data)] = []
    public private(set) var valuesSent = 0, bytesSent = 0
    public var log: [(fromA: Bool, c: Characteristic, count: Int)] = []

    public init(attValueLength: Int) {
        a = End(att: attValueLength, isA: true); b = End(att: attValueLength, isA: false)
        a.pair = self; b.pair = self
    }
    fileprivate func enqueue(from isA: Bool, _ c: Characteristic, _ v: Data) {
        valuesSent += 1; bytesSent += v.count; log.append((isA, c, v.count))
        let outs = fault?(isA, c, v, valuesSent - 1) ?? [v]
        for o in outs { queue.append((toA: !isA, c: c, v: o)) }
    }
    /// Deliver queued values until quiescent (or `maxSteps`). Returns number delivered.
    @discardableResult public func pump(maxSteps: Int = 100_000) -> Int {
        var n = 0
        while !queue.isEmpty && n < maxSteps {
            let m = queue.removeFirst(); n += 1
            let end = m.toA ? a : b
            if end.connected { end.onValue?(m.c, m.v) }
        }
        return n
    }
    public var isIdle: Bool { queue.isEmpty }
    public func disconnectBoth() {
        guard a.connected || b.connected else { return }
        a.connected = false; b.connected = false; queue.removeAll()
        a.onDisconnect?(); b.onDisconnect?()
    }
}
