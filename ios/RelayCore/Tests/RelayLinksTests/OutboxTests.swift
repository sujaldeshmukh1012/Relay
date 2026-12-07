import XCTest
@testable import RelayLinks

/// Category: simulated transport (no real radios). Links are scripted; "stored" means the fake peer kept the record.
final class SimLink: Link {
    let id: String
    var capabilities: LinkCapabilities
    var isUp = true
    /// Records the far side durably holds, keyed by object ID (dedupe like a real store).
    private(set) var remote: [Data: Data] = [:]
    private(set) var sends = 0
    var dropNext = 0   // simulate transient loss: answer .deferred
    init(_ id: String, _ caps: LinkCapabilities) { self.id = id; capabilities = caps }
    func send(objectID: Data, record: Data) -> LinkSendResult {
        sends += 1
        if dropNext > 0 { dropNext -= 1; return .deferred }
        remote[objectID] = record
        return .stored
    }
}

final class OutboxTests: XCTestCase {
    func oid(_ n: UInt8) -> Data { Data(repeating: n, count: 32) }
    func rec(_ n: Int) -> Data { Data(repeating: 0xAB, count: n) }
    let ble = LinkCapabilities(kind: .ble, bandwidth: .low, maxRecordBytes: 1024)
    let wifi = LinkCapabilities(kind: .wifiLAN, bandwidth: .high)
    let net = LinkCapabilities(kind: .internet, bandwidth: .high, viaGateway: true)

    func testUrgentGoesEverywhereOnce() {
        let (b, w, n) = (SimLink("ble", ble), SimLink("wifi", wifi), SimLink("net", net))
        let o = Outbox(links: [b, w, n])
        o.enqueue(objectID: oid(1), record: rec(200), urgency: .urgent)
        o.tick(); o.tick()
        XCTAssertEqual([b, w, n].map(\.sends), [1, 1, 1])
        XCTAssertEqual(Set(o.entries[oid(1)]!.carriedBy), ["ble", "wifi", "net"])
    }
    func testNormalUsesOneBestLinkThenStops() {
        let (b, w) = (SimLink("ble", ble), SimLink("wifi", wifi))
        let o = Outbox(links: [b, w])
        o.enqueue(objectID: oid(2), record: rec(100), urgency: .normal)
        o.tick(); o.tick()
        XCTAssertEqual(w.sends, 1); XCTAssertEqual(b.sends, 0)
    }
    func testNormalPrefersUnmeteredOverFaster() {
        var metered = net; metered.metered = true
        let (m, b) = (SimLink("cell", metered), SimLink("ble", ble))
        let o = Outbox(links: [m, b])
        o.enqueue(objectID: oid(3), record: rec(100), urgency: .normal)
        o.tick()
        XCTAssertEqual(b.sends, 1); XCTAssertEqual(m.sends, 0)
    }
    func testBulkWaitsForFastUnmeteredLink() {
        let (b, w) = (SimLink("ble", ble), SimLink("wifi", wifi))
        w.isUp = false
        let o = Outbox(links: [b, w])
        o.enqueue(objectID: oid(4), record: rec(512), urgency: .bulk)
        o.tick(); o.tick()
        XCTAssertEqual(b.sends, 0, "bulk must not use the slow link")
        w.isUp = true
        o.tick()
        XCTAssertEqual(w.remote.count, 1)
    }
    func testOversizeRecordSkipsSmallLink() {
        let b = SimLink("ble", ble)
        let o = Outbox(links: [b])
        o.enqueue(objectID: oid(5), record: rec(4096), urgency: .urgent)
        o.tick()
        XCTAssertEqual(b.sends, 0)
    }
    func testSettledStopsSending() {
        let b = SimLink("ble", ble); b.isUp = false
        let o = Outbox(links: [b])
        o.enqueue(objectID: oid(6), record: rec(50), urgency: .urgent)
        o.tick(); o.settle(oid(6)); b.isUp = true; o.tick()
        XCTAssertEqual(b.sends, 0); XCTAssertTrue(o.pending.isEmpty)
    }
    func testEnqueueIsIdempotent() {
        let b = SimLink("ble", ble)
        let o = Outbox(links: [b])
        for _ in 0..<5 { o.enqueue(objectID: oid(7), record: rec(50), urgency: .urgent) }
        o.tick(); o.tick()
        XCTAssertEqual(b.sends, 1)
    }
    func testUrgentDispatchedBeforeBulk() {
        final class Order: Link {
            let id = "w"; let capabilities = LinkCapabilities(kind: .wifiLAN, bandwidth: .high); var isUp = true
            var seen: [Data] = []
            func send(objectID: Data, record: Data) -> LinkSendResult { seen.append(objectID); return .stored }
        }
        let l = Order()
        let o = Outbox(links: [l])
        o.enqueue(objectID: oid(8), record: rec(10), urgency: .bulk)
        o.enqueue(objectID: oid(9), record: rec(10), urgency: .urgent)
        o.tick()
        XCTAssertEqual(l.seen, [oid(9), oid(8)])
    }

    /// Flapping infrastructure: BLE drops, Wi-Fi appears, internet is cut and restored, transient loss throughout.
    /// Invariant: every record ends up on at least one far side exactly once per link, none lost, urgent redundant.
    func testFlappingLinksEveryRecordArrives() {
        let (b, w, n) = (SimLink("ble", ble), SimLink("wifi", wifi), SimLink("net", net))
        let o = Outbox(links: [b, w, n])
        var rng = SystemRandomNumberGenerator()
        let ids = (1...40).map { oid(UInt8($0)) }
        for (i, id) in ids.enumerated() { o.enqueue(objectID: id, record: rec(100 + i), urgency: i % 5 == 0 ? .urgent : (i % 3 == 0 ? .bulk : .normal)) }
        for step in 0..<200 {
            b.isUp = Bool.random(using: &rng); w.isUp = step > 60 && step < 120; n.isUp = step < 40 || step > 150
            if step % 7 == 0 { b.dropNext = 2 }
            o.tick()
        }
        // Final heal: everything up.
        [b, w, n].forEach { $0.isUp = true }
        for _ in 0..<10 { o.tick() }
        for id in ids {
            let e = o.entries[id]!
            XCTAssertFalse(e.carriedBy.isEmpty, "lost \(id.hex)")
            XCTAssertEqual(e.carriedBy.count, Set(e.carriedBy).count, "duplicate carry on one link")
            let onFar = [b, w, n].filter { $0.remote[id] != nil }.count
            XCTAssertEqual(onFar, e.carriedBy.count, "provenance must match what links actually hold")
        }
        for id in ids where o.entries[id]!.urgency == .urgent {
            XCTAssertEqual(o.entries[id]!.carriedBy.count, 3, "urgent records go on every link")
        }
        for id in ids where o.entries[id]!.urgency == .bulk {
            XCTAssertFalse(o.entries[id]!.carriedBy.contains("ble"), "bulk never uses the slow link")
        }
    }
}

private extension Data { var hex: String { map { String(format: "%02x", $0) }.joined() } }
