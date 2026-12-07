import Foundation

/// Per-object transmission state. `carriedBy` is observed provenance (which links reported the record stored);
/// it is never a delivery guarantee and never a trust input.
public struct OutboxEntry: Sendable {
    public let objectID: Data
    public let record: Data
    public let urgency: Urgency
    public internal(set) var carriedBy: [String] = []
    public internal(set) var failedOn: Set<String> = []
    /// Set once something outside the outbox (a signed receipt) shows the record no longer needs sending.
    public internal(set) var settled = false
}

/// Chooses which links carry which records.
///
/// - urgent: every usable link at once (redundancy beats efficiency for emergencies).
/// - normal: one best link (fastest, unmetered first) until one stores it.
/// - bulk: only fast, unmetered links.
/// A record is never re-sent on a link that already stored it, and stops entirely once settled.
public struct LinkPolicy: Sendable {
    public var bulkMinimumBandwidth: BandwidthClass = .medium
    public init() {}

    func eligible(_ link: Link, entry: OutboxEntry) -> Bool {
        guard link.isUp,
              !entry.carriedBy.contains(link.id), !entry.failedOn.contains(link.id),
              entry.record.count <= link.capabilities.maxRecordBytes else { return false }
        if entry.urgency == .bulk {
            return link.capabilities.bandwidth >= bulkMinimumBandwidth && !link.capabilities.metered
        }
        return true
    }

    func rank(_ a: Link, _ b: Link) -> Bool {
        let (x, y) = (a.capabilities, b.capabilities)
        if x.metered != y.metered { return !x.metered }
        if x.bandwidth != y.bandwidth { return x.bandwidth > y.bandwidth }
        return a.id < b.id
    }

    /// Links to attempt for this entry on this pass.
    public func targets(for entry: OutboxEntry, links: [Link]) -> [Link] {
        guard !entry.settled else { return [] }
        let usable = links.filter { eligible($0, entry: entry) }.sorted(by: rank)
        switch entry.urgency {
        case .urgent: return usable
        case .normal, .bulk: return entry.carriedBy.isEmpty ? Array(usable.prefix(1)) : []
        }
    }
}

public final class Outbox {
    public private(set) var entries: [Data: OutboxEntry] = [:]
    private var order: [Data] = []
    public var policy: LinkPolicy
    public var links: [Link]

    public init(links: [Link], policy: LinkPolicy = LinkPolicy()) { self.links = links; self.policy = policy }

    /// Idempotent by object ID.
    public func enqueue(objectID: Data, record: Data, urgency: Urgency) {
        guard entries[objectID] == nil else { return }
        entries[objectID] = OutboxEntry(objectID: objectID, record: record, urgency: urgency)
        order.append(objectID)
    }

    /// Call when a verified receipt shows the record is already where it needs to be.
    public func settle(_ objectID: Data) { entries[objectID]?.settled = true }

    public var pending: [OutboxEntry] { order.compactMap { entries[$0] }.filter { !$0.settled } }

    /// One dispatch pass. Urgent first, then normal, then bulk; stable within a class. Returns attempts made.
    @discardableResult
    public func tick() -> Int {
        var attempts = 0
        let ranked = order.enumerated().sorted {
            let (a, b) = (entries[$0.element]!.urgency, entries[$1.element]!.urgency)
            return a != b ? a > b : $0.offset < $1.offset
        }
        for id in ranked.map(\.element) {
            guard var e = entries[id] else { continue }
            for link in policy.targets(for: e, links: links) {
                attempts += 1
                switch link.send(objectID: e.objectID, record: e.record) {
                case .stored: e.carriedBy.append(link.id)
                case .failed: e.failedOn.insert(link.id)
                case .deferred: break
                }
            }
            entries[id] = e
        }
        return attempts
    }
}
