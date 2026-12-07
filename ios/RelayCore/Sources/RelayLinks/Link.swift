import Foundation

/// A way to move signed records between devices. The transport never decides trust: every record is verified by the
/// receiver, so links are interchangeable and a record may travel on several of them.
public enum LinkKind: String, Sendable, Codable, CaseIterable {
    case ble, wifiLAN, internet
}

public enum BandwidthClass: Int, Sendable, Comparable, Codable {
    case low = 0, medium = 1, high = 2
    public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
}

/// What a link can do right now. Values come from the link implementation, never from the peer.
public struct LinkCapabilities: Sendable, Equatable {
    public var kind: LinkKind
    public var bandwidth: BandwidthClass
    /// True when the link reaches a gateway (e.g. cloud) rather than a nearby peer.
    public var viaGateway: Bool
    public var metered: Bool
    /// Largest record the link accepts in one send.
    public var maxRecordBytes: Int

    public init(kind: LinkKind, bandwidth: BandwidthClass, viaGateway: Bool = false, metered: Bool = false, maxRecordBytes: Int = 65_536) {
        self.kind = kind; self.bandwidth = bandwidth; self.viaGateway = viaGateway
        self.metered = metered; self.maxRecordBytes = maxRecordBytes
    }
}

/// Result of handing one record to a link. `stored` means the far side durably holds it (link-level proof only).
public enum LinkSendResult: Sendable, Equatable {
    case stored
    case deferred   // link busy or temporarily down: try again later
    case failed     // permanent for this record on this link
}

public protocol Link: AnyObject {
    var id: String { get }
    var capabilities: LinkCapabilities { get }
    var isUp: Bool { get }
    func send(objectID: Data, record: Data) -> LinkSendResult
}

public enum Urgency: Int, Sendable, Comparable, Codable {
    case bulk = 0, normal = 1, urgent = 2
    public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
}
