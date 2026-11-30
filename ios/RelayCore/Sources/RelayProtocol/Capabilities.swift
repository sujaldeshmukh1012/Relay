import Foundation

/// CAPABILITIES payload (PROTOCOL_CONSTANTS section 7) and the registry-bit projection rules.
public struct CapabilitiesInfo: Equatable, Sendable {
    public var deviceID: Data
    public var profileIDs: [UInt16] = [1]
    public var supportedMessageTypes: Data = Capabilities.mip1MessageTypeBitset
    public var supportedTransports: UInt32
    public var availableTransports: UInt32
    public var connectionRoles: UInt8
    public var maxFragmentPayload: UInt16
    public var maxObjectRecord: UInt32 = 4096
    public var maxConnections: UInt8 = 1
    public var operatorBits: Data = Data([0xff, 0xff])
    public var maxNodes: UInt16 = 128
    public var maxDepth: UInt8 = 16
    public var maxObligations: UInt16 = 32
    public var maxDependencies: UInt16 = 64
    public var maxInventoryEntries: UInt16 = 32
    public var cryptoProfiles: UInt16 = 1
    public var storageFlags: UInt16 = 1
    public var intelligenceFlags: UInt16
    public var optionalCapabilities: UInt32
    public var manifestEpoch: UInt64 = 0

    /// Build a manifest whose projections are derived from the registry bits (the only legal construction).
    public init(deviceID: Data, coarse: UInt64, availableTransports: UInt32? = nil, connectionRoles: UInt8? = nil,
                maxFragmentPayload: UInt16 = 64) {
        self.deviceID = deviceID
        optionalCapabilities = UInt32(truncatingIfNeeded: coarse)
        supportedTransports = (optionalCapabilities >> 2) & 0x1f
        self.availableTransports = availableTransports ?? supportedTransports
        self.connectionRoles = connectionRoles ?? UInt8((optionalCapabilities >> 16) & 3)
        intelligenceFlags = UInt16((optionalCapabilities >> 12) & 7)
        self.maxFragmentPayload = maxFragmentPayload
    }

    public var cbor: CBOR {
        .intMap([
            (0, .bytes(deviceID)), (1, .array(profileIDs.sorted().map { .uint(UInt64($0)) })), (2, .bytes(supportedMessageTypes)),
            (3, .uint(UInt64(supportedTransports))), (4, .uint(UInt64(availableTransports))), (5, .uint(UInt64(connectionRoles))),
            (6, .uint(UInt64(maxFragmentPayload))), (7, .uint(UInt64(maxObjectRecord))), (8, .uint(UInt64(maxConnections))),
            (9, .bytes(operatorBits)), (10, .uint(UInt64(maxNodes))), (11, .uint(UInt64(maxDepth))),
            (12, .uint(UInt64(maxObligations))), (13, .uint(UInt64(maxDependencies))), (14, .uint(UInt64(maxInventoryEntries))),
            (15, .uint(UInt64(cryptoProfiles))), (16, .uint(UInt64(storageFlags))), (17, .uint(UInt64(intelligenceFlags))),
            (18, .uint(UInt64(optionalCapabilities))), (19, .uint(manifestEpoch)),
        ])
    }

    public init(payload p: CBOR) throws {
        try PayloadSchema.validate(type: MessageType.capabilities.rawValue, payload: p)
        func u(_ k: Int) -> UInt64 { p[k]!.uintValue! }
        deviceID = p[0]!.bytesValue!
        profileIDs = p[1]!.arrayValue!.map { UInt16($0.uintValue!) }
        supportedMessageTypes = p[2]!.bytesValue!
        supportedTransports = UInt32(u(3)); availableTransports = UInt32(u(4)); connectionRoles = UInt8(u(5))
        maxFragmentPayload = UInt16(u(6)); maxObjectRecord = UInt32(u(7)); maxConnections = UInt8(u(8))
        operatorBits = p[9]!.bytesValue!; maxNodes = UInt16(u(10)); maxDepth = UInt8(u(11)); maxObligations = UInt16(u(12))
        maxDependencies = UInt16(u(13)); maxInventoryEntries = UInt16(u(14)); cryptoProfiles = UInt16(u(15))
        storageFlags = UInt16(u(16)); intelligenceFlags = UInt16(u(17)); optionalCapabilities = UInt32(u(18)); manifestEpoch = u(19)
    }
}

public struct EffectiveLimits: Equatable, Sendable {
    public var maxFragmentPayload: Int
    public var maxObjectRecord: Int
    public var maxNodes: Int, maxDepth: Int, maxObligations: Int, maxDependencies: Int, maxInventoryEntries: Int
    public var maxConnections: Int
}

public enum Capabilities {
    public static let mip1RequiredMessageTypes: [UInt16] =
        MessageType.allCases.filter { $0.mip1Required }.map { $0.rawValue }

    public static func bitset(bits: [Int], byteCount: Int) -> Data {
        var d = [UInt8](repeating: 0, count: byteCount)
        for b in bits { d[b / 8] |= UInt8(1 << (b % 8)) }
        return Data(d)
    }
    /// 97-byte bitset, bit N = message ID N.
    public static var mip1MessageTypeBitset: Data { bitset(bits: mip1RequiredMessageTypes.map(Int.init), byteCount: 97) }
    public static func bitIsSet(_ d: Data, _ n: Int) -> Bool { n / 8 < d.count && (d[d.startIndex + n / 8] >> UInt8(n % 8)) & 1 == 1 }

    /// Registry bits of this iOS build: TP | VP | BLE | BLE_CENTRAL (+ optional AI bits, trusted wall clock).
    public static func iosCoarse(aiLocal: Bool = false, aiCloud: Bool = false, trustedClock: Bool = false) -> UInt64 {
        var c: UInt64 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 16)
        if aiLocal { c |= 1 << 12 }
        if aiCloud { c |= 1 << 14 }
        if trustedClock { c |= 1 << 15 }
        return c
    }

    /// Checks the projection rules of PROTOCOL_CONSTANTS section 7. Throws INVALID_OBJECT on violation.
    public static func checkProjection(optional o: UInt32, helloCoarse: UInt64? = nil, supportedTransports: UInt32? = nil,
                                       availableTransports: UInt32? = nil, connectionRoles: UInt8? = nil,
                                       intelligenceFlags: UInt32? = nil) throws {
        func bad(_ s: String) -> RelayError { RelayError(.invalidObject, s) }
        if let h = helloCoarse, UInt32(truncatingIfNeeded: h) != o { throw bad("optional_capabilities != low32(HELLO coarse)") }
        if o >> 18 != 0 { throw bad("reserved bits 18..31 set") }
        if o & 7 != 7 { throw bad("MIP-1 bits 0,1,2 not all set") }
        let supported = (o >> 2) & 0x1f
        if let s = supportedTransports, s != supported { throw bad("supported_transports != (optional>>2)&0x1F") }
        if let a = availableTransports, a & ~(supportedTransports ?? supported) != 0 { throw bad("available_transports not subset") }
        if let r = connectionRoles, UInt32(r) & ~((o >> 16) & 3) != 0 { throw bad("connection_roles not subset") }
        if let i = intelligenceFlags, i != (o >> 12) & 7 { throw bad("intelligence_flags != (optional>>12)&7") }
    }

    public static func validateHello(coarse: UInt64) throws -> UInt64 {
        if coarse >> 18 != 0 { throw RelayError(.invalidObject, "HELLO coarse reserved bits") }
        if coarse & 7 != 7 { throw RelayError(.invalidObject, "HELLO lacks MIP-1 bits 0..2") }
        if (coarse >> 16) & 3 == 0 { throw RelayError(.invalidObject, "HELLO sets neither BLE role bit") }
        return coarse
    }

    static func validateCapabilitiesPayload(_ p: CBOR) throws {
        let o = UInt32(p[18]!.uintValue!)
        try checkProjection(optional: o, supportedTransports: UInt32(p[3]!.uintValue!), availableTransports: UInt32(p[4]!.uintValue!),
                            connectionRoles: UInt8(p[5]!.uintValue!), intelligenceFlags: UInt32(p[17]!.uintValue!))
        if (o >> 16) & 3 == 0 { throw RelayError(.invalidObject, "no BLE role bit") }
    }

    public enum Incompatibility: Error, Equatable, Sendable { case reason(String) }

    /// Effective numeric limits are minima; the peer must satisfy MIP-1. Optional mismatches disable only that feature.
    public static func negotiate(local: CapabilitiesInfo, remote: CapabilitiesInfo) throws -> EffectiveLimits {
        func inc(_ s: String) -> RelayError { RelayError(.unsupportedProtocol, "MIP-1 incompatible: " + s) }
        guard remote.profileIDs.contains(1) else { throw inc("profile 1 missing") }
        for t in mip1RequiredMessageTypes where !bitIsSet(remote.supportedMessageTypes, Int(t)) { throw inc("message type \(t) unsupported") }
        guard remote.operatorBits.count == 2, remote.operatorBits == Data([0xff, 0xff]) else { throw inc("operators 0-15 required") }
        guard remote.cryptoProfiles & 1 == 1 else { throw inc("ES256 missing") }
        guard remote.storageFlags & 1 == 1 else { throw inc("transactional storage missing") }
        guard local.supportedTransports & remote.supportedTransports & 1 == 1,
              local.availableTransports & remote.availableTransports & 1 == 1 else { throw inc("no common transport (BLE)") }
        guard remote.maxObjectRecord >= 4096, remote.maxFragmentPayload >= 64, remote.maxNodes >= 128, remote.maxDepth >= 16,
              remote.maxObligations >= 32, remote.maxDependencies >= 64, remote.maxInventoryEntries >= 32, remote.maxConnections >= 1
        else { throw inc("limits below MIP-1 minima") }
        return EffectiveLimits(
            maxFragmentPayload: Int(min(local.maxFragmentPayload, remote.maxFragmentPayload)),
            maxObjectRecord: Int(min(local.maxObjectRecord, remote.maxObjectRecord)),
            maxNodes: Int(min(local.maxNodes, remote.maxNodes)), maxDepth: Int(min(local.maxDepth, remote.maxDepth)),
            maxObligations: Int(min(local.maxObligations, remote.maxObligations)),
            maxDependencies: Int(min(local.maxDependencies, remote.maxDependencies)),
            maxInventoryEntries: Int(min(local.maxInventoryEntries, remote.maxInventoryEntries)),
            maxConnections: Int(min(local.maxConnections, remote.maxConnections)))
    }
}
