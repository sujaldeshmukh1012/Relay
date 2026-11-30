import Foundation

// MARK: - Hex

public extension Data {
    init?(hex: String) {
        let s = hex.filter { !$0.isWhitespace }
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let b = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        self = out
    }
    var hex: String { map { String(format: "%02x", $0) }.joined() }
    /// Re-based copy so indices start at 0 (slices of Data keep parent indices).
    var rebased: Data { Data(self) }
}

// MARK: - Errors (PROTOCOL_CONSTANTS section 10)

public enum RelayErrorCode: UInt16, CaseIterable, Sendable {
    case unsupportedProtocol = 1001
    case unsupportedSchema = 1002
    case unsupportedOperator = 1003
    case invalidSignature = 1101
    case unauthorizedSource = 1102
    case untrustedWorkspace = 1103
    case authenticationFailed = 1104
    case replayOrSequenceRollback = 1105
    case invalidObject = 1201
    case missingDependency = 1202
    case expiredObject = 1203
    case insufficientStorage = 1204
    case objectTooLarge = 1205
    case limitExceeded = 1206
    case invalidCanonicalEncoding = 1207
    case communicationInterrupted = 1301
    case transferTimeout = 1302
    case fragmentIntegrityFailed = 1303
    case flowControlViolation = 1304
    case inferenceUnavailable = 1401
    case inferenceProhibited = 1402
    case invalidReduction = 1501
    case incompatibleContract = 1502
    case unresolvedContradiction = 1503
    case incompatibleEvaluationContext = 1504

    public var symbol: String {
        switch self {
        case .unsupportedProtocol: return "UNSUPPORTED_PROTOCOL"
        case .unsupportedSchema: return "UNSUPPORTED_SCHEMA"
        case .unsupportedOperator: return "UNSUPPORTED_OPERATOR"
        case .invalidSignature: return "INVALID_SIGNATURE"
        case .unauthorizedSource: return "UNAUTHORIZED_SOURCE"
        case .untrustedWorkspace: return "UNTRUSTED_WORKSPACE"
        case .authenticationFailed: return "AUTHENTICATION_FAILED"
        case .replayOrSequenceRollback: return "REPLAY_OR_SEQUENCE_ROLLBACK"
        case .invalidObject: return "INVALID_OBJECT"
        case .missingDependency: return "MISSING_DEPENDENCY"
        case .expiredObject: return "EXPIRED_OBJECT"
        case .insufficientStorage: return "INSUFFICIENT_STORAGE"
        case .objectTooLarge: return "OBJECT_TOO_LARGE"
        case .limitExceeded: return "LIMIT_EXCEEDED"
        case .invalidCanonicalEncoding: return "INVALID_CANONICAL_ENCODING"
        case .communicationInterrupted: return "COMMUNICATION_INTERRUPTED"
        case .transferTimeout: return "TRANSFER_TIMEOUT"
        case .fragmentIntegrityFailed: return "FRAGMENT_INTEGRITY_FAILED"
        case .flowControlViolation: return "FLOW_CONTROL_VIOLATION"
        case .inferenceUnavailable: return "INFERENCE_UNAVAILABLE"
        case .inferenceProhibited: return "INFERENCE_PROHIBITED"
        case .invalidReduction: return "INVALID_REDUCTION"
        case .incompatibleContract: return "INCOMPATIBLE_CONTRACT"
        case .unresolvedContradiction: return "UNRESOLVED_CONTRADICTION"
        case .incompatibleEvaluationContext: return "INCOMPATIBLE_EVALUATION_CONTEXT"
        }
    }
}

public struct RelayError: Error, Equatable, CustomStringConvertible, Sendable {
    public let code: RelayErrorCode
    public let detail: String
    public init(_ code: RelayErrorCode, _ detail: String = "") {
        self.code = code
        self.detail = detail
    }
    public var description: String { "\(code.symbol)(\(code.rawValue))" + (detail.isEmpty ? "" : ": \(detail)") }
}

// MARK: - Constants (PROTOCOL_CONSTANTS sections 1-13)

public enum RelayConstants {
    public static let specRelease = "1.0.0"
    public static let protocolMajor: UInt64 = 1
    public static let protocolMinor: UInt64 = 0
    public static let schemaVersion: UInt64 = 1
    public static let frameVersion: UInt8 = 1
    public static let discoveryMarker = Data([0x52, 0x4c])
    public static let fabricMagic = Data([0x52, 0x4c])
    public static let zeroWorkspace = Data(repeating: 0, count: 32)

    // MIP-1 limits
    public static let maxDurableRecord = 4096
    public static let maxControlRecord = 3072
    public static let maxExpressionNodes = 128
    public static let maxExpressionDepth = 16
    public static let maxObligations = 32
    public static let maxDependencies = 64
    public static let maxInventoryEntriesPerPage = 32
    public static let maxRequestIDsPerRequest = 16
    public static let minFragmentPayload = 64
    public static let minATTValueLength = 20
    public static let segmentHeaderLength = 5

    // BLE identifiers (section 3)
    public static let serviceUUID = "7e1a0001-6d4b-4c52-8f21-52454c415931"
    public static let controlUUID = "7e1a0002-6d4b-4c52-8f21-52454c415931"
    public static let rxUUID = "7e1a0003-6d4b-4c52-8f21-52454c415931"
    public static let txUUID = "7e1a0004-6d4b-4c52-8f21-52454c415931"
    public static let statusUUID = "7e1a0005-6d4b-4c52-8f21-52454c415931"

    /// SHA-256(UTF8("RELAY-MIP1-TRUST-1")).
    public static let mip1TrustPolicyID = Data(hex: "aa6abe33eb0c47b3fa520d0577ae5c8cbdad9d18ce86d58256df9135b2b70fdb")!
}

public enum MessageType: UInt16, CaseIterable, Sendable {
    case hello = 1, capabilities = 2, authChallenge = 3, authResponse = 4
    case inventory = 5, objectRequest = 6, objectTransfer = 7, ack = 8, error = 9, sessionClose = 10
    case missionContract = 256, proofCapsule = 257, witnessRequest = 258, evidenceAtom = 259
    case coverageAttestation = 260, proofReduction = 261, proofMerge = 262, invalidation = 263
    case verificationResult = 264
    case aiRequest = 512, aiResponse = 513, aiCancel = 514
    case message = 768, attachmentReference = 769, workspaceUpdate = 770

    /// Session-control types 1...10 are neither inventoried nor durably ACKed.
    public var isSessionControl: Bool { rawValue >= 1 && rawValue <= 10 }
    public var mip1Required: Bool { !(rawValue >= 512 && rawValue <= 514) && self != .attachmentReference }
}

public enum VerificationValue: UInt8, CaseIterable, Sendable {
    case `false` = 0, `true` = 1, unknown = 2, conflict = 3, stale = 4, unsupported = 5, invalid = 6
}

public enum ResultState: UInt8, CaseIterable, Sendable {
    case supported = 0, blocked = 1, incomplete = 2, conflicted = 3, stale = 4, unsupported = 5, invalid = 6
    public init(_ v: VerificationValue) {
        switch v {
        case .true: self = .supported
        case .false: self = .blocked
        case .unknown: self = .incomplete
        case .conflict: self = .conflicted
        case .stale: self = .stale
        case .unsupported: self = .unsupported
        case .invalid: self = .invalid
        }
    }
}

public enum AckStatus: UInt8, Sendable { case received = 0, durablyStored = 1, rejected = 2, destinationApplied = 3 }

public enum TransferState: UInt8, Sendable {
    case created = 0, stored, queued, transferring, receivedVolatile, durablyAckedRelay, forwarded, destinationAcked, expired, rejected, quarantined
}

public enum SessionState: UInt8, Sendable, Comparable {
    case disconnected = 0, connected, helloExchanged, versionSelected, authenticating, authenticated, authorized
    case capabilitiesExchanged, limitsSelected, inventoryExchanged, transferring, closing, closed
    public static func < (a: SessionState, b: SessionState) -> Bool { a.rawValue < b.rawValue }
}

public enum InfrastructureState: UInt8, Sendable {
    case initializing = 0, ready, discovering, connecting, authenticating, exchanging, disconnected, degraded
    case storageConstrained, incompatible, faulted
}

public enum EpochKind: UInt8, Sendable { case unixMs = 0, sourceSequence = 1, workspaceEpoch = 2 }
public enum TimeConfidence: UInt8, Sendable { case untrusted = 0, approximate = 1, trusted = 2 }
public enum Confirmation: UInt8, Sendable { case candidate = 0, observed = 1, confirmed = 2 }

public struct Roles {
    public static let transport: UInt32 = 0x01
    public static let verify: UInt32 = 0x02
    public static let workspaceAuthority: UInt32 = 0x04
    public static let contractApprover: UInt32 = 0x08
    public static let evidenceAuthority: UInt32 = 0x10
    public static let aiProvider: UInt32 = 0x20
    public static let timeAuthority: UInt32 = 0x40
    public static let gateway: UInt32 = 0x80
    /// Roles a MIP-1 session peer credential must carry.
    public static let requiredForSession: UInt32 = transport | verify
}

public enum WorkspaceUpdateType: UInt8, Sendable { case enroll = 0, changeRoles, revoke, rotateKey, policyEpoch }

public enum UnitID {
    public static let none: UInt16 = 0, boolean: UInt16 = 1, count: UInt16 = 2, millisecond: UInt16 = 3
    public static let meter: UInt16 = 4, celsiusX100: UInt16 = 5, percentX100: UInt16 = 6
    public static let maxKnown: UInt16 = 6
    /// 7..255 workspace-defined (equality only); 256..65535 reserved (PROTOCOL_CONSTANTS 14.4)
    public static let maxWorkspaceDefined: UInt16 = 255
}

/// Capability registry (registry/capabilities.csv): bit numbers.
public enum CapabilityBit {
    public static let transportParticipant = 0, verificationParticipant = 1, ble = 2, qrTx = 3, qrRx = 4
    public static let fileContainer = 5, localWifi = 6, gateway = 7, location = 8, imageCapture = 9
    public static let audioCapture = 10, sensorInput = 11, aiLocal = 12, aiPeer = 13, aiCloud = 14
    public static let trustworthyWallClock = 15, bleCentral = 16, blePeripheral = 17
}
