import Foundation
import RelayProtocol

public enum SessionRole: Sendable { case initiator, responder }

public struct PeerContext: Sendable {
    public var deviceID: Data
    public var workspaceID: Data
    public var sessionID: UInt32
    public var policyEpoch: UInt64
}

public enum AcceptOutcome: Sendable {
    /// Object committed durably. `missingDependencies` lists IDs the object references that we do not hold yet.
    case stored(objectID: Data, type: UInt16, missingDependencies: [Data], appliedAsDestination: Bool)
    case duplicate(objectID: Data, type: UInt16)
}

/// Storage/policy side of a session. Implemented by RelayKit over RelayStore + trust + PROSP validation.
public protocol SessionRepository: AnyObject {
    /// Durable objects this peer may be offered (policy/audience/expiry/hop filtered by the implementation).
    func inventory(for peer: PeerContext) throws -> [InventoryEntry]
    func record(for objectID: Data) throws -> Data?
    func contains(_ objectID: Data) -> Bool
    /// Full incoming-object pipeline up to and including the durable commit. MUST NOT return before the commit.
    func accept(record: Data, expectedObjectID: Data, from peer: PeerContext) throws -> AcceptOutcome
    func loadPartial(objectID: Data) -> (total: Int, prefix: Data)?
    func checkpointPartial(objectID: Data, total: Int, prefix: Data) throws
    func discardPartial(objectID: Data)
    func noteTransferState(objectID: Data, peer: Data, state: TransferState)
    func audience(of objectID: Data) -> [Data]?
    /// Called once the peer has proven key possession and presented a valid workspace credential (COSE_Sign1 bytes).
    func peerAuthenticated(_ peer: PeerContext, key: COSEKey, credential: Data)
}

public extension SessionRepository {
    func peerAuthenticated(_ peer: PeerContext, key: COSEKey, credential: Data) {}
}

public struct SessionConfig {
    public var identity: DeviceIdentity
    public var role: SessionRole
    public var trust: WorkspaceTrust
    /// Our ENROLL credential: COSE_Sign1 bytes of an authority-signed WORKSPACE_UPDATE.
    public var credential: Data
    public var credentialObjectID: Data
    public var capabilities: CapabilitiesInfo
    public var coarseCapabilities: UInt64
    public var temporaryID: Data
    public var receiveWindow: Int
    public var idleTimeoutMs: UInt64
    public var handshakeTimeoutMs: UInt64
    public var maxFlowViolations: Int
    public var random: (Int) -> Data
    public var nowMs: () -> UInt64

    public init(identity: DeviceIdentity, role: SessionRole, trust: WorkspaceTrust, credential: Data, credentialObjectID: Data,
                capabilities: CapabilitiesInfo, coarse: UInt64, temporaryID: Data = Data(repeating: 0, count: 16),
                receiveWindow: Int = 256, idleTimeoutMs: UInt64 = 1000, handshakeTimeoutMs: UInt64 = 15000, maxFlowViolations: Int = 3,
                random: @escaping (Int) -> Data = { n in Data((0..<n).map { _ in UInt8.random(in: 0...255) }) },
                nowMs: @escaping () -> UInt64 = { UInt64(Date().timeIntervalSince1970 * 1000) }) {
        self.identity = identity; self.role = role; self.trust = trust; self.credential = credential; self.credentialObjectID = credentialObjectID
        self.capabilities = capabilities; coarseCapabilities = coarse; self.temporaryID = temporaryID; self.receiveWindow = receiveWindow
        self.idleTimeoutMs = idleTimeoutMs; self.handshakeTimeoutMs = handshakeTimeoutMs; self.maxFlowViolations = maxFlowViolations
        self.random = random; self.nowMs = nowMs
    }
}

public enum SessionEvent: Sendable {
    case stateChanged(SessionState)
    case controlSent(type: UInt16, sequence: UInt64, objectID: Data, bytes: Int)
    case controlReceived(type: UInt16, sequence: UInt64, objectID: Data, bytes: Int)
    case peerAuthenticated(deviceID: Data, policyEpoch: UInt64)
    case incompatible(String)
    case objectStored(objectID: Data, type: UInt16, missingDependencies: Int)
    case objectDuplicate(objectID: Data)
    case objectRejected(objectID: Data, code: RelayErrorCode)
    case relayAck(objectID: Data)
    case destinationAck(objectID: Data)
    case transferProgress(objectID: Data, received: Int, total: Int)
    case frameDropped(RelayError)
    case peerError(code: UInt16, offending: Data?)
    case error(RelayError)
    case closed(reason: UInt16)
}

public struct SessionStats: Sendable {
    public var controlBytesSent = 0, controlBytesReceived = 0
    public var dataBytesSent = 0, dataBytesReceived = 0
    public var statusBytesSent = 0, statusBytesReceived = 0
    public var framesSent = 0, framesReceived = 0, retransmittedFrames = 0, retransmittedBytes = 0
    public var badFrames = 0, duplicateFrames = 0, flowViolations = 0
    public var objectsStored = 0, objectsSent = 0, objectsRejected = 0
    public var objectIDsReceived: [Data] = []
    public var objectIDsSent: [Data] = []
    public var handshakeMs: UInt64 = 0
    public var transferMs: UInt64 = 0
    public var startedAtMs: UInt64 = 0
    public init() {}
}
