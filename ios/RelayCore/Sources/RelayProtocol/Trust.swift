import Foundation

public struct Membership: Equatable, Sendable {
    public var deviceID: Data
    public var roles: UInt32
    public var validFrom: Epoch
    public var validUntil: Epoch?
    public var policyEpoch: UInt64
    public var credentialObjectID: Data
    public var key: COSEKey?
}

/// Pinned workspace trust state derived from authority-signed WORKSPACE_UPDATE objects (spec/06 sections 2-4).
/// Authority keys are pinned out of band (invitation / provisioning). Membership is rebuilt deterministically by
/// replaying updates ordered by (policy_epoch, object_id).
public struct WorkspaceTrust: Sendable {
    public let workspaceID: Data
    public private(set) var authorities: [Data: COSEKey] = [:]
    /// PROTOCOL_CONSTANTS 14.4: the current WORKSPACE_EPOCH is the highest policy_epoch among the valid authority-signed
    /// updates held (0 if none). It is derived, never set locally.
    public var currentEpoch: UInt64 { policyEpoch }
    public private(set) var policyEpoch: UInt64 = 0
    public private(set) var policyConflicted = false
    public private(set) var members: [Data: Membership] = [:]
    public private(set) var revoked: Set<Data> = []
    public private(set) var updates: [SignedObject] = []

    /// `currentEpoch` is accepted for source compatibility and ignored (see `currentEpoch`).
    public init(workspaceID: Data, authorityKeys: [COSEKey], currentEpoch: UInt64 = 0) {
        self.workspaceID = workspaceID
        for k in authorityKeys { authorities[k.deviceID] = k }
    }

    public var knownKeys: [Data: COSEKey] {
        var d = authorities
        for (id, m) in members { if let k = m.key { d[id] = k } }
        return d
    }

    /// Add an update after verifying it was issued by a pinned authority for this workspace, then rebuild.
    public mutating func add(update obj: SignedObject) throws {
        guard obj.type == .workspaceUpdate else { throw RelayError(.invalidObject, "not a WORKSPACE_UPDATE") }
        guard obj.envelope.workspaceID == workspaceID else { throw RelayError(.untrustedWorkspace, "workspace mismatch") }
        guard authorities[obj.origin] != nil else { throw RelayError(.unauthorizedSource, "update not issued by a pinned authority") }
        let u = try WorkspaceUpdatePayload(payload: obj.payload)
        if u.updateType == .enroll || u.updateType == .rotateKey {
            guard let k = u.replacementKey, u.updateType == .rotateKey || k.deviceID == u.subjectID else { throw RelayError(.invalidObject, "ENROLL must carry the subject COSE_Key bound to subject_id") }
            if u.updateType == .rotateKey, u.replacementKey == nil { throw RelayError(.invalidObject, "ROTATE_KEY needs replacement_key") }
        }
        if updates.contains(where: { $0.objectID == obj.objectID }) { return }
        updates.append(obj)
        rebuild()
    }

    private mutating func rebuild() {
        members = [:]; revoked = []; policyEpoch = 0; policyConflicted = false
        let parsed: [(SignedObject, WorkspaceUpdatePayload)] = updates.compactMap { o in (try? WorkspaceUpdatePayload(payload: o.payload)).map { (o, $0) } }
        // Competing valid updates at one policy epoch for the same subject: the smallest object ID wins; mark conflicted.
        var winners: [(SignedObject, WorkspaceUpdatePayload)] = []
        var seen: [String: (SignedObject, WorkspaceUpdatePayload)] = [:]
        for (o, u) in parsed.sorted(by: { ($0.1.policyEpoch, $0.1.updateType == .revoke ? 1 : 0, $0.0.objectID.hex) < ($1.1.policyEpoch, $1.1.updateType == .revoke ? 1 : 0, $1.0.objectID.hex) }) {
            let key = "\(u.policyEpoch)/\(u.subjectID.hex)/\(u.updateType == .enroll ? 0 : 1)"
            if let prior = seen[key] {
                if prior.0.objectID != o.objectID { policyConflicted = true }
                continue // larger id at the same epoch is not applied
            }
            seen[key] = (o, u); winners.append((o, u))
        }
        for (o, u) in winners {
            policyEpoch = max(policyEpoch, u.policyEpoch)
            switch u.updateType {
            case .enroll:
                revoked.remove(u.subjectID) // a held REVOKE at an equal or higher epoch is replayed after, so only a later ENROLL re-admits
                members[u.subjectID] = Membership(deviceID: u.subjectID, roles: u.roles, validFrom: u.validFrom, validUntil: u.validUntil,
                                                  policyEpoch: u.policyEpoch, credentialObjectID: o.objectID, key: u.replacementKey)
            case .changeRoles:
                if var m = members[u.subjectID] { m.roles = u.roles; m.policyEpoch = u.policyEpoch; members[u.subjectID] = m }
            case .revoke:
                members[u.subjectID] = nil; revoked.insert(u.subjectID)
            case .rotateKey:
                if let old = members[u.subjectID], let nk = u.replacementKey {
                    members[u.subjectID] = nil; revoked.insert(u.subjectID)
                    var m = old; m.deviceID = nk.deviceID; m.key = nk; m.policyEpoch = u.policyEpoch
                    members[nk.deviceID] = m
                }
            case .policyEpoch: break
            }
        }
    }

    public func membership(of device: Data) -> Membership? { members[device] }
    public func isAuthority(_ device: Data) -> Bool { authorities[device] != nil }

    /// A credential is valid when valid_from <= current WORKSPACE_EPOCH <= valid_until (null = unbounded); a credential whose
    /// epoch kind is not WORKSPACE_EPOCH is not valid in MIP-1. No historic resolution: current state only (14.4).
    public func isActive(_ device: Data, at epoch: Epoch? = nil) -> Bool {
        guard !revoked.contains(device), let m = members[device] else { return false }
        guard m.validFrom.kind == EpochKind.workspaceEpoch.rawValue, currentEpoch >= m.validFrom.value else { return false }
        if let vu = m.validUntil { guard vu.kind == EpochKind.workspaceEpoch.rawValue, currentEpoch <= vu.value else { return false } }
        return true
    }

    public func roles(of device: Data) -> UInt32 {
        if authorities[device] != nil { return Roles.workspaceAuthority }
        return members[device]?.roles ?? 0
    }
    public func hasRole(_ device: Data, _ role: UInt32, at epoch: Epoch? = nil) -> Bool {
        guard role != 0 else { return true }
        let authorityBits = authorities[device] != nil ? Roles.workspaceAuthority : 0
        let r = (isActive(device, at: epoch) ? (members[device]?.roles ?? 0) : 0) | authorityBits
        return r & role == role
    }

    /// Validate a credential presented in AUTH_RESPONSE. Returns the verified update. (spec/02 1.2, constants section 12)
    public func validateSessionCredential(_ coseBytes: Data, peerDeviceID: Data, claimedPolicyEpoch: UInt64) throws -> WorkspaceUpdatePayload {
        let cose = try COSE.parse(coseBytes)
        let objID = Hash.sha256(cose.payload)
        let record = SignedObject.record(objectID: objID, cose: cose.encoded)
        let obj = try SignedObject.parse(transferRecord: record) { authorities[$0] }
        guard obj.type == .workspaceUpdate, obj.envelope.workspaceID == workspaceID else { throw RelayError(.untrustedWorkspace, "credential workspace") }
        guard authorities[obj.origin] != nil else { throw RelayError(.unauthorizedSource, "credential not authority-signed") }
        let u = try WorkspaceUpdatePayload(payload: obj.payload)
        guard u.updateType == .enroll else { throw RelayError(.authenticationFailed, "credential is not ENROLL") }
        guard u.subjectID == peerDeviceID else { throw RelayError(.authenticationFailed, "credential subject != HELLO device ID") }
        guard u.roles & Roles.requiredForSession == Roles.requiredForSession else { throw RelayError(.unauthorizedSource, "credential lacks TRANSPORT|VERIFY") }
        guard u.policyEpoch == claimedPolicyEpoch else { throw RelayError(.authenticationFailed, "policy epoch mismatch") }
        guard !revoked.contains(peerDeviceID) else { throw RelayError(.authenticationFailed, "revoked at known policy epoch") }
        guard u.validFrom.kind == EpochKind.workspaceEpoch.rawValue, currentEpoch >= u.validFrom.value else { throw RelayError(.authenticationFailed, "credential not valid at the current WORKSPACE_EPOCH") }
        if let vu = u.validUntil { guard vu.kind == EpochKind.workspaceEpoch.rawValue else { throw RelayError(.authenticationFailed, "credential epoch kind is not WORKSPACE_EPOCH") }; if currentEpoch > vu.value { throw RelayError(.expiredObject, "credential expired") } }
        return u
    }
}
