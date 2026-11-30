import Foundation
import RelayProtocol
import RelayProsp

/// Provisioning blob (NOT part of RELAY wire format; MIP-1 does not standardise the channel, see KNOWN_LIMITATIONS and
/// ISSUES EMB-015). Shape chosen to match the embedded reference firmware's console format so one blob can provision
/// both: canonical CBOR `{0:workspace_id, 1:authority COSE_Key, 2:credential COSE_Sign1 bstr, 3:policy_epoch, 4:workspace_epoch}`.
public struct ProvisioningBlob: Sendable {
    public var workspaceID: Data
    public var authorityKey: COSEKey
    public var credentialCOSE: Data
    public var policyEpoch: UInt64
    public var workspaceEpoch: UInt64

    public init(workspaceID: Data, authorityKey: COSEKey, credentialCOSE: Data, policyEpoch: UInt64, workspaceEpoch: UInt64) {
        self.workspaceID = workspaceID; self.authorityKey = authorityKey; self.credentialCOSE = credentialCOSE
        self.policyEpoch = policyEpoch; self.workspaceEpoch = workspaceEpoch
    }

    public var encoded: Data {
        CBOREncoder.encode(.intMap([(0, .bytes(workspaceID)), (1, authorityKey.cbor), (2, .bytes(credentialCOSE)), (3, .uint(policyEpoch)), (4, .uint(workspaceEpoch))]))
    }

    public init(encoded d: Data) throws {
        let v = try CBORDecoder.decode(d, limits: CBORLimits(maxDepth: 8, maxItems: 16, maxBytes: 4096))
        guard v.mapValue?.count == 5 else { throw RelayError(.invalidObject, "provisioning blob shape") }
        workspaceID = try v.reqBytes(0); authorityKey = try COSEKey(cbor: try v.req(1)); credentialCOSE = try v.reqBytes(2)
        policyEpoch = try v.reqUInt(3); workspaceEpoch = try v.reqUInt(4)
        guard workspaceID.count == 32 else { throw RelayError(.untrustedWorkspace, "workspace id length") }
    }

    /// Authority-side: build a blob for `device` from an ENROLL credential.
    public static func make(workspaceID: Data, authority: COSEKey, credential: SignedObject, workspaceEpoch: UInt64 = 1) throws -> ProvisioningBlob {
        let u = try WorkspaceUpdatePayload(payload: credential.payload)
        return ProvisioningBlob(workspaceID: workspaceID, authorityKey: authority, credentialCOSE: credential.cose.encoded, policyEpoch: u.policyEpoch, workspaceEpoch: workspaceEpoch)
    }
}

public extension RelayNode {
    /// Explicit local acceptance of pinned trust (call only after the user confirmed the workspace ID / authority fingerprint).
    func provision(blob: ProvisioningBlob) throws {
        guard let cose = try? COSE.parse(blob.credentialCOSE) else { throw RelayError(.invalidObject, "credential is not a COSE_Sign1") }
        let record = SignedObject.record(objectID: Hash.sha256(cose.payload), cose: cose.encoded)
        try provision(workspaceID: blob.workspaceID, authorityKeys: [blob.authorityKey], credentialRecord: record, currentEpoch: blob.workspaceEpoch)
    }

    /// Persist a signed VERIFICATION_RESULT for a contract evaluation (evidence/coverage/conflicts, residual capsule, freshness boundary).
    @discardableResult
    func createResult(contractID: Data, capsule: SignedObject? = nil, context: EvaluationContext? = nil) throws -> (SignedObject, Evaluation) {
        guard let c = loadContract(contractID), let e = evaluate(contractID: contractID, context: context) else { throw RelayError(.missingDependency, "contract not available") }
        let ctx = context ?? defaultContext(for: c)
        func refs(_ ids: [Data]) throws -> CBOR { try ProofCapsule.refList(ids) }
        let p: CBOR = .intMap([(0, .bytes(contractID)), (1, ctx.scope.cbor), (2, ctx.cbor), (3, .uint(UInt64(e.state.rawValue))), (4, .uint(UInt64(e.rootValue.rawValue))),
                               (5, try refs(e.consultedEvidence)), (6, try refs(e.consultedCoverage)), (7, try refs(e.conflictingEvidence)),
                               (8, capsule.map { .bytes($0.objectID) } ?? .null), (9, ctx.epoch.cbor)])
        return (try create(.verificationResult, payload: p), e)
    }
}
