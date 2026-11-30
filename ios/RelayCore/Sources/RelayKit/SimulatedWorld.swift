import Foundation
import RelayProtocol
import RelayStore

/// Test/demo helper: a workspace with its own authority key and any number of enrolled in-process nodes.
/// Everything built from this is SIMULATED (no radio); use only for unit/simulated-transport tests and the app's self-test.
public final class SimulatedWorld {
    public let authority: DeviceIdentity
    public let workspaceID: Data
    public var epoch: UInt64
    private var authoritySeq: UInt64 = 0
    public var clockMs: UInt64 = 1_000_000

    public init(authority: DeviceIdentity = .generate(), workspaceID: Data = Data((0..<32).map { _ in UInt8.random(in: 0...255) }), epoch: UInt64 = 1) {
        self.authority = authority; self.workspaceID = workspaceID; self.epoch = epoch
    }

    public func enrollment(for key: COSEKey, roles: UInt32, from: UInt64 = 0, until: UInt64? = nil, policyEpoch: UInt64? = nil) throws -> SignedObject {
        authoritySeq += 1
        return try RelayNode.issueEnrollment(authority: authority, workspaceID: workspaceID, subject: key, roles: roles, policyEpoch: policyEpoch ?? epoch, validFrom: from, validUntil: until, sequence: authoritySeq)
    }

    public func makeNode(roles: UInt32 = RelayNode.allRoles, storePath: String = ":memory:", maxBytes: Int = 16 * 1024 * 1024,
                         identity: DeviceIdentity = .generate(), until: UInt64? = nil) throws -> RelayNode {
        let store = try ObjectStore(path: storePath, maxBytes: maxBytes)
        let node = RelayNode(identity: identity, store: store, nowMs: { [unowned self] in self.clockMs })
        let cred = try enrollment(for: identity.coseKey, roles: roles, until: until, policyEpoch: epoch)
        try node.provision(workspaceID: workspaceID, authorityKeys: [authority.coseKey], credentialRecord: cred.transferRecord, currentEpoch: epoch)
        return node
    }

    /// Make `a` aware of `b`'s enrollment (membership + key) and vice versa, as an authority broadcast would.
    public func introduce(_ a: RelayNode, _ b: RelayNode) throws {
        for (x, y) in [(a, b), (b, a)] {
            if let c = y.ownCredential { _ = try x.accept(record: c.transferRecord, source: .imported) }
        }
    }
}
