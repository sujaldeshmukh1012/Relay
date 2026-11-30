import Foundation
import RelayProtocol
import RelayFabric
import RelayStore
import RelayProsp

public enum BluetoothAvailability: String, Sendable { case unknown, poweredOn, poweredOff, unauthorized, unsupported, resetting }

/// Platform probes are injected so the manager has no platform/UI dependency (and never touches the Internet).
public protocol PlatformProbe: AnyObject {
    func bluetooth() -> BluetoothAvailability
    /// nil = unknown. Informational only: nothing in RELAY depends on it.
    func internetReachable() -> Bool?
    func aiAvailability() -> String
    func permissionSummary() -> String
}

public struct InitStep: Identifiable, Sendable {
    public enum Status: String, Sendable { case pending, running, ok, warning, failed, skipped }
    public let id: String
    public var title: String
    public var status: Status = .pending
    public var detail: String = ""
}

public struct InfrastructureSnapshot: Sendable {
    public var state: InfrastructureState = .initializing
    public var steps: [InitStep] = InfrastructureManager.stepTitles.map { InitStep(id: $0.0, title: $0.1) }
    public var deviceID: String = ""
    public var protocolVersion: String = "RELAY/1.0 (spec \(RelayConstants.specRelease), MIP-1)"
    public var bluetooth: BluetoothAvailability = .unknown
    public var internet: String = "unknown (not required)"
    public var storage: StorageHealth?
    public var storageOK = false
    public var verificationReady = false
    public var verificationDetail = ""
    public var ai = "not configured"
    public var workspaceID: String = "none"
    public var workspaceTrusted = false
    public var policyEpoch: UInt64 = 0
    public var capabilityCoarse: UInt64 = 0
    public var pendingTransfers = 0
    public var errors: [String] = []
    public init() {}
}

public final class InfrastructureManager {
    public static let stepTitles: [(String, String)] = [
        ("identity", "Identity (load/generate P-256 key)"), ("storage", "Durable store + integrity check"),
        ("workspace", "Workspace trust"), ("capabilities", "Capability detection + manifest"),
        ("permissions", "Permissions + Bluetooth"), ("verification", "Verification self-test"),
        ("recovery", "Recover pending transfers"), ("discovery", "Discovery readiness"),
    ]

    public private(set) var snapshot = InfrastructureSnapshot()
    public private(set) var node: RelayNode?
    public var onChange: ((InfrastructureSnapshot) -> Void)?
    private let identityStore: IdentityStore
    private let storeURL: String
    private let probe: PlatformProbe?
    private let autoDemoWorkspace: Bool
    private let maxStoreBytes: Int
    private let nowMs: () -> UInt64

    public init(identityStore: IdentityStore, storePath: String, probe: PlatformProbe?, autoDemoWorkspace: Bool = true,
                maxStoreBytes: Int = 16 * 1024 * 1024, nowMs: @escaping () -> UInt64 = { UInt64(Date().timeIntervalSince1970 * 1000) }) {
        self.identityStore = identityStore; storeURL = storePath; self.probe = probe; self.autoDemoWorkspace = autoDemoWorkspace
        self.maxStoreBytes = maxStoreBytes; self.nowMs = nowMs
    }

    private func set(_ id: String, _ s: InitStep.Status, _ detail: String = "") {
        if let i = snapshot.steps.firstIndex(where: { $0.id == id }) { snapshot.steps[i].status = s; snapshot.steps[i].detail = detail }
        onChange?(snapshot)
    }

    /// Automatic initialisation. No step requires the Internet, an account, Firebase or a UI interaction.
    @discardableResult
    public func initialize() -> InfrastructureSnapshot {
        snapshot = InfrastructureSnapshot(); onChange?(snapshot)
        var faulted = false

        // 1 identity
        set("identity", .running)
        var identity: DeviceIdentity?
        do {
            let (id, created) = try identityStore.loadOrCreate()
            identity = id; snapshot.deviceID = id.deviceID.hex
            set("identity", .ok, (created ? "generated" : "loaded") + " device \(id.deviceID.hex.prefix(16))...")
        } catch { faulted = true; snapshot.errors.append("identity: \(error)"); set("identity", .failed, "\(error)") }

        // 2 storage
        set("storage", .running)
        var store: ObjectStore?
        do {
            let s = try ObjectStore(path: storeURL, maxBytes: maxStoreBytes)
            guard s.integrityCheck() else { throw RelayError(.invalidObject, "SQLite integrity_check failed") }
            store = s; let h = s.health(); snapshot.storage = h; snapshot.storageOK = true
            set("storage", h.constrained ? .warning : .ok, "\(h.objectCount) objects, \(h.usedBytes)/\(h.maxBytes) bytes")
        } catch { faulted = true; snapshot.errors.append("storage: \(error)"); set("storage", .failed, "\(error)") }

        guard let identity, let store, !faulted else {
            snapshot.state = .faulted
            for s in snapshot.steps where s.status == .pending { set(s.id, .skipped, "blocked by earlier fault") }
            onChange?(snapshot); return snapshot
        }
        let node = RelayNode(identity: identity, store: store, nowMs: nowMs)
        self.node = node

        // 3 workspace
        set("workspace", .running)
        do {
            var have = try node.loadWorkspace()
            var note = ""
            if !have && autoDemoWorkspace { _ = try node.createDemoWorkspace(); have = true; note = "created local demo workspace (self-authority); " }
            if have, let t = node.trust {
                snapshot.workspaceTrusted = true; snapshot.workspaceID = t.workspaceID.hex; snapshot.policyEpoch = t.policyEpoch
                set("workspace", .ok, note + "workspace \(t.workspaceID.hex.prefix(12))..., policy epoch \(t.policyEpoch)")
            } else { set("workspace", .warning, "no workspace pinned: import authority key + credential to exchange objects") }
        } catch { snapshot.errors.append("workspace: \(error)"); set("workspace", .failed, "\(error)") }

        // 4 capabilities
        set("capabilities", .running)
        let ai = probe?.aiAvailability() ?? "unavailable"
        let coarse = Capabilities.iosCoarse(aiLocal: false, aiCloud: false, trustedClock: false)
        snapshot.capabilityCoarse = coarse; snapshot.ai = ai
        let info = CapabilitiesInfo(deviceID: identity.deviceID, coarse: coarse)
        do { try Capabilities.checkProjection(optional: info.optionalCapabilities, supportedTransports: info.supportedTransports, availableTransports: info.availableTransports, connectionRoles: info.connectionRoles, intelligenceFlags: UInt32(info.intelligenceFlags)); set("capabilities", .ok, "coarse=0x\(String(coarse, radix: 16)) (TP|VP|BLE|BLE_CENTRAL), manifest projections valid") }
        catch { snapshot.errors.append("capabilities: \(error)"); set("capabilities", .failed, "\(error)") }

        // 5 permissions / bluetooth / internet (informational)
        set("permissions", .running)
        snapshot.bluetooth = probe?.bluetooth() ?? .unknown
        if let r = probe?.internetReachable() { snapshot.internet = r ? "reachable (not used by core)" : "offline (core unaffected)" }
        let btOK = snapshot.bluetooth == .poweredOn
        set("permissions", btOK ? .ok : .warning, "bluetooth: \(snapshot.bluetooth.rawValue); \(probe?.permissionSummary() ?? "no probe")")

        // 6 verification readiness (known-answer self-test, not a conformance claim)
        set("verification", .running)
        let st = Self.selfTest()
        snapshot.verificationReady = st.ok; snapshot.verificationDetail = st.detail
        set("verification", st.ok ? .ok : .failed, st.detail)
        if !st.ok { snapshot.errors.append("verification self-test: \(st.detail)") }

        // 7 recovery
        set("recovery", .running)
        let expired = store.expirePartials(nowMs: nowMs())
        let partials = store.partialIDs()
        let inFlight = store.transferStates().filter { [.queued, .transferring].contains($0.state) }.count
        snapshot.pendingTransfers = partials.count + inFlight
        set("recovery", .ok, "\(partials.count) resumable partial transfer(s), \(expired) expired partial(s) dropped, \(inFlight) interrupted outbound")
        snapshot.storage = store.health()

        // 8 discovery
        set("discovery", .running)
        set("discovery", btOK ? .ok : .warning, btOK ? "ready to scan for service \(RelayConstants.serviceUUID)" : "waiting for Bluetooth")

        if snapshot.errors.contains(where: { $0.hasPrefix("verification") || $0.hasPrefix("capabilities") }) { snapshot.state = .faulted }
        else if snapshot.storage?.constrained == true { snapshot.state = .storageConstrained }
        else if !btOK || !snapshot.workspaceTrusted { snapshot.state = .degraded }
        else { snapshot.state = .ready }
        onChange?(snapshot)
        return snapshot
    }

    public func refreshProbes() {
        snapshot.bluetooth = probe?.bluetooth() ?? .unknown
        if let r = probe?.internetReachable() { snapshot.internet = r ? "reachable (not used by core)" : "offline (core unaffected)" }
        if let s = node?.store { snapshot.storage = s.health() }
        if snapshot.state == .degraded || snapshot.state == .ready, snapshot.workspaceTrusted { snapshot.state = snapshot.bluetooth == .poweredOn ? .ready : .degraded }
        onChange?(snapshot)
    }

    /// Known-answer checks: SHA-256, canonical CBOR, sign/verify round trip with low-S, PROSP precedence.
    public static func selfTest() -> (ok: Bool, detail: String) {
        var fails: [String] = []
        if Hash.sha256(Data("abc".utf8)).hex != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" { fails.append("sha256") }
        if CBOREncoder.encode(.intMap([(1, .uint(1)), (0, .uint(2))])).hex != "a200020101" { fails.append("cbor-order") }
        if CRC32C.checksum(Data("123456789".utf8)) != 0xe3069283 { fails.append("crc32c") }
        do {
            let id = DeviceIdentity.generate()
            let sig = try id.signDigest(Hash.sha256(Data("selftest".utf8)))
            try ES256.verifyDigest(Hash.sha256(Data("selftest".utf8)), signature: sig, key: id.coseKey)
            if !P256Order.isLowS(Data(sig.suffix(32))) { fails.append("low-S") }
        } catch { fails.append("es256: \(error)") }
        if Truth.and([.true, .conflict]) != .conflict || Truth.or([.true, .invalid]) != .invalid || Truth.and([.false, .unknown]) != .false { fails.append("prosp-precedence") }
        return (fails.isEmpty, fails.isEmpty ? "SHA-256, CBOR, CRC-32C, ES256 low-S, PROSP precedence known-answer checks passed (self-test, not a conformance claim)" : "failed: \(fails.joined(separator: ", "))")
    }
}
