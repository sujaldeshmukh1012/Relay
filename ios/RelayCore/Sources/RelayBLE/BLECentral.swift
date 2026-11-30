#if canImport(CoreBluetooth)
import Foundation
import CoreBluetooth
import RelayProtocol
import RelayFabric

/// CoreBluetooth CENTRAL for RELAY/1 (PROTOCOL_CONSTANTS section 3, spec/04 section 3).
///
/// VERIFICATION STATUS: this file COMPILES for iOS and macOS. It has NOT been run against any physical peripheral
/// (no BLE hardware was available to its author). Treat every behaviour here as untested until the physical scenario
/// in conformance/scenarios/ios-android-esp32.md has been run and its results recorded under conformance/.
///
/// Behaviour implemented:
/// - scans ONLY for the fixed service UUID (no name/manufacturer filtering); service data is parsed as a hint only
/// - connects, discovers the service and its 4 characteristics, checks required properties
/// - subscribes to Control (indicate), TX (notify) and Status (notify) and waits for all three confirmations BEFORE
///   reporting `ready` (so no HELLO is sent earlier)
/// - makes no MTU assumption: `attValueLength` = negotiated writable length, and the 5-byte segmentation layer
///   (RelayFabric.SegmentedTransport) is always used; below 20 bytes the link is refused
/// - Control and Status are written with response; RX uses write-without-response honouring flow readiness
public final class RelayBLECentral: NSObject, AttributeLink {
    public enum LinkState: String, Sendable { case idle, scanning, connecting, discovering, subscribing, ready, failed }

    public struct DiscoveredPeer: Identifiable, Sendable {
        public let id: UUID
        public var name: String?
        public var rssi: Int
        public var hint: Discovery.AdvertHint?
        public var lastSeen: Date
    }

    public static let serviceCBUUID = CBUUID(string: RelayConstants.serviceUUID)
    static let controlUUID = CBUUID(string: RelayConstants.controlUUID)
    static let rxUUID = CBUUID(string: RelayConstants.rxUUID)
    static let txUUID = CBUUID(string: RelayConstants.txUUID)
    static let statusUUID = CBUUID(string: RelayConstants.statusUUID)

    /// CoreBluetooth delegate queue. All callbacks (and therefore Session calls) happen on this queue.
    public let queue: DispatchQueue
    public private(set) var linkState: LinkState = .idle { didSet { onLinkState?(linkState) } }
    public private(set) var peers: [UUID: DiscoveredPeer] = [:]
    public private(set) var lastError: String?
    public var bluetoothState: CBManagerState { central?.state ?? .unknown }

    public var onLinkState: ((LinkState) -> Void)?
    public var onPeersChanged: (([DiscoveredPeer]) -> Void)?
    public var onBluetoothState: ((CBManagerState) -> Void)?
    /// Called (on `queue`) once Control, TX and Status are subscribed; only now may the session send HELLO.
    public var onReady: (() -> Void)?

    // AttributeLink
    public private(set) var attValueLength: Int = RelayConstants.minATTValueLength
    public var onValue: ((Characteristic, Data) -> Void)?
    public var onDisconnect: (() -> Void)?

    private var central: CBCentralManager!
    private var peripherals: [UUID: CBPeripheral] = [:]
    private var active: CBPeripheral?
    private var chars: [Characteristic: CBCharacteristic] = [:]
    private var pendingSubscriptions: Set<Characteristic> = []
    private var rxQueue: [Data] = []
    private var wantScan = false

    public init(queue: DispatchQueue = DispatchQueue(label: "relay.ble.central")) {
        self.queue = queue
        super.init()
        central = CBCentralManager(delegate: self, queue: queue, options: [CBCentralManagerOptionShowPowerAlertKey: false])
    }

    // MARK: scanning / connecting

    public func startScan() {
        queue.async {
            self.wantScan = true
            guard self.central.state == .poweredOn else { return }
            self.central.scanForPeripherals(withServices: [Self.serviceCBUUID], options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])   // keep lastSeen fresh so a device that stays in range is not mistaken for gone
            if self.linkState == .idle || self.linkState == .failed { self.linkState = .scanning }
        }
    }
    public func stopScan() { queue.async { self.wantScan = false; self.central.stopScan(); if self.linkState == .scanning { self.linkState = .idle } } }

    public func connect(peerID: UUID) {
        queue.async {
            guard let p = self.peripherals[peerID] else { self.fail("unknown peripheral"); return }
            self.central.stopScan()
            self.active = p; p.delegate = self
            self.chars = [:]; self.pendingSubscriptions = []; self.rxQueue = []
            self.linkState = .connecting
            self.central.connect(p, options: nil)
        }
    }

    public func disconnect() {
        queue.async {
            if let p = self.active { self.central.cancelPeripheralConnection(p) }
        }
    }

    private func fail(_ why: String) {
        lastError = why; linkState = .failed
        if let p = active { central.cancelPeripheralConnection(p) }
    }

    // MARK: AttributeLink

    public func write(_ c: Characteristic, _ value: Data) throws {
        guard linkState == .ready, let p = active, let ch = chars[c] else { throw RelayError(.communicationInterrupted, "BLE link not ready") }
        guard value.count <= attValueLength else { throw RelayError(.limitExceeded, "value exceeds negotiated ATT length") }
        switch c {
        case .control, .status:
            p.writeValue(value, for: ch, type: .withResponse)
        case .rx:
            if rxQueue.isEmpty && p.canSendWriteWithoutResponse { p.writeValue(value, for: ch, type: .withoutResponse) } else { rxQueue.append(value) }
        case .tx:
            throw RelayError(.invalidObject, "TX is peripheral-to-central only")
        }
    }

    private func flushRX() {
        guard let p = active, let ch = chars[.rx] else { return }
        while let v = rxQueue.first, p.canSendWriteWithoutResponse { p.writeValue(v, for: ch, type: .withoutResponse); rxQueue.removeFirst() }
    }

    private func publishPeers() { onPeersChanged?(peers.values.sorted { $0.rssi > $1.rssi }) }
}

extension RelayBLECentral: CBCentralManagerDelegate {
    public func centralManagerDidUpdateState(_ c: CBCentralManager) {
        onBluetoothState?(c.state)
        if c.state == .poweredOn, wantScan { startScan() }
        if c.state != .poweredOn, linkState != .idle { lastError = "Bluetooth \(c.state.rawValue)"; linkState = .failed; onDisconnect?() }
    }

    public func centralManager(_ c: CBCentralManager, didDiscover p: CBPeripheral, advertisementData: [String: Any], rssi RSSI: NSNumber) {
        var hint: Discovery.AdvertHint? = nil
        if let sd = advertisementData[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data], let d = sd[Self.serviceCBUUID] { hint = Discovery.parseHint(d) }
        peripherals[p.identifier] = p
        peers[p.identifier] = DiscoveredPeer(id: p.identifier, name: p.name, rssi: RSSI.intValue, hint: hint, lastSeen: Date())
        publishPeers()
    }

    public func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) {
        linkState = .discovering
        p.discoverServices([Self.serviceCBUUID])
    }
    public func centralManager(_ c: CBCentralManager, didFailToConnect p: CBPeripheral, error: Error?) { fail("connect failed: \(error?.localizedDescription ?? "unknown")") }
    public func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) {
        guard p.identifier == active?.identifier else { return }
        let wasReady = linkState == .ready
        active = nil; chars = [:]; rxQueue = []
        linkState = .idle
        if wasReady || error != nil { onDisconnect?() }
    }
}

extension RelayBLECentral: CBPeripheralDelegate {
    public func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        guard error == nil, let s = p.services?.first(where: { $0.uuid == Self.serviceCBUUID }) else { fail("RELAY service not found"); return }
        p.discoverCharacteristics([Self.controlUUID, Self.rxUUID, Self.txUUID, Self.statusUUID], for: s)
    }

    public func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
        guard error == nil, let list = s.characteristics else { fail("characteristic discovery failed"); return }
        func find(_ u: CBUUID) -> CBCharacteristic? { list.first { $0.uuid == u } }
        guard let ctl = find(Self.controlUUID), let rx = find(Self.rxUUID), let tx = find(Self.txUUID), let st = find(Self.statusUUID) else { fail("missing RELAY characteristic"); return }
        // PROTOCOL_CONSTANTS section 3 properties
        guard ctl.properties.contains(.write), ctl.properties.contains(.indicate),
              rx.properties.contains(.writeWithoutResponse) || rx.properties.contains(.write),
              tx.properties.contains(.notify) || tx.properties.contains(.indicate),
              st.properties.contains(.notify), st.properties.contains(.write) else { fail("characteristic properties do not match RELAY/1"); return }
        chars = [.control: ctl, .rx: rx, .tx: tx, .status: st]
        // No MTU assumption: use what CoreBluetooth reports; refuse < 20.
        let w = min(p.maximumWriteValueLength(for: .withResponse), p.maximumWriteValueLength(for: .withoutResponse))
        guard w >= RelayConstants.minATTValueLength else { fail("ATT value length \(w) < 20"); return }
        attValueLength = w
        linkState = .subscribing
        pendingSubscriptions = [.control, .tx, .status]
        for c in [Characteristic.control, .tx, .status] { p.setNotifyValue(true, for: chars[c]!) }
    }

    public func peripheral(_ p: CBPeripheral, didUpdateNotificationStateFor ch: CBCharacteristic, error: Error?) {
        guard error == nil, ch.isNotifying else { fail("subscribe failed for \(ch.uuid): \(error?.localizedDescription ?? "not notifying")"); return }
        if let c = chars.first(where: { $0.value.uuid == ch.uuid })?.key { pendingSubscriptions.remove(c) }
        if pendingSubscriptions.isEmpty && linkState == .subscribing {
            linkState = .ready
            onReady?()
        }
    }

    public func peripheral(_ p: CBPeripheral, didUpdateValueFor ch: CBCharacteristic, error: Error?) {
        guard error == nil, let v = ch.value else { return }
        if ch.uuid == Self.controlUUID { onValue?(.control, v) }
        else if ch.uuid == Self.txUUID { onValue?(.tx, v) }
        else if ch.uuid == Self.statusUUID { onValue?(.status, v) }
    }

    public func peripheral(_ p: CBPeripheral, didWriteValueFor ch: CBCharacteristic, error: Error?) {
        if let e = error { lastError = "write failed: \(e.localizedDescription)" }
    }

    public func peripheralIsReady(toSendWriteWithoutResponse p: CBPeripheral) { flushRX() }
}
#endif
