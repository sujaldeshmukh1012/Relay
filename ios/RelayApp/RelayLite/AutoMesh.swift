import SwiftUI
import Foundation
import RelayFabric
import RelayBLE
import RelayKit

/// Voluntary, automatic mesh participation for RELAY Lite.
/// Opt-in switch (default on). While it is on and the app is open, the phone keeps searching, connects to a nearby team device it has not
/// shared with recently, exchanges whatever each side is missing, disconnects when the exchange goes quiet, and repeats. No tapping.
/// Limits (honest): works while the app is running; phones connect to beacons (MIP-1 central role), not directly to other phones.
final class AutoMesh: ObservableObject {
    @Published var enabled: Bool { didSet { UserDefaults.standard.set(enabled, forKey: "lite.mesh.auto") } }
    @Published var status = "Starting"
    @Published var syncs = 0
    @Published var lastSync: Date?

    private weak var model: AppModel?
    private var timer: Timer?
    private var lastSynced: [UUID: Date] = [:]
    private var current: UUID?
    private var sessionBegan: Date?
    private var lastActivity = Date()
    private var lastCounters = -1
    private let cooldown: TimeInterval = 45
    private var lastScanRestart = Date.distantPast

    init() { enabled = UserDefaults.standard.object(forKey: "lite.mesh.auto") as? Bool ?? true }

    func start(_ m: AppModel) {
        model = m
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.tick() }
    }
    /// Forget cooldowns so the next pass shares again (used right after sending something).
    func syncSoon() { lastSynced.removeAll() }

    private func tick() {
        guard let m = model else { return }
        guard enabled else { status = "Sharing is off. Switch it on to join the mesh."; return }
        guard m.infra.bluetooth == .poweredOn else { status = "Bluetooth is off"; return }
        guard m.node?.trust != nil, !m.onDemoTeam else { status = "Add your team invite to join the mesh"; return }
        let now = Date()
        if m.sessionState.isLive {
            let st = m.stats
            let c = m.sessionState.stage + st.objectsSent + st.objectsStored + st.framesSent + st.framesReceived + st.controlBytesSent + st.controlBytesReceived + st.dataBytesSent + st.dataBytesReceived + st.statusBytesSent + st.statusBytesReceived
            if c != lastCounters { lastCounters = c; lastActivity = now }
            status = "Sharing with a nearby device…"
            let began = sessionBegan ?? now
            if (m.sessionState.stage >= 4 && now.timeIntervalSince(lastActivity) > 10 && now.timeIntervalSince(began) > 15) || now.timeIntervalSince(began) > 60 {
                if let id = current { lastSynced[id] = now }
                syncs += 1; lastSync = now
                m.disconnect(); current = nil; sessionBegan = nil
            }
            return
        }
        if let id = current { lastSynced[id] = now; current = nil; sessionBegan = nil }      // the session ended by itself
        if m.linkState == "idle" { m.startScan() }                                          // keep searching
        // safety net: if every known device looks stale and nothing is happening, restart the scan so the phone re-discovers what is still in range
        if m.linkState == "scanning", !m.peers.contains(where: { now.timeIntervalSince($0.lastSeen) < 15 }), now.timeIntervalSince(lastScanRestart) > 25 {
            lastScanRestart = now; m.stopScan(); DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { m.startScan() }
        }
        let ready = m.peers.filter { !m.mesh.isBlocked($0.id.uuidString) && now.timeIntervalSince($0.lastSeen) < 15 && (lastSynced[$0.id].map { now.timeIntervalSince($0) > cooldown } ?? true) }
        if let p = ready.max(by: { $0.rssi < $1.rssi }), m.linkState == "scanning" || m.linkState == "idle" {
            current = p.id; sessionBegan = now; lastActivity = now; lastCounters = -1
            status = "Found a nearby device. Sharing…"
            m.connect(p)
        } else if m.peers.isEmpty { status = "Looking for nearby team devices…" }
        else { status = "Up to date with nearby devices" }
    }
}
