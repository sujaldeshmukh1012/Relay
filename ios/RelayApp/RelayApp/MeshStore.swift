import SwiftUI
import Foundation

/// Persistent registry of devices this phone has actually observed (BLE advertisement) or authenticated (session).
/// Nothing is invented: every field is filled from a real advertisement, session event or session counter.
struct KnownNode: Codable, Identifiable, Equatable {
    var id: String                    // BLE peripheral UUID string (stable per phone) or device id hex for members never seen over BLE
    var bleUUID: String?
    var deviceIDHex: String?          // set only after a session authenticated the peer
    var name: String?
    var firstSeen: Date
    var lastSeen: Date
    var lastRSSI: Int?
    var tempIDHex: String?            // unauthenticated advertisement hint, rotating
    var capsLow16: UInt16?
    var sessions = 0
    var authenticatedSessions = 0
    var bytesSent = 0, bytesReceived = 0
    var objectsSent = 0, objectsStored = 0, objectsRejected = 0
    var lastSessionEnd: Date?
    var lastCloseReason: UInt16?
    var blocked: Bool? = nil          // "forgotten": never auto-connect; can be allowed again
    var roles: UInt32?                // from the workspace credential, if known
    var shortID: String { String((deviceIDHex ?? id).replacingOccurrences(of: "-", with: "").prefix(8)).uppercased() }
}

final class MeshStore: ObservableObject {
    @Published private(set) var nodes: [KnownNode] = []
    private let key = "relay.mesh.nodes.v1"

    init() {
        if let d = UserDefaults.standard.data(forKey: key), let n = try? JSONDecoder().decode([KnownNode].self, from: d) { nodes = n }
    }
    private func save() { if let d = try? JSONEncoder().encode(nodes) { UserDefaults.standard.set(d, forKey: key) } }
    private func index(_ id: String) -> Int? { nodes.firstIndex { $0.id == id } }

    func noteAdvert(uuid: String, name: String?, rssi: Int, tempID: String?, caps: UInt16?, at: Date = Date()) {
        if let i = index(uuid) {
            nodes[i].lastSeen = at; nodes[i].lastRSSI = rssi; nodes[i].tempIDHex = tempID ?? nodes[i].tempIDHex
            nodes[i].capsLow16 = caps ?? nodes[i].capsLow16; if let name { nodes[i].name = name }
        } else {
            nodes.append(KnownNode(id: uuid, bleUUID: uuid, deviceIDHex: nil, name: name, firstSeen: at, lastSeen: at, lastRSSI: rssi, tempIDHex: tempID, capsLow16: caps))
        }
    }
    func noteSessionStart(uuid: String) { if let i = index(uuid) { nodes[i].sessions += 1; save() } }
    func noteAuthenticated(uuid: String, deviceID: String, roles: UInt32?) {
        guard let i = index(uuid) else { return }
        nodes[i].deviceIDHex = deviceID; nodes[i].authenticatedSessions += 1; nodes[i].roles = roles ?? nodes[i].roles
        // a member entry created earlier from the credential list for this device is now the same node
        nodes.removeAll { $0.id == deviceID && $0.bleUUID == nil }
        save()
    }
    func noteSessionEnd(uuid: String, sent: Int, received: Int, objSent: Int, objStored: Int, objRejected: Int, reason: UInt16?) {
        guard let i = index(uuid) else { return }
        nodes[i].bytesSent += sent; nodes[i].bytesReceived += received
        nodes[i].objectsSent += objSent; nodes[i].objectsStored += objStored; nodes[i].objectsRejected += objRejected
        nodes[i].lastSessionEnd = Date(); nodes[i].lastCloseReason = reason; save()
    }
    /// Workspace members known from credentials but never observed over BLE by this phone.
    func noteMember(deviceID: String, roles: UInt32) {
        if nodes.contains(where: { $0.deviceIDHex == deviceID || $0.id == deviceID }) {
            if let i = nodes.firstIndex(where: { $0.deviceIDHex == deviceID }), nodes[i].roles != roles { nodes[i].roles = roles }
            return
        }
        nodes.append(KnownNode(id: deviceID, bleUUID: nil, deviceIDHex: deviceID, name: nil, firstSeen: Date(), lastSeen: .distantPast, roles: roles))
        save()
    }
    func forget(_ id: String) { nodes.removeAll { $0.id == id }; save() }
    /// Forget = stop auto-connecting to this device (it stays known so it can be allowed again).
    func setBlocked(_ id: String, _ b: Bool) { if let i = index(id) { nodes[i].blocked = b ? true : nil; save() } }
    func isBlocked(_ uuid: String) -> Bool { nodes.first { $0.id == uuid || $0.bleUUID == uuid }?.blocked == true }
}
