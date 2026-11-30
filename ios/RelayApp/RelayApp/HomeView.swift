import SwiftUI
import CoreLocation
import RelayFabric
import RelayKit
import RelayBLE

// MARK: - shared small views

struct SessionStepper: View {
    let stage: Int
    private let names = ["Link", "Identity", "Trust", "Limits", "Contents", "Exchange"]
    var tone: Color = Theme.heroSignal
    var textColor: Color = Theme.heroMuted
    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            ForEach(0..<names.count, id: \.self) { i in
                VStack(spacing: 6) {
                    ZStack {
                        Circle().fill(i <= stage ? tone : tone.opacity(0.18)).frame(width: 18, height: 18)
                        if i < stage { Image(systemName: "checkmark").font(.system(size: 9, weight: .heavy)).foregroundColor(Theme.hero) }
                        else if i == stage { Circle().fill(Theme.hero).frame(width: 6, height: 6) }
                    }
                    Text(names[i]).font(.system(size: 10, weight: i == stage ? .bold : .regular)).foregroundColor(i <= stage ? Theme.heroText : textColor).lineLimit(1).minimumScaleFactor(0.6)
                }.frame(maxWidth: .infinity)
                if i < names.count - 1 { Rectangle().fill(i < stage ? tone : tone.opacity(0.18)).frame(height: 2).frame(maxWidth: 8).padding(.top, 8) }
            }
        }
    }
}

struct SignalBars: View {
    let bars: Int; var tint: Color = Theme.signal
    var body: some View {
        HStack(alignment: .bottom, spacing: 2) {
            ForEach(1...4, id: \.self) { i in
                RoundedRectangle(cornerRadius: 1.5).fill(i <= bars ? tint : Theme.divider).frame(width: 4, height: CGFloat(4 + i * 3))
            }
        }
    }
}

// MARK: - Home

struct HomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var tick = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var strongest: RelayBLECentral.DiscoveredPeer? { model.peers.max { $0.rssi < $1.rssi } }
    private var workspaceShort: String { String(model.infra.workspaceID.prefix(6)).uppercased() }

    var body: some View {
        Screen(title: "RELAY") {
            statusLine
            hero
            attention
            metrics
            thisPhone
            activityCard
        }
        .onReceive(timer) { tick = $0 }
    }

    // MARK: header line
    private var statusLine: some View {
        ScrollView(.horizontal, showsIndicators: false) { HStack(spacing: 8) {
            Pill(text: model.infra.workspaceTrusted ? "Team \(workspaceShort)" : "No team yet", icon: model.infra.workspaceTrusted ? "checkmark.shield.fill" : "shield.slash", tint: model.infra.workspaceTrusted ? Theme.supported : Theme.attention)
            Pill(text: model.infra.bluetooth == .poweredOn ? "Bluetooth on" : "Bluetooth off", icon: "dot.radiowaves.left.and.right", tint: model.infra.bluetooth == .poweredOn ? Theme.signal : Theme.danger)
            Spacer(minLength: 0)
        } }
    }

    // MARK: hero
    @ViewBuilder private var hero: some View {
        if model.sessionState.isLive {
            let f = model.sessionState.friendly
            HeroCard {
                VStack(alignment: .leading, spacing: 14) {
                    HStack { Text("CONNECTED").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal); Spacer(); Pill(text: model.connectedPeerTrusted ? "Trusted" : "Unverified", icon: model.connectedPeerTrusted ? "checkmark.seal.fill" : "questionmark", tint: model.connectedPeerTrusted ? Theme.heroSignal : Theme.heroMuted) }
                    Text(f.title).font(.system(size: 26, weight: .bold)).foregroundColor(Theme.heroText)
                    Text(f.detail).font(.system(size: 14)).foregroundColor(Theme.heroMuted)
                    SessionStepper(stage: model.sessionState.stage)
                    HStack(spacing: 18) {
                        stat("\(model.stats.objectsSent)", "shared"); stat("\(model.stats.objectsStored)", "received")
                        stat(Friendly.bytes(model.stats.dataBytesSent + model.stats.dataBytesReceived), "data")
                        stat("\(model.stats.handshakeMs) ms", "setup time")
                    }
                    Button("Disconnect") { model.disconnect() }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction))
                }
            }
        } else if !model.infra.workspaceTrusted || model.onDemoTeam {
            HeroCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("GET STARTED").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                    Text("Join your team").font(.system(size: 26, weight: .bold)).foregroundColor(Theme.heroText)
                    Text(model.onDemoTeam ? "This phone is on its own private demo team, so real team devices will not trust it. Add the invite from your team organiser under More > Settings & team." : "This phone needs an invite from your team organiser before it can trust nearby devices. Add it under More > Settings & team.").font(.system(size: 14)).foregroundColor(Theme.heroMuted)
                }
            }
        } else if let p = strongest {
            let sig = Friendly.signal(p.rssi)
            HeroCard {
                VStack(alignment: .leading, spacing: 12) {
                    Text("NEARBY").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                    Text(model.peers.count == 1 ? "1 device nearby" : "\(model.peers.count) devices nearby").font(.system(size: 26, weight: .bold)).foregroundColor(Theme.heroText)
                    HStack(spacing: 10) { SignalBars(bars: sig.bars, tint: Theme.heroSignal); Text("\(sig.label) signal · \(p.rssi) dBm").font(.system(size: 14)).foregroundColor(Theme.heroMuted) }
                    Button("Connect and share updates") { model.connect(p) }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction))
                }
            }
        } else {
            HeroCard {
                VStack(alignment: .leading, spacing: 12) {
                    Text(model.scanning ? "SCANNING" : "READY").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                    Text(model.scanning ? "Looking for devices…" : "No devices nearby").font(.system(size: 26, weight: .bold)).foregroundColor(Theme.heroText)
                    Text(model.scanning ? "Keep this phone close to another team phone or beacon. Nothing is shared until you connect." : "Search for nearby team phones and beacons over Bluetooth. No internet or mobile signal needed.").font(.system(size: 14)).foregroundColor(Theme.heroMuted)
                    Button(model.scanning ? "Stop searching" : "Search for devices") { model.scanning ? model.stopScan() : model.startScan() }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction))
                }
            }
        }
    }
    private func stat(_ v: String, _ l: String) -> some View {
        VStack(alignment: .leading, spacing: 1) { Text(v).font(.system(size: 16, weight: .bold, design: .rounded)).foregroundColor(Theme.heroText).monospacedDigit(); Text(l).font(.system(size: 11)).foregroundColor(Theme.heroMuted) }
    }

    // MARK: attention
    private var attentionItems: [(String, String, Color)] {
        var a: [(String, String, Color)] = []
        if model.infra.bluetooth != .poweredOn { a.append(("Bluetooth is not available", "Turn Bluetooth on in Settings to find nearby devices.", Theme.danger)) }
        if let s = model.infra.storage, s.constrained { a.append(("Storage is almost full", "\(s.objectCount) items saved. Older items may be removed.", Theme.attention)) }
        for c in model.contracts where c.state == .conflicted { a.append(("Reports disagree", "\(c.question) has reports that contradict each other. Open Checks to review.", Theme.attention)) }
        if model.locationDenied { a.append(("Location is off", "Allow location to show where this phone is on your Network screen.", Theme.info)) }
        return a
    }
    @ViewBuilder private var attention: some View {
        if !attentionItems.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                SectionTitle(text: "Needs attention")
                Card(padding: 0) {
                    VStack(spacing: 0) {
                        ForEach(Array(attentionItems.enumerated()), id: \.offset) { i, it in
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: "exclamationmark.circle.fill").foregroundColor(it.2).font(.system(size: 18)).padding(.top, 1)
                                VStack(alignment: .leading, spacing: 2) { Text(it.0).font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary); Text(it.1).font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
                                Spacer(minLength: 0)
                            }.padding(14)
                            if i < attentionItems.count - 1 { Hairline() }
                        }
                    }
                }
            }
        }
    }

    // MARK: metrics
    private var metrics: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "On this phone")
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
                MetricTile(value: "\(model.infra.storage?.objectCount ?? 0)", label: "items saved", icon: "internaldrive.fill")
                MetricTile(value: "\(model.contracts.count)", label: "site checks", icon: "checklist", tint: Theme.accent)
                MetricTile(value: "\(model.evidence.count)", label: "field reports", icon: "doc.text.magnifyingglass", tint: Theme.signal)
                MetricTile(value: "\(model.infra.pendingTransfers)", label: "waiting to be passed on", icon: "arrow.triangle.2.circlepath", tint: Theme.attention)
            }
            if let last = model.lastSyncAt { Text("Last update \(Friendly.ago(last, now: tick))").font(.footnote).foregroundColor(Theme.textMuted).padding(.horizontal, 4) }
        }
    }

    // MARK: this phone
    private var thisPhone: some View {
        let t = model.telemetry
        return VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "This phone")
            Card {
                VStack(spacing: 0) {
                    KV(key: "Device", value: "\(t.modelIdentifier) · \(t.systemVersion)")
                    Hairline()
                    KV(key: "Battery", value: t.batteryText, tint: t.batteryLevel >= 0 && t.batteryLevel < 0.2 && t.batteryState != .charging ? Theme.danger : nil, note: t.lowPower ? "Low Power Mode is on: Bluetooth scans may be slower." : nil)
                    Hairline()
                    KV(key: "Thermal state", value: t.thermal)
                    Hairline()
                    KV(key: "Internet", value: t.connectivity, note: "RELAY itself never needs it.")
                    Hairline()
                    KV(key: "Device ID", value: String(model.infra.deviceID.prefix(16)).uppercased(), mono: true, note: "Your phone's ID on the team (first 16 characters).")
                    Hairline()
                    locationBlock
                }
            }
        }
    }
    @ViewBuilder private var locationBlock: some View {
        let t = model.telemetry
        if t.locationAuth == .notDetermined {
            VStack(alignment: .leading, spacing: 8) {
                KV(key: "Location", value: "Not shared")
                Text("Location is shown only on this screen and is never added to reports or sent to other devices.").font(.system(size: 12)).foregroundColor(Theme.textMuted)
                Button("Show my location") { t.enableLocation() }.buttonStyle(SecondaryButtonStyle())
            }.padding(.top, 4)
        } else if model.locationDenied {
            VStack(alignment: .leading, spacing: 8) {
                KV(key: "Location", value: t.locationAuthText, tint: Theme.attention)
                Button("Open Settings") { if let u = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(u) } }.buttonStyle(SecondaryButtonStyle())
            }.padding(.top, 4)
        } else if let l = t.location {
            KV(key: "Position", value: String(format: "%.5f°, %.5f°", l.coordinate.latitude, l.coordinate.longitude), mono: true, note: t.place)
            Hairline()
            KV(key: "Accuracy", value: String(format: "± %.0f m", l.horizontalAccuracy))
            Hairline()
            KV(key: "Altitude", value: l.verticalAccuracy >= 0 ? String(format: "%.0f m (± %.0f)", l.altitude, l.verticalAccuracy) : "unavailable")
            Hairline()
            KV(key: "Speed", value: l.speed >= 0 ? String(format: "%.1f m/s", l.speed) : "unavailable")
            Hairline()
            KV(key: "Heading", value: (t.heading?.trueHeading ?? -1) >= 0 ? String(format: "%.0f° true", t.heading!.trueHeading) : "unavailable")
            Hairline()
            KV(key: "Fix", value: Friendly.ago(l.timestamp, now: tick))
        } else {
            KV(key: "Location", value: "Waiting for a fix…")
        }
    }

    // MARK: activity
    private var activityCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "Recent activity")
            Card(padding: 0) {
                if model.activity.isEmpty {
                    Text("Nothing yet. Updates appear here when this phone finds, trusts or shares information with another device.").font(.system(size: 14)).foregroundColor(Theme.textSecondary).padding(16)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(model.activity.prefix(8).enumerated()), id: \.element.id) { i, a in
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: a.icon).font(.system(size: 13, weight: .semibold)).foregroundColor(color(a.tone)).frame(width: 28, height: 28).background(color(a.tone).opacity(0.13)).clipShape(Circle())
                                VStack(alignment: .leading, spacing: 2) { Text(a.text).font(.system(size: 14)).foregroundColor(Theme.textPrimary); Text(Friendly.ago(a.time, now: tick)).font(.system(size: 12)).foregroundColor(Theme.textMuted) }
                                Spacer(minLength: 0)
                            }.padding(.horizontal, 14).padding(.vertical, 11)
                            if i < min(model.activity.count, 8) - 1 { Hairline().padding(.leading, 54) }
                        }
                    }
                }
            }
        }
    }
    private func color(_ t: ActivityTone) -> Color {
        switch t { case .neutral: return Theme.info; case .signal: return Theme.signal; case .ok: return Theme.supported; case .warn: return Theme.attention; case .bad: return Theme.danger }
    }
}

extension AppModel { var locationDenied: Bool { telemetry.locationAuth == .denied || telemetry.locationAuth == .restricted } }
extension Theme { static let heroAction = Color(hex: 0xDDE6FF); static let onHeroAction = Color(hex: 0x152952) }
