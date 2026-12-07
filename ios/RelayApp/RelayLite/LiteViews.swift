import SwiftUI
import RelayProtocol
import RelayKit

// MARK: - Station screen

struct LiteCloudView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var station: StationLink
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    var body: some View {
        Screen(title: "Station") {
            HeroCard {
                VStack(alignment: .leading, spacing: 8) {
                    Text("RELAY STATION").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                    Text(station.status).font(.system(size: 22, weight: .bold)).foregroundColor(.white)
                    Text(station.detail).font(.system(size: 14)).foregroundColor(Theme.heroMuted)
                    if station.busy { Pill(text: "Working…", icon: "arrow.triangle.2.circlepath", tint: Theme.heroSignal) }
                    Button("Sync with station now") { station.syncNow() }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction)).disabled(!station.configured || station.busy)
                }
            }
            HStack(spacing: 12) {
                MetricTile(value: "\(station.totalPushed)", label: "sent to station", icon: "laptopcomputer.and.arrow.down", tint: Theme.signal)
                MetricTile(value: "\(station.totalPulled)", label: "from station", icon: "laptopcomputer", tint: Theme.accent)
            }
            Card {
                VStack(alignment: .leading, spacing: 0) {
                    Toggle("Sync with the station", isOn: $station.enabled).tint(Theme.signal).padding(.vertical, 6)
                    Hairline()
                    VStack(alignment: .leading, spacing: 4) {
                        Text(station.urlText.isEmpty ? (station.discoveredURL.map { "Found on this network: \($0)" } ?? "Station address (searching this Wi-Fi…)") : "Station address (typed)").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                        TextField("Automatic on this Wi-Fi, or type an address", text: $station.urlText).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).font(.system(size: 15, design: .monospaced))
                    }.padding(.vertical, 8)
                    Hairline()
                    Toggle("Share my position with the station", isOn: $station.shareLocation).tint(Theme.signal).padding(.vertical, 6)
                    Hairline(); KV(key: "Position", value: station.positionStatus(model.telemetry), tint: station.shareLocation && model.telemetry.location == nil ? Theme.attention : nil)
                    Hairline(); KV(key: "Last sent", value: station.lastPush.map { Friendly.ago($0, now: now) } ?? "never")
                    Hairline(); KV(key: "Last checked", value: station.lastPull.map { Friendly.ago($0, now: now) } ?? "never")
                    Hairline(); KV(key: "Last report", value: station.lastReport.map { Friendly.ago($0, now: now) } ?? "never")
                }
            }
            if let e = station.lastError { Card { Text(e).font(.system(size: 13)).foregroundColor(Theme.danger) } }
            SectionTitle(text: "How it works")
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    step("1", "The mesh comes first.", "Phones and beacons pass messages over Bluetooth. No internet needed.")
                    step("2", "The station is the record.", "When this phone can reach the station (same Wi-Fi, or its tunnel address), it uploads what it holds and fetches what it is missing.")
                    step("3", "Everything is verified.", "The station checks every record before storing it, and this phone checks everything it gets back, exactly as over Bluetooth.")
                    step("4", "Position is opt-in.", "Your location goes to the station only if you switch it on above. Battery level is always reported.")
                }
            }
            Text("The station is only a courier and archive. Messages are signed, not encrypted.").font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
        }
        .onReceive(timer) { now = $0 }
    }
    private func step(_ n: String, _ t: String, _ d: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(n).font(.system(size: 14, weight: .bold)).foregroundColor(.white).frame(width: 26, height: 26).background(Theme.signal).clipShape(Circle())
            VStack(alignment: .leading, spacing: 2) { Text(t).font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary); Text(d).font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
        }
    }
}
