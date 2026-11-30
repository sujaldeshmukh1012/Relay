import SwiftUI
import RelayProtocol
import RelayKit

// MARK: - Cloud relay screen

struct LiteCloudView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var cloud: CloudRelay
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    var body: some View {
        Screen(title: "Cloud relay") {
            HeroCard {
                VStack(alignment: .leading, spacing: 8) {
                    Text(cloud.meshAlone ? "MESH ALONE" : "MESH ACTIVE").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                    Text(cloud.enabled ? cloud.status : "Cloud relay is off").font(.system(size: 22, weight: .bold)).foregroundColor(.white)
                    Text(cloud.detail).font(.system(size: 14)).foregroundColor(Theme.heroMuted)
                    HStack(spacing: 8) { Pill(text: cloud.online ? "Internet on" : "No internet", icon: cloud.online ? "wifi" : "wifi.slash", tint: cloud.online ? Theme.heroSignal : Theme.heroMuted); if cloud.busy { Pill(text: "Working…", icon: "arrow.triangle.2.circlepath", tint: Theme.heroSignal) } }
                    Button("Sync with cloud now") { cloud.syncNow() }.buttonStyle(PrimaryButtonStyle(tint: Theme.heroAction, fg: Theme.onHeroAction)).disabled(!cloud.online || !cloud.configured)
                }
            }
            HStack(spacing: 12) {
                MetricTile(value: "\(cloud.totalPushed)", label: "sent to cloud", icon: "icloud.and.arrow.up.fill", tint: Theme.signal)
                MetricTile(value: "\(cloud.totalPulled)", label: "from cloud", icon: "icloud.and.arrow.down.fill", tint: Theme.accent)
            }
            Card {
                VStack(alignment: .leading, spacing: 0) {
                    Toggle("Use the cloud when the mesh is not enough", isOn: $cloud.enabled).tint(Theme.signal).padding(.vertical, 6)
                    Hairline(); KV(key: "Last sent", value: cloud.lastPush.map { Friendly.ago($0, now: now) } ?? "never")
                    Hairline(); KV(key: "Last checked", value: cloud.lastPull.map { Friendly.ago($0, now: now) } ?? "never")
                    Hairline(); KV(key: "Cloud project", value: cloud.configured ? "Firebase (Firestore)" : "not set up", tint: cloud.configured ? nil : Theme.attention)
                }
            }
            if let e = cloud.lastError { Card { Text(e).font(.system(size: 13)).foregroundColor(Theme.danger) } }
            SectionTitle(text: "How it works")
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    step("1", "The mesh comes first.", "Phones pass messages to each other over Bluetooth. No internet needed.")
                    step("2", "No other device nearby?", "After a few seconds alone, this phone backs its messages up to the cloud.")
                    step("3", "Far away but online?", "A phone with internet fetches everything from the cloud and stores it.")
                    step("4", "Then Bluetooth takes over.", "That phone passes the messages on to devices around it that have no internet.")
                }
            }
            Text("The cloud is only a courier. Every item is signed, so a phone accepts it only from your team, exactly as over Bluetooth. Messages are not encrypted.").font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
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
