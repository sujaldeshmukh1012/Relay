import SwiftUI
import RelayProtocol

@main
struct RelayLiteApp: App {
    @StateObject private var model = AppModel()
    @StateObject private var station = StationLink()
    @StateObject private var mesh = AutoMesh()
    @StateObject private var alerts = AlertMonitor()
    var body: some Scene {
        WindowGroup {
            LiteRoot().environmentObject(model).environmentObject(station).environmentObject(mesh).environmentObject(alerts).tint(Theme.accent)
                .onAppear { model.wantedTypes = [MessageType.message.rawValue, MessageType.workspaceUpdate.rawValue]; model.bootstrap(); station.start(model); mesh.start(model); alerts.start(model) }
        }
    }
}

struct LiteRoot: View {
    @EnvironmentObject var alerts: AlertMonitor
    init() {
        let a = UITabBarAppearance(); a.configureWithOpaqueBackground()
        a.backgroundColor = UIColor { $0.userInterfaceStyle == .dark ? UIColor(hex: 0x182234) : UIColor(hex: 0xFFFFFF) }
        UITabBar.appearance().standardAppearance = a; UITabBar.appearance().scrollEdgeAppearance = a
    }
    var body: some View {
        TabView {
            LiteMessagesView().tabItem { Label("Messages", systemImage: "bubble.left.and.bubble.right.fill") }
            MeshView().tabItem { Label("Network", systemImage: "point.3.connected.trianglepath.dotted") }
            LiteCloudView().tabItem { Label("Station", systemImage: "laptopcomputer") }
            NavigationStack { SystemPage() }.tabItem { Label("Team", systemImage: "person.3.fill") }
        }
        .fullScreenCover(item: $alerts.active, onDismiss: { alerts.stopAlarm() }) { AlertPopup(alert: $0).environmentObject(alerts) }
    }
}
