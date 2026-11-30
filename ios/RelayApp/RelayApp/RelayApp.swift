import SwiftUI

@main
struct RelayApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .tint(Theme.accent)
                .onAppear { model.bootstrap() }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel
    init() {
        let a = UITabBarAppearance(); a.configureWithOpaqueBackground()
        a.backgroundColor = UIColor { $0.userInterfaceStyle == .dark ? UIColor(hex: 0x182234) : UIColor(hex: 0xFFFFFF) }
        UITabBar.appearance().standardAppearance = a; UITabBar.appearance().scrollEdgeAppearance = a
    }
    var body: some View {
        TabView {
            HomeView().tabItem { Label("Home", systemImage: "house.fill") }
            MeshView().tabItem { Label("Network", systemImage: "point.3.connected.trianglepath.dotted") }
            MissionsView().tabItem { Label("Checks", systemImage: "checklist") }
            CommunicationView().tabItem { Label("Messages", systemImage: "bubble.left.and.bubble.right.fill") }
            MoreView().tabItem { Label("More", systemImage: "ellipsis.circle.fill") }
        }
    }
}
