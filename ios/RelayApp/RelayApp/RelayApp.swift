import SwiftUI

@main
struct RelayApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .onAppear { model.bootstrap() }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        TabView {
            InfrastructureView().tabItem { Label("Infrastructure", systemImage: "server.rack") }
            NearbyView().tabItem { Label("Nearby", systemImage: "dot.radiowaves.left.and.right") }
            CommunicationView().tabItem { Label("Messages", systemImage: "bubble.left.and.bubble.right") }
            MissionsView().tabItem { Label("Missions", systemImage: "checklist") }
            EvidenceView().tabItem { Label("Evidence", systemImage: "square.and.pencil") }
            DiagnosticsView().tabItem { Label("Diagnostics", systemImage: "stethoscope") }
        }
    }
}
