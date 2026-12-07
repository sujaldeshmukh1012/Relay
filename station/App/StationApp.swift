import SwiftUI
import StationCore

extension Notification.Name { static let openCompose = Notification.Name("relay.station.openCompose") }

@main
struct StationApp: App {
    @StateObject private var model = StationModel()
    @State private var sheet: Sheet?

    enum Sheet: String, Identifiable { case enroll, connect, compose; var id: String { rawValue } }

    var body: some Scene {
        Window("RELAY Station", id: "main") {
            DashboardView(sheet: $sheet)
                .environmentObject(model)
                .frame(minWidth: 1100, minHeight: 700)
                .onAppear { model.boot() }
                .onReceive(NotificationCenter.default.publisher(for: .openCompose)) { _ in sheet = .compose }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in model.shutdown() }
                .sheet(item: $sheet) { s in
                    switch s {
                    case .enroll: EnrollSheet().environmentObject(model)
                    case .connect: ConnectSheet().environmentObject(model)
                    case .compose: ComposeSheet().environmentObject(model)
                    }
                }
        }
        .commands {
            CommandMenu("Station") {
                Button("Send Message or Alert…") { model.composeRecipient = nil; sheet = .compose }.keyboardShortcut("n")
                Button("Enroll Device…") { sheet = .enroll }.keyboardShortcut("e")
                Button("Connection Info…") { sheet = .connect }.keyboardShortcut("i")
                Divider()
                Button("Import Existing Authority…") { importAuthority() }
                Button("Import Enrollments from Folder…") { importEnrollments() }
                Divider()
                Button("Export Messages (CSV)…") { model.export("messages") }
                Button("Export Records (CSV)…") { model.export("records") }
                Button("Export Telemetry (CSV)…") { model.export("telemetry") }
                Button("Export Ingest Log (CSV)…") { model.export("log") }
            }
        }
    }

    private func importEnrollments() {
        let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false
        p.message = "Choose a folder with *.blob.hex provisioning blobs (for example ~/.relay/exercise-ws). Tip: press Cmd+Shift+G to type a path."
        guard p.runModal() == .OK, let url = p.url else { return }
        let a = NSAlert(); a.messageText = model.importEnrollments(from: url); a.runModal()
    }

    private func importAuthority() {
        let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false
        p.message = "Choose a relay-tool authority folder (authority.key, workspace.hex). The current station data is moved aside, not deleted."
        guard p.runModal() == .OK, let url = p.url else { return }
        let a = NSAlert(); a.messageText = "Replace this station's authority?"
        a.informativeText = "Current station data will be moved to a backup folder in Application Support and the station restarts with the imported workspace."
        a.addButton(withTitle: "Import"); a.addButton(withTitle: "Cancel")
        guard a.runModal() == .alertFirstButtonReturn else { return }
        if let err = model.importAuthority(from: url) { let e = NSAlert(); e.messageText = err; e.runModal() }
    }
}
