import SwiftUI
import PhotosUI
import RelayProtocol
import RelayKit

/// "AI assistant": drafts evidence from a description and/or photo with Firebase AI Logic. Output is saved ONLY as CANDIDATE evidence
/// (core spec: AI is never authoritative); a person validates it into a new OBSERVED atom on the Evidence page.
struct AIPage: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject var ai: AIService
    @State private var text = ""
    @State private var photoItem: PhotosPickerItem?
    @State private var image: UIImage?
    @State private var results: [AIObservation] = []
    @State private var saved = false
    @State private var showSetup = false

    var body: some View {
        Page(title: "Smart report (AI)") {
            provenance
            if !ai.configured || showSetup { setupCard }
            draftCard
            if !results.isEmpty { resultsCard }
            Text("The AI only drafts. Its suggestions never count toward a site check until a person confirms them (More > Add a field report). Without internet or AI, everything else keeps working.")
                .font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
        }
    }

    private var provenance: some View {
        HeroCard {
            VStack(alignment: .leading, spacing: 8) {
                Text("WHERE THE AI RUNS").font(.system(size: 11, weight: .heavy)).tracking(1.2).foregroundColor(Theme.heroSignal)
                Text(ai.configured ? "Online AI (Google Firebase)" : "Not set up").font(.system(size: 24, weight: .bold)).foregroundColor(.white)
                Text(ai.configured ? "Model \(ai.model). Sends your text and photo to Google's servers, needs the internet." : "Add a Firebase project to enable cloud AI drafting.").font(.system(size: 14)).foregroundColor(Theme.heroMuted)
                HStack(spacing: 8) {
                    Pill(text: model.telemetry.connectivity == "Offline" ? "Offline" : "Online", icon: model.telemetry.connectivity == "Offline" ? "wifi.slash" : "wifi", tint: model.telemetry.connectivity == "Offline" ? Theme.heroMuted : Theme.heroSignal)
                    if let ms = ai.lastLatencyMs { Pill(text: "\(ms) ms last call", icon: "bolt.fill", tint: Theme.heroSignal) }
                }
                if ai.configured { Button(showSetup ? "Hide settings" : "Settings") { showSetup.toggle() }.font(.footnote.weight(.semibold)).foregroundColor(Theme.heroAction) }
            }
        }
    }

    private var setupCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Text("Firebase setup").font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary)
                Text("In the Firebase console: create a project, add an iOS app with bundle ID \(Bundle.main.bundleIdentifier ?? "org.relay.reference.RelayApp"), and turn on Firebase AI Logic (Gemini Developer API). Paste the project ID and the iOS API key here. They are stored in this phone's Keychain only.")
                    .font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                TextField("Firebase project ID", text: $ai.projectID).textInputAutocapitalization(.never).autocorrectionDisabled().textFieldStyle(.roundedBorder)
                SecureField("API key (from GoogleService-Info.plist)", text: $ai.apiKey).textInputAutocapitalization(.never).autocorrectionDisabled().textFieldStyle(.roundedBorder)
                TextField("Model", text: $ai.model).textInputAutocapitalization(.never).autocorrectionDisabled().textFieldStyle(.roundedBorder)
                SecureField("App Check debug token (optional)", text: $ai.appCheckToken).textInputAutocapitalization(.never).autocorrectionDisabled().textFieldStyle(.roundedBorder)
                Text("If App Check is enforced for Firebase AI Logic: register a debug token in the Firebase console (App Check > your iOS app > Manage debug tokens) and paste the same value here. Settings come from \(ai.configSource).").font(.system(size: 11)).foregroundColor(Theme.textMuted)
            }
        }
    }

    private var draftCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Text("Write a quick report").font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary)
                Text("Describe what you see, or add a photo of the site. Example: \"North shelter has about 80 cots, two water tanks are full, the generator is running.\"").font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                TextEditor(text: $text).frame(minHeight: 90).padding(6).background(Theme.surfaceRaised).clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                HStack(spacing: 10) {
                    PhotosPicker(selection: $photoItem, matching: .images) { Label(image == nil ? "Add photo" : "Change photo", systemImage: "photo").frame(maxWidth: .infinity) }.buttonStyle(SecondaryButtonStyle())
                    if image != nil { Button("Remove") { image = nil; photoItem = nil }.buttonStyle(SecondaryButtonStyle()) }
                }
                if let image { Image(uiImage: image).resizable().scaledToFit().frame(maxHeight: 160).clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous)) }
                Button { Task { await run() } } label: { HStack { if ai.busy { ProgressView().tint(Theme.onAccent) }; Text(ai.busy ? "Asking the AI…" : "Create draft with AI") } }
                    .buttonStyle(PrimaryButtonStyle()).disabled(ai.busy || (text.isEmpty && image == nil) || !ai.configured).opacity((ai.busy || (text.isEmpty && image == nil) || !ai.configured) ? 0.5 : 1)
                if let e = ai.lastError { Text(e).font(.system(size: 13)).foregroundColor(Theme.danger) }
            }
        }
        .onChange(of: photoItem) { item in
            guard let item else { return }
            Task { if let d = try? await item.loadTransferable(type: Data.self), let img = UIImage(data: d) { await MainActor.run { image = img } } }
        }
    }

    private var resultsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "AI draft report", trailing: "\(results.count) item\(results.count == 1 ? "" : "s")")
            ForEach(results) { o in
                Card {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack { Text(DemoContract.predicateNames[o.predicate] ?? "Item \(o.predicate)").font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.textPrimary); Spacer(); Text(o.valueText).font(.system(size: 15, weight: .bold)).foregroundColor(Theme.accent) }
                        HStack(spacing: 8) { Pill(text: "AI is \(o.confidence) confidence", tint: o.confidence == "high" ? Theme.supported : o.confidence == "medium" ? Theme.attention : Theme.info); Pill(text: "Suggestion", icon: "sparkles", tint: Theme.signal) }
                        Text(o.rationale).font(.system(size: 13)).foregroundColor(Theme.textSecondary)
                    }
                }
            }
            Button(saved ? "Saved as suggestions" : "Save as suggested reports") { save() }.buttonStyle(PrimaryButtonStyle()).disabled(saved || model.contracts.isEmpty).opacity(saved || model.contracts.isEmpty ? 0.5 : 1)
            Text(model.contracts.isEmpty ? "Create the demo shelter check first (Checks tab)." : saved ? "Open More > Add a field report to confirm each suggestion so it counts." : "Nothing is saved until you tap Save. Saved items are suggestions only.").font(.system(size: 12)).foregroundColor(Theme.textMuted).padding(.horizontal, 4)
        }
    }

    private func run() async {
        saved = false; results = []
        do { results = try await ai.draft(description: text, imageJPEG: image?.jpegForAI()); if results.isEmpty { ai.lastError = "The AI found nothing it could state with confidence. Try adding more detail." } }
        catch { /* AIService already published a friendly message */ }
    }
    private func save() {
        let note = "AI draft via Firebase AI Logic (\(ai.model), cloud)"
        for o in results { model.saveAICandidate(o, provenance: note) }
        saved = true
    }
}
