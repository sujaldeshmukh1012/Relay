import SwiftUI
import UIKit
import Security
import Foundation

/// Firebase AI Logic client (Gemini Developer API through the Firebase proxy), used ONLY to draft candidate evidence.
/// REST contract taken from the official SDK source (firebase-ios-sdk, FirebaseAI): endpoint https://firebasevertexai.googleapis.com,
/// version v1beta, resource projects/{project}/models/{model}, headers x-goog-api-key and X-Ios-Bundle-Identifier (+ X-Firebase-AppCheck when enabled).
/// The API key lives in the Keychain; nothing secret is stored in the repo. AI output is never authoritative: callers store it as CANDIDATE.

struct AIObservation: Identifiable, Equatable {
    let id = UUID()
    let predicate: UInt32
    let boolValue: Bool?
    let intValue: Int?
    let confidence: String
    let rationale: String
    var valueText: String { predicate == 1 ? "\(intValue ?? 0) people" : ((boolValue ?? false) ? "Yes" : "No") }
}

enum AIError: LocalizedError {
    case notConfigured, offline, http(Int, String), badResponse(String)
    var errorDescription: String? {
        switch self {
        case .notConfigured: return "AI is not set up. Add your Firebase project ID and API key under More > Smart report (AI)."
        case .offline: return "AI needs the internet and this phone is offline. Add a field report by hand instead."
        case .http(let c, let m): return "Firebase AI Logic returned HTTP \(c): \(m)"
        case .badResponse(let m): return "The AI response could not be read (\(m))."
        }
    }
}

enum KeychainStore {
    static func set(_ value: String, account: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "org.relay.reference.ai", kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        guard !value.isEmpty else { return }
        var add = base; add[kSecValueData as String] = Data(value.utf8); add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }
    static func get(account: String) -> String {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "org.relay.reference.ai", kSecAttrAccount as String: account, kSecReturnData as String: true]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return "" }
        return String(data: d, encoding: .utf8) ?? ""
    }
}

final class AIService: ObservableObject {
    @Published var projectID: String { didSet { UserDefaults.standard.set(projectID, forKey: "relay.ai.project") } }
    @Published var model: String { didSet { UserDefaults.standard.set(model, forKey: "relay.ai.model") } }
    @Published var apiKey: String { didSet { KeychainStore.set(apiKey, account: "firebase-api-key") } }
    /// App Check debug token registered in the Firebase console (App Check > your iOS app > Manage debug tokens). Exchanged for a real token over REST.
    @Published var appCheckToken: String { didSet { KeychainStore.set(appCheckToken, account: "appcheck-debug-token"); cachedAppCheck = nil } }
    @Published var configSource = "not set"
    private var appID = "", projectNumber = ""
    private var cachedAppCheck: (token: String, expires: Date)?
    @Published var busy = false
    @Published var lastLatencyMs: Int?
    @Published var lastError: String?

    init() {
        projectID = UserDefaults.standard.string(forKey: "relay.ai.project") ?? ""
        var m = UserDefaults.standard.string(forKey: "relay.ai.model") ?? "gemini-3-flash-preview"
        if ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-3.8-flash"].contains(m) { m = "gemini-3-flash-preview" }   // retired or overloaded for this project
        model = m
        apiKey = KeychainStore.get(account: "firebase-api-key")
        appCheckToken = KeychainStore.get(account: "appcheck-debug-token")
        loadBundledConfig()
    }

    /// GoogleService-Info.plist (git-ignored, bundled by the build) supplies the defaults; values typed in the app win.
    private func loadBundledConfig() {
        guard let url = Bundle.main.url(forResource: "GoogleService-Info", withExtension: "plist"), let d = NSDictionary(contentsOf: url) as? [String: Any] else { return }
        appID = d["GOOGLE_APP_ID"] as? String ?? ""; projectNumber = d["GCM_SENDER_ID"] as? String ?? ""
        var used = false
        if projectID.isEmpty, let p = d["PROJECT_ID"] as? String { projectID = p; used = true }
        if apiKey.isEmpty, let k = d["API_KEY"] as? String { apiKey = k; used = true }
        configSource = used ? "GoogleService-Info.plist" : "entered in the app"
    }

    /// Debug-token exchange: https://firebaseappcheck.googleapis.com/v1/projects/{project}/apps/{appId}:exchangeDebugToken
    private func appCheckHeader() async throws -> String? {
        let dbg = appCheckToken.trimmingCharacters(in: .whitespaces)
        guard !dbg.isEmpty else { return nil }
        if let c = cachedAppCheck, c.expires > Date().addingTimeInterval(60) { return c.token }
        guard !appID.isEmpty, let url = URL(string: "https://firebaseappcheck.googleapis.com/v1/projects/\(projectNumber.isEmpty ? projectID : projectNumber)/apps/\(appID):exchangeDebugToken") else { throw AIError.badResponse("App Check needs GOOGLE_APP_ID from GoogleService-Info.plist") }
        var r = URLRequest(url: url); r.httpMethod = "POST"; r.timeoutInterval = 20
        r.setValue("application/json", forHTTPHeaderField: "Content-Type"); r.setValue(apiKey.trimmingCharacters(in: .whitespaces), forHTTPHeaderField: "x-goog-api-key")
        if let b = Bundle.main.bundleIdentifier { r.setValue(b, forHTTPHeaderField: "X-Ios-Bundle-Identifier") }
        r.httpBody = try JSONSerialization.data(withJSONObject: ["debugToken": dbg])
        let (data, resp) = try await URLSession.shared.data(for: r)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(code), let j = try JSONSerialization.jsonObject(with: data) as? [String: Any], let tok = j["token"] as? String else {
            let msg = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]).flatMap { ($0["error"] as? [String: Any])?["message"] as? String } ?? ""
            throw AIError.http(code, "App Check exchange failed: " + String(msg.prefix(200)))
        }
        let ttl = Double((j["ttl"] as? String)?.replacingOccurrences(of: "s", with: "") ?? "3600") ?? 3600
        cachedAppCheck = (tok, Date().addingTimeInterval(ttl)); return tok
    }

    var configured: Bool { !projectID.trimmingCharacters(in: .whitespaces).isEmpty && !apiKey.trimmingCharacters(in: .whitespaces).isEmpty }
    var statusText: String { configured ? "Online AI (Google Firebase, \(model)). Suggestions only." : "Online AI is not set up (field reports by hand only)." }

    private func endpoint() -> URL? {
        URL(string: "https://firebasevertexai.googleapis.com/v1beta/projects/\(projectID.trimmingCharacters(in: .whitespaces))/models/\(model.trimmingCharacters(in: .whitespaces)):generateContent")
    }

    static let prompt = """
    You help a field team record observations about an emergency shelter. From the description (and photo, if any) extract ONLY facts that are \
    explicitly supported, as observations for these checklist items:
    1 = shelter capacity (integer, number of people it can hold)
    2 = clean water available (true/false)
    3 = generator operational (true/false)
    4 = alternate power available (true/false)
    Omit any item the input does not clearly state or show. Never guess. Give a one-sentence rationale quoting what supports it, and a confidence of low, medium or high.
    """

    /// Draft candidate observations. Never stores anything; the caller decides.
    func draft(description: String, imageJPEG: Data?) async throws -> [AIObservation] {
        guard configured, let url = endpoint() else { throw AIError.notConfigured }
        var parts: [[String: Any]] = [["text": Self.prompt + "\n\nDescription: " + (description.isEmpty ? "(none, use the photo)" : description)]]
        if let img = imageJPEG { parts.append(["inlineData": ["mimeType": "image/jpeg", "data": img.base64EncodedString()]]) }
        let schema: [String: Any] = [
            "type": "OBJECT",
            "properties": [
                "observations": ["type": "ARRAY", "items": [
                    "type": "OBJECT",
                    "properties": [
                        "predicate": ["type": "INTEGER"],
                        "value_bool": ["type": "BOOLEAN"],
                        "value_int": ["type": "INTEGER"],
                        "confidence": ["type": "STRING"],
                        "rationale": ["type": "STRING"]],
                    "required": ["predicate", "confidence", "rationale"]]]],
            "required": ["observations"]]
        let body: [String: Any] = ["contents": [["role": "user", "parts": parts]],
                                   "generationConfig": ["responseMimeType": "application/json", "responseSchema": schema, "temperature": 0.1]]
        var req = URLRequest(url: url); req.httpMethod = "POST"; req.timeoutInterval = 45
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(apiKey.trimmingCharacters(in: .whitespaces), forHTTPHeaderField: "x-goog-api-key")
        req.setValue("gl-swift/5 fire/relay-0.1", forHTTPHeaderField: "x-goog-api-client")
        if let b = Bundle.main.bundleIdentifier { req.setValue(b, forHTTPHeaderField: "X-Ios-Bundle-Identifier") }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        await MainActor.run { busy = true; lastError = nil }
        defer { Task { @MainActor in busy = false } }
        do { if let t = try await appCheckHeader() { req.setValue(t, forHTTPHeaderField: "X-Firebase-AppCheck") } }
        catch { await MainActor.run { lastError = (error as? LocalizedError)?.errorDescription ?? "\(error)" }; throw error }
        let t0 = Date()
        let data: Data, resp: URLResponse
        do { (data, resp) = try await URLSession.shared.data(for: req) }
        catch let e as URLError where [.notConnectedToInternet, .networkConnectionLost, .dataNotAllowed, .cannotFindHost, .cannotConnectToHost, .timedOut].contains(e.code) {
            await MainActor.run { lastError = AIError.offline.errorDescription }; throw AIError.offline
        }
        await MainActor.run { lastLatencyMs = Int(Date().timeIntervalSince(t0) * 1000) }
        guard let http = resp as? HTTPURLResponse else { throw AIError.badResponse("no HTTP response") }
        guard (200..<300).contains(http.statusCode) else {
            let msg = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]).flatMap { ($0["error"] as? [String: Any])?["message"] as? String } ?? String(data: data, encoding: .utf8) ?? ""
            let e = AIError.http(http.statusCode, String(msg.prefix(300)))
            await MainActor.run { lastError = e.errorDescription }; throw e
        }
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let cand = (root["candidates"] as? [[String: Any]])?.first,
              let text = ((cand["content"] as? [String: Any])?["parts"] as? [[String: Any]])?.compactMap({ $0["text"] as? String }).joined(),
              let j = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let arr = j["observations"] as? [[String: Any]] else { throw AIError.badResponse("unexpected JSON") }
        return arr.compactMap { o -> AIObservation? in
            guard let p = (o["predicate"] as? NSNumber)?.uint32Value, (1...4).contains(p) else { return nil }
            let b = o["value_bool"] as? Bool, i = (o["value_int"] as? NSNumber)?.intValue
            if p == 1 && i == nil { return nil }
            if p != 1 && b == nil { return nil }
            let raw = (o["confidence"] as? String) ?? "low"
            let conf: String = { if let d = Double(raw) { return d >= 0.85 ? "high" : d >= 0.6 ? "medium" : "low" }; return ["high", "medium", "low"].contains(raw.lowercased()) ? raw.lowercased() : "low" }()
            return AIObservation(predicate: p, boolValue: b, intValue: i, confidence: conf, rationale: (o["rationale"] as? String) ?? "")
        }
    }
}

extension UIImage {
    /// Downscale to at most `maxSide` px and encode JPEG (keeps the request small).
    func jpegForAI(maxSide: CGFloat = 1024) -> Data? {
        let s = max(size.width, size.height); let k = s > maxSide ? maxSide / s : 1
        let target = CGSize(width: size.width * k, height: size.height * k)
        let r = UIGraphicsImageRenderer(size: target)
        return r.image { _ in self.draw(in: CGRect(origin: .zero, size: target)) }.jpegData(compressionQuality: 0.7)
    }
}
