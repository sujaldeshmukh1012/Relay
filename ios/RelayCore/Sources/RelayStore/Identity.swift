import Foundation
import CryptoKit
import Security
import RelayProtocol

public protocol IdentityStore {
    /// Load the persisted device key or generate-and-persist a new one. Returns whether it was newly created.
    func loadOrCreate() throws -> (identity: DeviceIdentity, created: Bool)
}

/// File-backed key (0600, excluded from backup where possible). Used by tests/tools and as a Keychain fallback.
public struct FileIdentityStore: IdentityStore {
    public let url: URL
    public init(url: URL) { self.url = url }
    public func loadOrCreate() throws -> (identity: DeviceIdentity, created: Bool) {
        if let d = try? Data(contentsOf: url), let k = try? P256.Signing.PrivateKey(rawRepresentation: d) {
            return (DeviceIdentity(privateKey: k), false)
        }
        let id = DeviceIdentity.generate()
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try id.privateKey.rawRepresentation.write(to: url, options: [.atomic, .completeFileProtection])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        return (id, true)
    }
}

/// Keychain-backed software P-256 key (kSecClassGenericPassword, AfterFirstUnlockThisDeviceOnly, never synced).
/// Not Secure Enclave: Secure Enclave keys cannot be exported for the sandbox-less tools and this build keeps the raw
/// key so the identity survives app reinstall only if the Keychain does. See STATUS.md.
public struct KeychainIdentityStore: IdentityStore {
    public let service: String, account: String
    public init(service: String = "relay.core.identity", account: String = "device-p256") { self.service = service; self.account = account }

    public func loadOrCreate() throws -> (identity: DeviceIdentity, created: Bool) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: account, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        let rc = SecItemCopyMatching(q as CFDictionary, &out)
        if rc == errSecSuccess, let d = out as? Data, let k = try? P256.Signing.PrivateKey(rawRepresentation: d) {
            return (DeviceIdentity(privateKey: k), false)
        }
        let id = DeviceIdentity.generate()
        let add: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account,
                                  kSecValueData as String: id.privateKey.rawRepresentation,
                                  kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account] as CFDictionary)
        let arc = SecItemAdd(add as CFDictionary, nil)
        guard arc == errSecSuccess else { throw RelayError(.insufficientStorage, "Keychain write failed (\(arc))") }
        return (id, true)
    }
}
