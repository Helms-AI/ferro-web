import Foundation
import Security

public protocol SecretVault: Sendable {
    var vaultID: String { get }
    func storeSecret(accountHandle: AccountHandleID, secret: ZeroizingBuffer) -> Bool
    func loadSecret(accountHandle: AccountHandleID) -> ZeroizingBuffer?
    func hasSecret(accountHandle: AccountHandleID) -> Bool
    func deleteSecret(accountHandle: AccountHandleID)
}

public final class InMemorySecretVault: SecretVault, @unchecked Sendable {
    public let vaultID = "in-memory-vault"
    private let lock = NSLock()
    private var entries: [String: [UInt8]] = [:]

    public init() {}

    public func storeSecret(accountHandle: AccountHandleID, secret: ZeroizingBuffer) -> Bool {
        guard !secret.isWiped else { return false }
        let bytes: [UInt8] = secret.withUnsafeBytes { Array($0) }
        lock.lock(); defer { lock.unlock() }
        entries[accountHandle.value] = bytes
        return true
    }

    public func loadSecret(accountHandle: AccountHandleID) -> ZeroizingBuffer? {
        lock.lock(); defer { lock.unlock() }
        guard let bytes = entries[accountHandle.value] else { return nil }
        return ZeroizingBuffer(bytes: bytes)
    }

    public func hasSecret(accountHandle: AccountHandleID) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return entries[accountHandle.value] != nil
    }

    public func deleteSecret(accountHandle: AccountHandleID) {
        lock.lock(); defer { lock.unlock() }
        if var existing = entries.removeValue(forKey: accountHandle.value), !existing.isEmpty {
            existing.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return }
                _ = memset_s(base, raw.count, 0, raw.count)
            }
        }
    }
}

/// macOS Keychain secret vault with optional shared Access Group for multi-app credential reuse.
public struct KeychainSecretVault: SecretVault, Sendable {
    public let vaultID = "macos-keychain"
    public let service: String
    public let accessGroup: String?

    public init(
        service: String = FerroWebConnectorsInfo.keychainService,
        accessGroup: String? = nil
    ) {
        self.service = service
        self.accessGroup = accessGroup
    }

    private func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    public func storeSecret(accountHandle: AccountHandleID, secret: ZeroizingBuffer) -> Bool {
        guard !secret.isWiped else { return false }
        let data = secret.withUnsafeBytes { Data($0) }
        let query = baseQuery(account: accountHandle.value)
        SecItemDelete(query as CFDictionary)
        var attrs = query
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    public func loadSecret(accountHandle: AccountHandleID) -> ZeroizingBuffer? {
        var query = baseQuery(account: accountHandle.value)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else {
            return nil
        }
        return ZeroizingBuffer(data: data)
    }

    public func hasSecret(accountHandle: AccountHandleID) -> Bool {
        var query = baseQuery(account: accountHandle.value)
        query[kSecReturnAttributes as String] = false
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    public func deleteSecret(accountHandle: AccountHandleID) {
        SecItemDelete(baseQuery(account: accountHandle.value) as CFDictionary)
    }
}
