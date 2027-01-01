import Foundation

public enum GrantVaultError: Error, LocalizedError, Equatable, Sendable {
    case storeFailed
    /// The item exists but is not a grant, for example a bare token saved by an older app.
    case unreadableGrant

    public var errorDescription: String? {
        switch self {
        case .storeFailed: return "The sign-in could not be saved to Keychain."
        case .unreadableGrant: return "The saved sign-in could not be read. Sign in again."
        }
    }
}

/// Keeps one `StoredGrant` per account.
public protocol GrantVault: Sendable {
    func storeGrant(_ grant: StoredGrant, for account: AccountHandleID) throws
    func loadGrant(for account: AccountHandleID) throws -> StoredGrant?
    func deleteGrant(for account: AccountHandleID)
}

/// Saves the whole grant as a single Keychain item, so tokens and their metadata can never drift apart.
public struct KeychainGrantVault: GrantVault {
    private let secrets: any SecretVault

    public init(secrets: any SecretVault = KeychainSecretVault()) {
        self.secrets = secrets
    }

    public func storeGrant(_ grant: StoredGrant, for account: AccountHandleID) throws {
        let sealed = try SealedJSON.seal(grant)
        defer { sealed.zeroize() }
        guard secrets.storeSecret(accountHandle: account, secret: sealed) else {
            throw GrantVaultError.storeFailed
        }
    }

    public func loadGrant(for account: AccountHandleID) throws -> StoredGrant? {
        guard let sealed = secrets.loadSecret(accountHandle: account) else { return nil }
        defer { sealed.zeroize() }
        do {
            return try SealedJSON.open(StoredGrant.self, from: sealed)
        } catch {
            // The decoding error can quote the item, so it is not passed on.
            throw GrantVaultError.unreadableGrant
        }
    }

    public func deleteGrant(for account: AccountHandleID) {
        secrets.deleteSecret(accountHandle: account)
    }
}

/// Encodes secret-bearing values into a `ZeroizingBuffer` and wipes the intermediate bytes.
enum SealedJSON {
    static func seal<Value: Encodable>(_ value: Value) throws -> ZeroizingBuffer {
        var data = try JSONEncoder().encode(value)
        defer { data.resetBytes(in: 0..<data.count) }
        return ZeroizingBuffer(data: data)
    }

    static func open<Value: Decodable>(_ type: Value.Type, from buffer: ZeroizingBuffer) throws -> Value {
        var data = buffer.withUnsafeBytes { Data($0) }
        defer { data.resetBytes(in: 0..<data.count) }
        return try JSONDecoder().decode(type, from: data)
    }
}
