import CryptoKit
import Foundation

/// What an authorization server answered when the app registered itself. Can include a secret, so it stays in Keychain.
public struct ClientRegistrationRecord: Codable, Sendable {
    public let issuer: String
    public let clientID: String
    public let clientAuth: TokenEndpointAuth
    public let redirectURIs: [String]
    public let expiresAt: Date?

    public init(issuer: String, clientID: String, clientAuth: TokenEndpointAuth, redirectURIs: [String], expiresAt: Date?) {
        self.issuer = issuer
        self.clientID = clientID
        self.clientAuth = clientAuth
        self.redirectURIs = redirectURIs
        self.expiresAt = expiresAt
    }

    public func isUsable(redirectURI: String, now: Date = Date()) -> Bool {
        redirectURIs.contains(redirectURI) && (expiresAt.map { $0 > now } ?? true)
    }
}

public protocol ClientRegistrationStore: Sendable {
    func registration(forIssuer issuer: String) -> ClientRegistrationRecord?
    func saveRegistration(_ record: ClientRegistrationRecord) throws
    func removeRegistration(forIssuer issuer: String)
}

public struct KeychainClientRegistrationStore: ClientRegistrationStore {
    private let secrets: any SecretVault

    public init(secrets: any SecretVault = KeychainSecretVault()) {
        self.secrets = secrets
    }

    public func registration(forIssuer issuer: String) -> ClientRegistrationRecord? {
        guard let handle = try? Self.handle(forIssuer: issuer),
              let sealed = secrets.loadSecret(accountHandle: handle) else { return nil }
        defer { sealed.zeroize() }
        // An unreadable record is treated as missing: registering again repairs it.
        return try? SealedJSON.open(ClientRegistrationRecord.self, from: sealed)
    }

    public func saveRegistration(_ record: ClientRegistrationRecord) throws {
        let sealed = try SealedJSON.seal(record)
        defer { sealed.zeroize() }
        guard secrets.storeSecret(accountHandle: try Self.handle(forIssuer: record.issuer), secret: sealed) else {
            throw GrantVaultError.storeFailed
        }
    }

    public func removeRegistration(forIssuer issuer: String) {
        guard let handle = try? Self.handle(forIssuer: issuer) else { return }
        secrets.deleteSecret(accountHandle: handle)
    }

    /// Hashed because an issuer URL can contain text that looks like a token prefix, which a handle may not hold.
    private static func handle(forIssuer issuer: String) throws -> AccountHandleID {
        let digest = SHA256.hash(data: Data(issuer.utf8)).map { String(format: "%02x", $0) }.joined()
        return try AccountHandleID(value: "client_registration_\(digest)")
    }
}
