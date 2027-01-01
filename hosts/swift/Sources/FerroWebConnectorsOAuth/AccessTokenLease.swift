import Foundation
import FerroWebConnectorsKit

/// An access token lent to one app for a short time. It never includes the refresh token.
public struct AccessTokenLease: Sendable {
    public let providerID: String
    public let account: AccountHandleID
    public let accessToken: ZeroizingBuffer
    public let scopes: [String]
    /// When the app must ask again. Never later than the token's own expiry.
    public let expiresAt: Date
    public let tokenExpiresAt: Date?

    public init(
        providerID: String, account: AccountHandleID, accessToken: ZeroizingBuffer, scopes: [String],
        tokenExpiresAt: Date?, maximumLifetime: TimeInterval, now: Date
    ) {
        self.init(
            providerID: providerID, account: account, accessToken: accessToken, scopes: scopes,
            requestedExpiry: now.addingTimeInterval(maximumLifetime), tokenExpiresAt: tokenExpiresAt
        )
    }

    private init(
        providerID: String, account: AccountHandleID, accessToken: ZeroizingBuffer, scopes: [String],
        requestedExpiry: Date, tokenExpiresAt: Date?
    ) {
        self.providerID = providerID
        self.account = account
        self.accessToken = accessToken
        self.scopes = scopes
        self.tokenExpiresAt = tokenExpiresAt
        expiresAt = tokenExpiresAt.map { min($0, requestedExpiry) } ?? requestedExpiry
    }

    public func isValid(at date: Date = Date()) -> Bool {
        date < expiresAt
    }
}

extension AccessTokenLease: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "AccessTokenLease(provider: \(providerID), token: <redacted>)" }
    public var debugDescription: String { description }
}

/// Encoding exposes the token. Only the channel between the agent and an approved app may encode a lease.
extension AccessTokenLease: Codable {
    private enum CodingKeys: String, CodingKey {
        case providerID = "provider_id"
        case account = "account_handle_id"
        case accessToken = "access_token"
        case scopes
        case expiresAt = "expires_at"
        case tokenExpiresAt = "token_expires_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            providerID: try c.decode(String.self, forKey: .providerID),
            account: try AccountHandleID(value: try c.decode(String.self, forKey: .account)),
            accessToken: ZeroizingBuffer(utf8String: try c.decode(String.self, forKey: .accessToken)),
            scopes: try c.decode([String].self, forKey: .scopes),
            requestedExpiry: try c.decode(Date.self, forKey: .expiresAt),
            tokenExpiresAt: try c.decodeIfPresent(Date.self, forKey: .tokenExpiresAt)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(providerID, forKey: .providerID)
        try c.encode(account.value, forKey: .account)
        try c.encode(accessToken.exposeUTF8() ?? "", forKey: .accessToken)
        try c.encode(scopes, forKey: .scopes)
        try c.encode(expiresAt, forKey: .expiresAt)
        try c.encodeIfPresent(tokenExpiresAt, forKey: .tokenExpiresAt)
    }
}

extension StoredGrant {
    /// Most servers separate scopes with spaces. GitHub uses commas.
    static func scopeSet(_ text: String) -> Set<String> {
        Set(text.split { $0 == " " || $0 == "," }.map(String.init))
    }
}
