import Foundation

/// Everything one account needs to call a service and renew its access. Lives only in a `GrantVault`.
///
/// Encoding a grant exposes its tokens, so only a vault may encode one.
public struct StoredGrant: Sendable {
    public let accessToken: ZeroizingBuffer
    public let refreshToken: ZeroizingBuffer?
    /// `nil` when the service did not say when the access token expires.
    public let expiresAt: Date?
    public let scope: String?
    public let issuer: String
    public let clientID: String
    public let clientAuth: TokenEndpointAuth
    /// RFC 8707 resource the token is bound to, if the service uses one.
    public let resource: String?
    public let tokenEndpoint: URL
    public let revocationEndpoint: URL?

    public init(
        accessToken: ZeroizingBuffer,
        refreshToken: ZeroizingBuffer?,
        expiresAt: Date?,
        scope: String?,
        issuer: String,
        clientID: String,
        clientAuth: TokenEndpointAuth,
        resource: String?,
        tokenEndpoint: URL,
        revocationEndpoint: URL?
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.scope = scope
        self.issuer = issuer
        self.clientID = clientID
        self.clientAuth = clientAuth
        self.resource = resource
        self.tokenEndpoint = tokenEndpoint
        self.revocationEndpoint = revocationEndpoint
    }
}

extension StoredGrant: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "StoredGrant(issuer: \(issuer), tokens: <redacted>)" }
    public var debugDescription: String { description }
}

extension StoredGrant: Codable {
    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case expiresAt = "expires_at"
        case scope
        case issuer
        case clientID = "client_id"
        case clientAuth = "client_auth"
        case resource
        case tokenEndpoint = "token_endpoint"
        case revocationEndpoint = "revocation_endpoint"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            accessToken: ZeroizingBuffer(utf8String: try c.decode(String.self, forKey: .accessToken)),
            refreshToken: try c.decodeIfPresent(String.self, forKey: .refreshToken).map(ZeroizingBuffer.init(utf8String:)),
            expiresAt: try c.decodeIfPresent(Date.self, forKey: .expiresAt),
            scope: try c.decodeIfPresent(String.self, forKey: .scope),
            issuer: try c.decode(String.self, forKey: .issuer),
            clientID: try c.decode(String.self, forKey: .clientID),
            clientAuth: try c.decode(TokenEndpointAuth.self, forKey: .clientAuth),
            resource: try c.decodeIfPresent(String.self, forKey: .resource),
            tokenEndpoint: try c.decode(URL.self, forKey: .tokenEndpoint),
            revocationEndpoint: try c.decodeIfPresent(URL.self, forKey: .revocationEndpoint)
        )
    }

    public func encode(to encoder: Encoder) throws {
        guard let access = accessToken.exposeUTF8() else {
            throw EncodingError.invalidValue(
                self,
                .init(codingPath: encoder.codingPath, debugDescription: "The access token was already wiped.")
            )
        }
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(access, forKey: .accessToken)
        try c.encodeIfPresent(refreshToken?.exposeUTF8(), forKey: .refreshToken)
        try c.encodeIfPresent(expiresAt, forKey: .expiresAt)
        try c.encodeIfPresent(scope, forKey: .scope)
        try c.encode(issuer, forKey: .issuer)
        try c.encode(clientID, forKey: .clientID)
        try c.encode(clientAuth, forKey: .clientAuth)
        try c.encodeIfPresent(resource, forKey: .resource)
        try c.encode(tokenEndpoint, forKey: .tokenEndpoint)
        try c.encodeIfPresent(revocationEndpoint, forKey: .revocationEndpoint)
    }
}
