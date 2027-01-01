import Foundation
import FerroWebConnectorsKit

public struct ClientIdentity: Sendable {
    public let clientID: String
    public let tokenAuth: TokenEndpointAuth

    public init(clientID: String, tokenAuth: TokenEndpointAuth) {
        self.clientID = clientID
        self.tokenAuth = tokenAuth
    }
}

public struct AuthorizationCodeExchange: Sendable {
    public let tokenEndpoint: URL
    public let client: ClientIdentity
    public let code: ZeroizingBuffer
    public let redirectURI: String
    public let codeVerifier: ZeroizingBuffer
    public let resource: String?

    public init(
        tokenEndpoint: URL, client: ClientIdentity, code: ZeroizingBuffer,
        redirectURI: String, codeVerifier: ZeroizingBuffer, resource: String?
    ) {
        self.tokenEndpoint = tokenEndpoint
        self.client = client
        self.code = code
        self.redirectURI = redirectURI
        self.codeVerifier = codeVerifier
        self.resource = resource
    }
}

public struct RefreshTokenExchange: Sendable {
    public let tokenEndpoint: URL
    public let client: ClientIdentity
    public let refreshToken: ZeroizingBuffer
    public let resource: String?

    public init(tokenEndpoint: URL, client: ClientIdentity, refreshToken: ZeroizingBuffer, resource: String?) {
        self.tokenEndpoint = tokenEndpoint
        self.client = client
        self.refreshToken = refreshToken
        self.resource = resource
    }
}

/// RFC 7009 revocation request.
public struct TokenRevocation: Sendable {
    public enum TokenKind: String, Sendable {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
    }

    public let revocationEndpoint: URL
    public let client: ClientIdentity
    public let token: ZeroizingBuffer
    public let kind: TokenKind

    public init(revocationEndpoint: URL, client: ClientIdentity, token: ZeroizingBuffer, kind: TokenKind) {
        self.revocationEndpoint = revocationEndpoint
        self.client = client
        self.token = token
        self.kind = kind
    }
}

public enum TokenEndpointFailure: Error, LocalizedError, Equatable, Sendable {
    /// The code or refresh token is no longer good. The person must sign in again.
    case invalidGrant
    /// The server no longer knows this client.
    case invalidClient
    /// `detail` is the server's reply with every secret removed.
    case rejected(status: Int, detail: String)
    case unreachable
    case malformedReply

    public var errorDescription: String? {
        switch self {
        case .invalidGrant: return "The sign-in is no longer valid (invalid_grant)."
        case .invalidClient: return "The service no longer recognizes this app (invalid_client)."
        case .rejected(let status, let detail): return "Token request HTTP \(status): \(detail)"
        case .unreachable: return "The sign-in service could not be reached."
        case .malformedReply: return "The sign-in service sent a reply that could not be read."
        }
    }
}

public protocol TokenEndpointClient: Sendable {
    func exchange(_ request: AuthorizationCodeExchange) async throws -> TokenLeaseResponse
    func refresh(_ request: RefreshTokenExchange) async throws -> TokenLeaseResponse
    func revoke(_ request: TokenRevocation) async throws
}

/// Talks to the provider's own token endpoint.
public struct DirectTokenEndpointClient: TokenEndpointClient {
    private let poster: TokenFormPoster

    public init(transport: any HTTPTransport = URLSessionHTTPTransport()) {
        self.poster = TokenFormPoster(transport: transport)
    }

    public func exchange(_ request: AuthorizationCodeExchange) async throws -> TokenLeaseResponse {
        try await poster.requestTokens(.exchange(request), at: request.tokenEndpoint, client: request.client)
    }

    public func refresh(_ request: RefreshTokenExchange) async throws -> TokenLeaseResponse {
        try await poster.requestTokens(.refresh(request), at: request.tokenEndpoint, client: request.client)
    }

    public func revoke(_ request: TokenRevocation) async throws {
        _ = try await poster.post(.revoke(request), to: request.revocationEndpoint, client: request.client)
    }
}

/// Talks only to the token broker, which adds the client secret. Provider URLs in the request are ignored.
public struct BrokeredTokenEndpointClient: TokenEndpointClient {
    private let brokerURL: URL
    private let providerID: String
    private let poster: TokenFormPoster

    public init(brokerURL: URL, providerID: String, transport: any HTTPTransport = URLSessionHTTPTransport()) {
        self.brokerURL = brokerURL
        self.providerID = providerID
        self.poster = TokenFormPoster(transport: transport)
    }

    public func exchange(_ request: AuthorizationCodeExchange) async throws -> TokenLeaseResponse {
        try await poster.requestTokens(.exchange(request), at: route("token"), client: request.client)
    }

    public func refresh(_ request: RefreshTokenExchange) async throws -> TokenLeaseResponse {
        try await poster.requestTokens(.refresh(request), at: route("token"), client: request.client)
    }

    public func revoke(_ request: TokenRevocation) async throws {
        _ = try await poster.post(.revoke(request), to: route("revoke"), client: request.client)
    }

    private func route(_ action: String) -> URL {
        brokerURL.appending(components: "v1", action, providerID)
    }
}

public protocol TokenEndpointClientProviding: Sendable {
    func client(for auth: TokenEndpointAuth, providerID: String) -> any TokenEndpointClient
}

public struct LiveTokenEndpointClients: TokenEndpointClientProviding {
    private let transport: any HTTPTransport

    public init(transport: any HTTPTransport = URLSessionHTTPTransport()) {
        self.transport = transport
    }

    public func client(for auth: TokenEndpointAuth, providerID: String) -> any TokenEndpointClient {
        switch auth {
        case .none, .registeredSecret:
            return DirectTokenEndpointClient(transport: transport)
        case .brokered(let url):
            return BrokeredTokenEndpointClient(brokerURL: url, providerID: providerID, transport: transport)
        }
    }
}

extension StoredGrant {
    /// The grant after a refresh. Keeps the old refresh token only when the server did not rotate it.
    public func renewed(with lease: TokenLeaseResponse, now: Date = Date()) -> StoredGrant {
        StoredGrant(
            accessToken: lease.accessToken,
            refreshToken: lease.refreshToken ?? refreshToken,
            expiresAt: lease.expiry(from: now),
            scope: lease.scope ?? scope,
            issuer: issuer,
            clientID: clientID,
            clientAuth: clientAuth,
            resource: resource,
            tokenEndpoint: tokenEndpoint,
            revocationEndpoint: revocationEndpoint
        )
    }
}

extension TokenLeaseResponse {
    func expiry(from now: Date) -> Date? {
        expiresInSeconds.map { now.addingTimeInterval(TimeInterval($0)) }
    }
}
