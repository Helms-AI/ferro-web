import Foundation

/// How a person signs in to one service. Read from the catalog key `sign_in`.
///
/// A kind this version does not know, or an entry with a missing or unsafe field, decodes as `.notOffered`.
public enum SignInMethod: Equatable, Sendable {
    /// The service's MCP server describes its own sign-in.
    case mcpAuthorization(MCPServerSignIn)
    /// A registered app without a secret, protected by PKCE.
    case publicClient(PublicClientSignIn)
    /// A registered app whose secret stays with a token broker.
    case brokeredClient(BrokeredClientSignIn)
    /// Another tool on this Mac runs the sign-in.
    case delegatedCLI(DelegatedCLISignIn)
    /// The person enters keys, which are saved to Keychain.
    case accessKey(AccessKeySignIn)
    case notOffered(NotOfferedReason)

    public enum Kind: String, Codable, Sendable {
        case mcpAuthorization = "mcp_authorization"
        case publicClient = "public_client"
        case brokeredClient = "brokered_client"
        case delegatedCLI = "delegated_cli"
        case accessKey = "access_key"
        case notOffered = "not_offered"
    }

    public var kind: Kind {
        switch self {
        case .mcpAuthorization: return .mcpAuthorization
        case .publicClient: return .publicClient
        case .brokeredClient: return .brokeredClient
        case .delegatedCLI: return .delegatedCLI
        case .accessKey: return .accessKey
        case .notOffered: return .notOffered
        }
    }
}

public struct MCPServerSignIn: Equatable, Codable, Sendable {
    public let serverURL: URL
    public let scopes: [String]

    enum CodingKeys: String, CodingKey {
        case serverURL = "server_url"
        case scopes
    }

    public init(serverURL: URL, scopes: [String]) {
        self.serverURL = serverURL
        self.scopes = scopes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverURL = try c.decodeEndpoint(forKey: .serverURL)
        scopes = try c.decodeIfPresent([String].self, forKey: .scopes) ?? []
    }
}

public struct AuthorizeParameter: Equatable, Codable, Sendable {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

/// Where the browser returns after sign-in. Always the loopback address on this Mac.
public enum RedirectPolicy: Equatable, Sendable {
    case loopbackAnyPort
    /// For providers that compare the whole redirect address.
    case loopbackFixedPorts([UInt16])
}

extension RedirectPolicy: Codable {
    private enum Policy: String, Codable {
        case anyPort = "loopback_any_port"
        case fixedPorts = "loopback_fixed_ports"
    }

    private enum CodingKeys: String, CodingKey {
        case policy
        case ports
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(Policy.self, forKey: .policy) {
        case .anyPort:
            self = .loopbackAnyPort
        case .fixedPorts:
            let ports = try c.decode([UInt16].self, forKey: .ports)
            guard !ports.isEmpty, !ports.contains(0) else {
                throw DecodingError.dataCorruptedError(forKey: .ports, in: c, debugDescription: "At least one port is needed.")
            }
            self = .loopbackFixedPorts(ports)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .loopbackAnyPort:
            try c.encode(Policy.anyPort, forKey: .policy)
        case .loopbackFixedPorts(let ports):
            try c.encode(Policy.fixedPorts, forKey: .policy)
            try c.encode(ports, forKey: .ports)
        }
    }
}

/// The endpoints of a registered app. The client ID is not here: the host app supplies it.
public struct PublicClientSignIn: Equatable, Codable, Sendable {
    public let authorizeURL: URL
    public let tokenURL: URL
    public let revocationURL: URL?
    public let scopes: [String]
    public let authorizeParameters: [AuthorizeParameter]
    public let redirect: RedirectPolicy

    public init(
        authorizeURL: URL, tokenURL: URL, revocationURL: URL?, scopes: [String],
        authorizeParameters: [AuthorizeParameter], redirect: RedirectPolicy
    ) {
        self.authorizeURL = authorizeURL
        self.tokenURL = tokenURL
        self.revocationURL = revocationURL
        self.scopes = scopes
        self.authorizeParameters = authorizeParameters
        self.redirect = redirect
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: RegisteredAppCodingKeys.self)
        authorizeURL = try c.decodeEndpoint(forKey: .authorizeURL)
        tokenURL = try c.decodeEndpoint(forKey: .tokenURL)
        revocationURL = try c.decodeEndpointIfPresent(forKey: .revocationURL)
        scopes = try c.decodeIfPresent([String].self, forKey: .scopes) ?? []
        authorizeParameters = try c.decodeIfPresent([AuthorizeParameter].self, forKey: .authorizeParameters) ?? []
        redirect = try c.decode(RedirectPolicy.self, forKey: .redirect)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: RegisteredAppCodingKeys.self)
        try c.encode(authorizeURL, forKey: .authorizeURL)
        try c.encode(tokenURL, forKey: .tokenURL)
        try c.encodeIfPresent(revocationURL, forKey: .revocationURL)
        try c.encode(scopes, forKey: .scopes)
        try c.encode(authorizeParameters, forKey: .authorizeParameters)
        try c.encode(redirect, forKey: .redirect)
    }
}

/// Like `PublicClientSignIn`, for a provider that demands a client secret. The broker URL is not here either.
public struct BrokeredClientSignIn: Equatable, Codable, Sendable {
    public let authorizeURL: URL
    /// The provider's own token endpoint. The app never calls it; it identifies where the token came from.
    public let tokenURL: URL
    public let revocationURL: URL?
    public let scopes: [String]
    public let authorizeParameters: [AuthorizeParameter]
    public let redirect: RedirectPolicy

    public init(
        authorizeURL: URL, tokenURL: URL, revocationURL: URL?, scopes: [String],
        authorizeParameters: [AuthorizeParameter], redirect: RedirectPolicy
    ) {
        self.authorizeURL = authorizeURL
        self.tokenURL = tokenURL
        self.revocationURL = revocationURL
        self.scopes = scopes
        self.authorizeParameters = authorizeParameters
        self.redirect = redirect
    }

    public init(from decoder: Decoder) throws {
        let fields = try PublicClientSignIn(from: decoder)
        self.init(
            authorizeURL: fields.authorizeURL, tokenURL: fields.tokenURL, revocationURL: fields.revocationURL,
            scopes: fields.scopes, authorizeParameters: fields.authorizeParameters, redirect: fields.redirect
        )
    }

    public func encode(to encoder: Encoder) throws {
        try PublicClientSignIn(
            authorizeURL: authorizeURL, tokenURL: tokenURL, revocationURL: revocationURL,
            scopes: scopes, authorizeParameters: authorizeParameters, redirect: redirect
        ).encode(to: encoder)
    }
}

/// Names a known tool, never a command line, so a catalog entry cannot make the app run something else.
public struct DelegatedCLISignIn: Equatable, Codable, Sendable {
    public enum Tool: String, Codable, Sendable {
        case claude
    }

    public let tool: Tool

    public init(tool: Tool) {
        self.tool = tool
    }
}

public struct AccessKeyField: Equatable, Identifiable, Codable, Sendable {
    public let id: String
    public let label: String
    public let isSecret: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case label
        case isSecret = "is_secret"
    }

    public init(id: String, label: String, isSecret: Bool) {
        self.id = id
        self.label = label
        self.isSecret = isSecret
    }
}

public struct AccessKeySignIn: Equatable, Codable, Sendable {
    public let fields: [AccessKeyField]

    public init(fields: [AccessKeyField]) {
        self.fields = fields
    }
}

public enum NotOfferedReason: String, Codable, Sendable {
    /// The service gives apps no access to its data.
    case noDataAccess = "no_data_access"
    /// The catalog entry needs a newer version of this library, or is incomplete.
    case unrecognizedMethod = "unrecognized_method"
}

extension SignInMethod: Codable {
    private enum CodingKeys: String, CodingKey {
        case kind
        case reason
    }

    public init(from decoder: Decoder) throws {
        self = (try? Self.decodeStrictly(from: decoder)) ?? .notOffered(.unrecognizedMethod)
    }

    private static func decodeStrictly(from decoder: Decoder) throws -> SignInMethod {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(Kind.self, forKey: .kind) {
        case .mcpAuthorization: return .mcpAuthorization(try MCPServerSignIn(from: decoder))
        case .publicClient: return .publicClient(try PublicClientSignIn(from: decoder))
        case .brokeredClient: return .brokeredClient(try BrokeredClientSignIn(from: decoder))
        case .delegatedCLI: return .delegatedCLI(try DelegatedCLISignIn(from: decoder))
        case .accessKey: return .accessKey(try AccessKeySignIn(from: decoder))
        case .notOffered: return .notOffered(try c.decode(NotOfferedReason.self, forKey: .reason))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(kind, forKey: .kind)
        switch self {
        case .mcpAuthorization(let details): try details.encode(to: encoder)
        case .publicClient(let details): try details.encode(to: encoder)
        case .brokeredClient(let details): try details.encode(to: encoder)
        case .delegatedCLI(let details): try details.encode(to: encoder)
        case .accessKey(let details): try details.encode(to: encoder)
        case .notOffered(let reason): try c.encode(reason, forKey: .reason)
        }
    }
}

private enum RegisteredAppCodingKeys: String, CodingKey {
    case authorizeURL = "authorize_url"
    case tokenURL = "token_url"
    case revocationURL = "revocation_url"
    case scopes
    case authorizeParameters = "authorize_parameters"
    case redirect
}

extension KeyedDecodingContainer {
    /// Accepts HTTPS, or plain HTTP for a server on this Mac.
    fileprivate func decodeEndpoint(forKey key: Key) throws -> URL {
        let url = try decode(URL.self, forKey: key)
        let scheme = url.scheme?.lowercased()
        let host = url.host?.lowercased() ?? ""
        let isLocal = ["localhost", "127.0.0.1", "::1"].contains(host)
        guard !host.isEmpty, url.user == nil, scheme == "https" || (scheme == "http" && isLocal) else {
            throw DecodingError.dataCorruptedError(forKey: key, in: self, debugDescription: "Endpoint must use HTTPS.")
        }
        return url
    }

    fileprivate func decodeEndpointIfPresent(forKey key: Key) throws -> URL? {
        contains(key) ? try decodeEndpoint(forKey: key) : nil
    }
}
