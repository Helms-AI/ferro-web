import Foundation

/// A secret that an authorization server issued to this Mac when the app registered itself.
public struct RegisteredClientSecret: Sendable {
    public enum Placement: String, Codable, Sendable {
        case basicHeader = "client_secret_basic"
        case requestBody = "client_secret_post"
    }

    public let secret: ZeroizingBuffer
    public let placement: Placement

    public init(secret: ZeroizingBuffer, placement: Placement) {
        self.secret = secret
        self.placement = placement
    }
}

/// How the app proves which client it is when it asks for tokens.
public enum TokenEndpointAuth: Sendable {
    /// Public client: PKCE only.
    case none
    case registeredSecret(RegisteredClientSecret)
    /// A token broker at this URL adds the client secret. The app never sees it.
    case brokered(URL)
}

extension TokenEndpointAuth: Codable {
    private enum Kind: String, Codable {
        case none
        case registeredSecret = "registered_secret"
        case brokered
    }

    private enum CodingKeys: String, CodingKey {
        case kind
        case secret
        case placement
        case brokerURL = "broker_url"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(Kind.self, forKey: .kind) {
        case .none:
            self = .none
        case .registeredSecret:
            self = .registeredSecret(RegisteredClientSecret(
                secret: ZeroizingBuffer(utf8String: try c.decode(String.self, forKey: .secret)),
                placement: try c.decode(RegisteredClientSecret.Placement.self, forKey: .placement)
            ))
        case .brokered:
            self = .brokered(try c.decode(URL.self, forKey: .brokerURL))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .none:
            try c.encode(Kind.none, forKey: .kind)
        case .registeredSecret(let registered):
            try c.encode(Kind.registeredSecret, forKey: .kind)
            try c.encode(registered.secret.exposeUTF8() ?? "", forKey: .secret)
            try c.encode(registered.placement, forKey: .placement)
        case .brokered(let url):
            try c.encode(Kind.brokered, forKey: .kind)
            try c.encode(url, forKey: .brokerURL)
        }
    }
}
