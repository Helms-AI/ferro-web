import Foundation
import FerroWebConnectorsKit

public enum OAuthError: Error, LocalizedError, Equatable, Sendable {
    case invalidURL(String)
    case duplicateJSONKey(String)
    case metadataMismatch(String)
    case missingPKCES256
    case stateMismatch
    case issuerMismatch
    case duplicateQueryParameter(String)
    case invalidCallback(String)
    case loopbackBindFailed(String)
    case loopbackAlreadyConsumed
    case loopbackTimeout
    case providerError(String)
    case tokenExchangeFailed(String)
    case workloadIdentityInvalid(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let msg): return msg
        case .duplicateJSONKey(let msg): return msg
        case .metadataMismatch(let msg): return msg
        case .missingPKCES256: return "Authorization server does not advertise PKCE S256."
        case .stateMismatch: return "OAuth state verification failed (CSRF protection)."
        case .issuerMismatch: return "OAuth callback issuer mismatch (RFC 9207)."
        case .duplicateQueryParameter(let k): return "Duplicate OAuth query parameter: \(k)."
        case .invalidCallback(let msg): return msg
        case .loopbackBindFailed(let msg): return msg
        case .loopbackAlreadyConsumed: return "Loopback callback was already consumed (single-use)."
        case .loopbackTimeout: return "Timed out waiting for browser authorization callback."
        case .providerError(let msg): return "Authorization denied: \(msg)"
        case .tokenExchangeFailed(let msg): return msg
        case .workloadIdentityInvalid(let msg): return msg
        }
    }
}

public struct MetadataCandidate: Equatable, Sendable {
    public let url: URL
    public let expectedResource: String

    public init(url: URL, expectedResource: String) {
        self.url = url
        self.expectedResource = expectedResource
    }
}

public struct ProtectedResourceMetadata: Equatable, Sendable {
    public let resource: String
    public let authorizationServers: [String]
    public let scopesSupported: [String]

    public init(resource: String, authorizationServers: [String], scopesSupported: [String]) {
        self.resource = resource
        self.authorizationServers = authorizationServers
        self.scopesSupported = scopesSupported
    }
}

public struct AuthServerMetadata: Equatable, Sendable {
    public let issuer: String
    public let authorizationEndpoint: URL
    public let tokenEndpoint: URL
    public let registrationEndpoint: URL?
    public let deviceAuthorizationEndpoint: URL?
    public let revocationEndpoint: URL?
    public let codeChallengeMethodsSupported: [String]
    public let clientIDMetadataDocumentSupported: Bool
    public let authorizationResponseIssParameterSupported: Bool

    public init(
        issuer: String,
        authorizationEndpoint: URL,
        tokenEndpoint: URL,
        registrationEndpoint: URL? = nil,
        deviceAuthorizationEndpoint: URL? = nil,
        revocationEndpoint: URL? = nil,
        codeChallengeMethodsSupported: [String],
        clientIDMetadataDocumentSupported: Bool = false,
        authorizationResponseIssParameterSupported: Bool = false
    ) {
        self.issuer = issuer
        self.authorizationEndpoint = authorizationEndpoint
        self.tokenEndpoint = tokenEndpoint
        self.registrationEndpoint = registrationEndpoint
        self.deviceAuthorizationEndpoint = deviceAuthorizationEndpoint
        self.revocationEndpoint = revocationEndpoint
        self.codeChallengeMethodsSupported = codeChallengeMethodsSupported
        self.clientIDMetadataDocumentSupported = clientIDMetadataDocumentSupported
        self.authorizationResponseIssParameterSupported = authorizationResponseIssParameterSupported
    }
}

public struct DCRResponse: Equatable, Sendable {
    public let clientID: String
    public let clientSecret: String?
    public let tokenEndpointAuthMethod: String
    /// `nil` when the secret never expires or there is none.
    public let clientSecretExpiresAt: Date?

    public init(clientID: String, clientSecret: String?, tokenEndpointAuthMethod: String, clientSecretExpiresAt: Date? = nil) {
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.tokenEndpointAuthMethod = tokenEndpointAuthMethod
        self.clientSecretExpiresAt = clientSecretExpiresAt
    }

    public var tokenEndpointAuth: TokenEndpointAuth {
        guard tokenEndpointAuthMethod != "none", let clientSecret, !clientSecret.isEmpty else { return .none }
        return .registeredSecret(RegisteredClientSecret(
            secret: ZeroizingBuffer(utf8String: clientSecret),
            placement: RegisteredClientSecret.Placement(rawValue: tokenEndpointAuthMethod) ?? .basicHeader
        ))
    }
}

public enum OAuthDiscovery {
    public static func isLoopbackHost(_ host: String) -> Bool {
        let low = host.lowercased()
        return low == "localhost" || low == "127.0.0.1" || low == "::1" || low == "[::1]"
    }

    public static func validateURL(_ raw: String, allowLoopbackHTTP: Bool) throws -> URL {
        guard !raw.isEmpty,
              !raw.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }),
              let comps = URLComponents(string: raw),
              let scheme = comps.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = comps.host, !host.isEmpty else {
            throw OAuthError.invalidURL("Invalid OAuth URL.")
        }
        guard comps.user == nil && comps.password == nil else {
            throw OAuthError.invalidURL("OAuth URL must not contain userinfo.")
        }
        if scheme == "http" && (!allowLoopbackHTTP || !isLoopbackHost(host)) {
            throw OAuthError.invalidURL("Non-HTTPS OAuth URL rejected for non-loopback host.")
        }
        guard let url = comps.url else {
            throw OAuthError.invalidURL("Malformed OAuth URL.")
        }
        return url
    }

    /// RFC 8707 canonical resource URI.
    public static func canonicalResourceURI(_ raw: String) throws -> String {
        let url = try validateURL(raw, allowLoopbackHTTP: true)
        guard var comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = comps.scheme?.lowercased(),
              let host = comps.host?.lowercased() else {
            throw OAuthError.invalidURL("Invalid resource URI.")
        }
        let defaultPort = (scheme == "https" && comps.port == 443) || (scheme == "http" && comps.port == 80)
        comps.scheme = scheme
        comps.host = host
        if defaultPort { comps.port = nil }
        comps.fragment = nil
        var out = "\(scheme)://\(host)"
        if let port = comps.port { out += ":\(port)" }
        let path = comps.percentEncodedPath
        if !path.isEmpty && path != "/" { out += path }
        if let q = comps.percentEncodedQuery, !q.isEmpty { out += "?\(q)" }
        return out
    }

    /// RFC 9728 Protected Resource Metadata discovery candidates (path-inserted first, root fallback second).
    public static func protectedResourceMetadataCandidates(for resourceURL: String) throws -> [MetadataCandidate] {
        let url = try validateURL(resourceURL, allowLoopbackHTTP: true)
        guard let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = comps.scheme?.lowercased(),
              let host = comps.host?.lowercased() else {
            throw OAuthError.invalidURL("Invalid resource URL.")
        }
        let defaultPort = (scheme == "https" && comps.port == 443) || (scheme == "http" && comps.port == 80)
        let origin = "\(scheme)://\(host)" + ((comps.port != nil && !defaultPort) ? ":\(comps.port!)" : "")
        let trimmedPath = comps.percentEncodedPath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var candidates: [MetadataCandidate] = []
        if !trimmedPath.isEmpty {
            let path = "/\(trimmedPath)"
            if let u = URL(string: "\(origin)/.well-known/oauth-protected-resource\(path)") {
                candidates.append(MetadataCandidate(url: u, expectedResource: "\(origin)\(path)"))
            }
        }
        if let rootURL = URL(string: "\(origin)/.well-known/oauth-protected-resource") {
            candidates.append(MetadataCandidate(url: rootURL, expectedResource: origin))
        }
        return candidates
    }

    /// RFC 8414 and OIDC Discovery 1.0 URLs in priority order.
    public static func authServerMetadataURLs(for issuerURL: String) throws -> [URL] {
        let url = try validateURL(issuerURL, allowLoopbackHTTP: true)
        guard let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = comps.scheme?.lowercased(),
              let host = comps.host?.lowercased() else {
            throw OAuthError.invalidURL("Invalid issuer URL.")
        }
        let defaultPort = (scheme == "https" && comps.port == 443) || (scheme == "http" && comps.port == 80)
        let origin = "\(scheme)://\(host)" + ((comps.port != nil && !defaultPort) ? ":\(comps.port!)" : "")
        let trimmedPath = comps.percentEncodedPath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let strings: [String]
        if !trimmedPath.isEmpty {
            let path = "/\(trimmedPath)"
            strings = [
                "\(origin)/.well-known/oauth-authorization-server\(path)",
                "\(origin)/.well-known/openid-configuration\(path)",
                "\(origin)\(path)/.well-known/openid-configuration",
            ]
        } else {
            strings = [
                "\(origin)/.well-known/oauth-authorization-server",
                "\(origin)/.well-known/openid-configuration",
            ]
        }
        return strings.compactMap(URL.init(string:))
    }

    /// Rejects duplicate top-level keys to prevent parser differentials on security-critical JSON.
    public static func hasDuplicateTopLevelKey(in jsonText: String) -> Bool {
        var seen = Set<String>()
        var depth = 0
        var expectKey = false
        let chars = Array(jsonText.utf8)
        var i = 0
        while i < chars.count {
            let b = chars[i]
            if b == 0x7B { // {
                depth += 1
                if depth == 1 { expectKey = true }
                i += 1
            } else if b == 0x7D { // }
                if depth > 0 { depth -= 1 }
                i += 1
            } else if b == 0x5B { // [
                depth += 1
                i += 1
            } else if b == 0x5D { // ]
                if depth > 0 { depth -= 1 }
                i += 1
            } else if b == 0x2C { // ,
                if depth == 1 { expectKey = true }
                i += 1
            } else if b == 0x22 { // "
                i += 1
                var keyBytes: [UInt8] = []
                while i < chars.count && chars[i] != 0x22 {
                    if chars[i] == 0x5C && i + 1 < chars.count { i += 1 }
                    keyBytes.append(chars[i])
                    i += 1
                }
                i += 1
                if depth == 1 && expectKey {
                    let key = String(decoding: keyBytes, as: UTF8.self)
                    if !seen.insert(key).inserted { return true }
                    expectKey = false
                }
            } else {
                i += 1
            }
        }
        return false
    }

    public static func parseProtectedResourceMetadata(data: Data, expectedResource: String) throws -> ProtectedResourceMetadata {
        let text = String(decoding: data, as: UTF8.self)
        if hasDuplicateTopLevelKey(in: text) {
            throw OAuthError.duplicateJSONKey("Duplicate top-level key in protected resource metadata.")
        }
        let wantURL = try validateURL(expectedResource, allowLoopbackHTTP: true)
        let allowLoopback = wantURL.host.map(isLoopbackHost) ?? false
        let wantCanon = try canonicalResourceURI(expectedResource)
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rawRes = obj["resource"] as? String, !rawRes.isEmpty,
              let servers = obj["authorization_servers"] as? [String], !servers.isEmpty else {
            throw OAuthError.metadataMismatch("Protected resource metadata missing required fields.")
        }
        let gotURL = try validateURL(rawRes, allowLoopbackHTTP: allowLoopback)
        guard gotURL.fragment == nil else {
            throw OAuthError.metadataMismatch("Protected resource metadata must not include a fragment.")
        }
        let gotCanon = try canonicalResourceURI(rawRes)
        guard gotCanon == wantCanon else {
            throw OAuthError.metadataMismatch("Protected resource identifier mismatch.")
        }
        for s in servers {
            _ = try validateURL(s, allowLoopbackHTTP: allowLoopback)
        }
        let scopes = (obj["scopes_supported"] as? [String]) ?? []
        return ProtectedResourceMetadata(resource: gotCanon, authorizationServers: servers, scopesSupported: scopes)
    }

    public static func parseAuthServerMetadata(data: Data, expectedIssuer: String) throws -> AuthServerMetadata {
        let text = String(decoding: data, as: UTF8.self)
        if hasDuplicateTopLevelKey(in: text) {
            throw OAuthError.duplicateJSONKey("Duplicate top-level key in auth server metadata.")
        }
        let expURL = try validateURL(expectedIssuer, allowLoopbackHTTP: true)
        let allowLoopback = expURL.host.map(isLoopbackHost) ?? false
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let issuer = obj["issuer"] as? String,
              issuer == expectedIssuer,
              let authRaw = obj["authorization_endpoint"] as? String,
              let tokRaw = obj["token_endpoint"] as? String else {
            throw OAuthError.metadataMismatch("Authorization server metadata mismatch or missing endpoints.")
        }
        let authURL = try validateURL(authRaw, allowLoopbackHTTP: allowLoopback)
        let tokURL = try validateURL(tokRaw, allowLoopbackHTTP: allowLoopback)
        let methods = (obj["code_challenge_methods_supported"] as? [String]) ?? []
        guard methods.contains("S256") else {
            throw OAuthError.missingPKCES256
        }
        let regURL = try (obj["registration_endpoint"] as? String).flatMap { try validateURL($0, allowLoopbackHTTP: allowLoopback) }
        let devURL = try (obj["device_authorization_endpoint"] as? String).flatMap { try validateURL($0, allowLoopbackHTTP: allowLoopback) }
        let revokeURL = try (obj["revocation_endpoint"] as? String).flatMap { try validateURL($0, allowLoopbackHTTP: allowLoopback) }
        return AuthServerMetadata(
            issuer: issuer,
            authorizationEndpoint: authURL,
            tokenEndpoint: tokURL,
            registrationEndpoint: regURL,
            deviceAuthorizationEndpoint: devURL,
            revocationEndpoint: revokeURL,
            codeChallengeMethodsSupported: methods,
            clientIDMetadataDocumentSupported: (obj["client_id_metadata_document_supported"] as? Bool) ?? false,
            authorizationResponseIssParameterSupported: (obj["authorization_response_iss_parameter_supported"] as? Bool) ?? false
        )
    }

    public static func encodeDCRRequest(clientName: String, redirectURI: String, applicationType: String = "native") throws -> Data {
        try encodeDCRRequest(clientName: clientName, redirectURIs: [redirectURI], applicationType: applicationType)
    }

    public static func encodeDCRRequest(clientName: String, redirectURIs: [String], applicationType: String = "native") throws -> Data {
        let payload: [String: Any] = [
            "client_name": clientName,
            "redirect_uris": redirectURIs,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "application_type": applicationType,
        ]
        return try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    }

    public static func parseDCRResponse(data: Data) throws -> DCRResponse {
        let text = String(decoding: data, as: UTF8.self)
        if hasDuplicateTopLevelKey(in: text) {
            throw OAuthError.duplicateJSONKey("Duplicate top-level key in DCR response.")
        }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let cid = obj["client_id"] as? String, !cid.isEmpty else {
            throw OAuthError.metadataMismatch("DCR response missing client_id.")
        }
        let secret = obj["client_secret"] as? String
        // RFC 7591: a server that issues a secret and names no method means `client_secret_basic`.
        let defaultMethod = secret == nil ? "none" : "client_secret_basic"
        let expiry = (obj["client_secret_expires_at"] as? Double).flatMap { $0 > 0 ? Date(timeIntervalSince1970: $0) : nil }
        return DCRResponse(
            clientID: cid,
            clientSecret: secret,
            tokenEndpointAuthMethod: (obj["token_endpoint_auth_method"] as? String) ?? defaultMethod,
            clientSecretExpiresAt: expiry
        )
    }
}
