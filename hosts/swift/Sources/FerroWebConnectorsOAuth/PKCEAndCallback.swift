import Foundation
import CryptoKit
import Security
import FerroWebConnectorsKit

public struct PKCEPair: Equatable, Sendable {
    public let verifier: String
    public let challenge: String
    public let method: String = "S256"

    public init(verifier: String, challenge: String) {
        self.verifier = verifier
        self.challenge = challenge
    }
}

public enum PKCE {
    public static func generate() throws -> PKCEPair {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw OAuthError.invalidURL("Secure random generation failed (\(status)).")
        }
        return fromEntropy(Data(bytes))
    }

    public static func fromEntropy(_ entropy: Data) -> PKCEPair {
        let verifier = base64URLEncode(entropy)
        let digest = SHA256.hash(data: Data(verifier.utf8))
        return PKCEPair(verifier: verifier, challenge: base64URLEncode(Data(digest)))
    }

    public static func generateState() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw OAuthError.invalidURL("Secure random generation failed (\(status)).")
        }
        return base64URLEncode(Data(bytes))
    }

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        var diff = a.count ^ b.count
        let n = min(a.count, b.count)
        for i in 0..<n {
            diff |= Int(a[i] ^ b[i])
        }
        return diff == 0
    }
}

public struct ValidatedOAuthCallback: Equatable, Sendable {
    public let code: String
    public let state: String
    public let issuer: String?

    public init(code: String, state: String, issuer: String?) {
        self.code = code
        self.state = state
        self.issuer = issuer
    }
}

public enum OAuthCallbackValidator {
    private static let protocolFields: Set<String> = [
        "response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "resource", "scope",
    ]

    /// Never injects `prompt=consent`. Extra parameters cannot replace a protocol field.
    public static func buildAuthorizationURL(
        authorizationEndpoint: URL,
        clientID: String,
        redirectURI: String,
        codeChallenge: String,
        state: String,
        resource: String?,
        scope: String? = nil,
        extraParameters: [AuthorizeParameter] = []
    ) throws -> URL {
        _ = try OAuthDiscovery.validateURL(authorizationEndpoint.absoluteString, allowLoopbackHTTP: true)
        _ = try OAuthDiscovery.validateURL(redirectURI, allowLoopbackHTTP: true)
        guard var comps = URLComponents(url: authorizationEndpoint, resolvingAgainstBaseURL: false) else {
            throw OAuthError.invalidURL("Invalid authorization endpoint.")
        }
        var items = comps.queryItems ?? []
        items.append(contentsOf: [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "code_challenge", value: codeChallenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "state", value: state),
        ])
        if let resource, !resource.isEmpty {
            items.append(URLQueryItem(name: "resource", value: try OAuthDiscovery.canonicalResourceURI(resource)))
        }
        if let scope, !scope.isEmpty {
            items.append(URLQueryItem(name: "scope", value: scope))
        }
        for extra in extraParameters where !protocolFields.contains(extra.name) {
            items.append(URLQueryItem(name: extra.name, value: extra.value))
        }
        comps.queryItems = items
        // `URLComponents` leaves `+` as is, and servers read that as a space.
        comps.percentEncodedQuery = comps.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        guard let url = comps.url else {
            throw OAuthError.invalidURL("Could not construct authorization URL.")
        }
        return url
    }

    /// Strict order: duplicate params -> constant-time `state` -> RFC 9207 `iss` -> error/code.
    public static func validate(
        queryItems: [URLQueryItem],
        expectedState: String,
        expectedIssuer: String?,
        requireIssuer: Bool = false
    ) throws -> ValidatedOAuthCallback {
        var unique: [String: String] = [:]
        for item in queryItems {
            if unique[item.name] != nil {
                throw OAuthError.duplicateQueryParameter(item.name)
            }
            unique[item.name] = item.value ?? ""
        }
        guard let state = unique["state"], !state.isEmpty,
              PKCE.constantTimeEqual(state, expectedState) else {
            throw OAuthError.stateMismatch
        }
        let iss = unique["iss"]
        if requireIssuer || (iss != nil && !iss!.isEmpty) {
            guard let expectedIssuer, iss == expectedIssuer else {
                throw OAuthError.issuerMismatch
            }
        }
        if let err = unique["error"], !err.isEmpty {
            let desc = unique["error_description"] ?? err
            throw OAuthError.providerError(desc)
        }
        guard let code = unique["code"], !code.isEmpty else {
            throw OAuthError.invalidCallback("OAuth callback missing authorization code.")
        }
        return ValidatedOAuthCallback(code: code, state: state, issuer: iss)
    }
}

public enum DevicePollState: Equatable, Sendable {
    case pending
    case slowDown
    case denied
    case expired
    case failed(String)

    public static func classify(errorCode: String) -> DevicePollState {
        switch errorCode {
        case "authorization_pending": return .pending
        case "slow_down": return .slowDown
        case "access_denied": return .denied
        case "expired_token": return .expired
        default: return .failed(errorCode)
        }
    }
}

public struct WorkloadIdentityClaim: Equatable, Sendable {
    public let issuer: String
    public let subject: String
    public let audience: String
    public let assertionJWT: String
    public let expiresAt: Date

    public init(issuer: String, subject: String, audience: String, assertionJWT: String, expiresAt: Date) {
        self.issuer = issuer
        self.subject = subject
        self.audience = audience
        self.assertionJWT = assertionJWT
        self.expiresAt = expiresAt
    }

    public func validate(expectedAudience: String, now: Date = Date()) throws {
        _ = try OAuthDiscovery.validateURL(issuer, allowLoopbackHTTP: false)
        guard !subject.isEmpty else {
            throw OAuthError.workloadIdentityInvalid("Missing subject claim.")
        }
        guard audience == expectedAudience else {
            throw OAuthError.workloadIdentityInvalid("Audience mismatch.")
        }
        guard expiresAt > now else {
            throw OAuthError.workloadIdentityInvalid("Workload identity assertion expired.")
        }
        guard assertionJWT.contains(".") else {
            throw OAuthError.workloadIdentityInvalid("Assertion JWT is malformed.")
        }
    }
}
