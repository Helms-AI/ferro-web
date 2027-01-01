import Foundation
import FerroWebConnectorsKit

public struct TokenLeaseResponse: Sendable {
    public let accessToken: ZeroizingBuffer
    public let refreshToken: ZeroizingBuffer?
    public let expiresInSeconds: Int?
    public let scope: String?

    public init(accessToken: ZeroizingBuffer, refreshToken: ZeroizingBuffer?, expiresInSeconds: Int?, scope: String?) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresInSeconds = expiresInSeconds
        self.scope = scope
    }
}

public protocol OAuthTokenExchanging: Sendable {
    func exchangeCode(
        tokenURL: URL,
        clientID: String,
        code: String,
        redirectURI: String,
        codeVerifier: String,
        resource: String?
    ) async throws -> TokenLeaseResponse
}

public struct LiveOAuthTokenExchanger: OAuthTokenExchanging, Sendable {
    private let transport: any HTTPTransport

    public init(transport: any HTTPTransport = URLSessionHTTPTransport()) {
        self.transport = transport
    }

    public func exchangeCode(
        tokenURL: URL,
        clientID: String,
        code: String,
        redirectURI: String,
        codeVerifier: String,
        resource: String? = nil
    ) async throws -> TokenLeaseResponse {
        _ = try OAuthDiscovery.validateURL(tokenURL.absoluteString, allowLoopbackHTTP: true)
        var req = URLRequest(url: tokenURL, timeoutInterval: 20)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        var fields: [(name: String, value: String)] = [
            ("grant_type", "authorization_code"),
            ("client_id", clientID),
            ("code", code),
            ("redirect_uri", redirectURI),
            ("code_verifier", codeVerifier),
        ]
        if let resource, !resource.isEmpty {
            fields.append(("resource", resource))
        }
        req.httpBody = FormBody.encode(fields)

        let reply = try await transport.send(req)
        let data = reply.body
        guard reply.isSuccess else {
            let safe = SecretRedactor.redact(String(decoding: data, as: UTF8.self))
            throw OAuthError.tokenExchangeFailed("Token exchange HTTP \(reply.statusCode): \(safe.prefix(160))")
        }
        let text = String(decoding: data, as: UTF8.self)
        if OAuthDiscovery.hasDuplicateTopLevelKey(in: text) {
            throw OAuthError.duplicateJSONKey("Duplicate top-level key in token response.")
        }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let access = obj["access_token"] as? String, !access.isEmpty else {
            throw OAuthError.tokenExchangeFailed("OAuth token response did not include access_token.")
        }
        let refresh = (obj["refresh_token"] as? String).map { ZeroizingBuffer(utf8String: $0) }
        return TokenLeaseResponse(
            accessToken: ZeroizingBuffer(utf8String: access),
            refreshToken: refresh,
            expiresInSeconds: obj["expires_in"] as? Int,
            scope: obj["scope"] as? String
        )
    }
}

public protocol OAuthMetadataFetching: Sendable {
    func fetch(url: URL) async throws -> Data
}

public struct URLSessionMetadataFetcher: OAuthMetadataFetching, Sendable {
    private let transport: any HTTPTransport

    public init(transport: any HTTPTransport = URLSessionHTTPTransport()) {
        self.transport = transport
    }

    public func fetch(url: URL) async throws -> Data {
        var req = URLRequest(url: url, timeoutInterval: 10)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        let reply = try await transport.send(req)
        guard reply.isSuccess else {
            throw OAuthError.metadataMismatch("HTTP \(reply.statusCode) from metadata endpoint.")
        }
        return reply.body
    }
}

public struct OAuthDiscoveryClient: Sendable {
    public let fetcher: any OAuthMetadataFetching

    public init(fetcher: any OAuthMetadataFetching = URLSessionMetadataFetcher()) {
        self.fetcher = fetcher
    }

    public func discoverAuthServer(fromResourceOrIssuer input: String) async throws -> AuthServerMetadata {
        // First try RFC 9728 protected resource metadata candidates.
        let prmCandidates = try OAuthDiscovery.protectedResourceMetadataCandidates(for: input)
        var issuerCandidates: [String] = []
        for candidate in prmCandidates {
            if let data = try? await fetcher.fetch(url: candidate.url),
               let prm = try? OAuthDiscovery.parseProtectedResourceMetadata(data: data, expectedResource: candidate.expectedResource) {
                issuerCandidates.append(contentsOf: prm.authorizationServers)
                break
            }
        }
        if issuerCandidates.isEmpty {
            issuerCandidates.append(input)
        }
        for issuer in issuerCandidates {
            let urls = try OAuthDiscovery.authServerMetadataURLs(for: issuer)
            for url in urls {
                if let data = try? await fetcher.fetch(url: url),
                   let meta = try? OAuthDiscovery.parseAuthServerMetadata(data: data, expectedIssuer: issuer) {
                    return meta
                }
            }
        }
        throw OAuthError.metadataMismatch("No RFC 9728 or RFC 8414 metadata found with PKCE S256 support.")
    }
}
