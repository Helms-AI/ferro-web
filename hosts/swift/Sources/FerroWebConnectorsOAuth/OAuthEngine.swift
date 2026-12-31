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
    public init() {}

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
        var comps = URLComponents()
        var items = [
            URLQueryItem(name: "grant_type", value: "authorization_code"),
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "code", value: code),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "code_verifier", value: codeVerifier),
        ]
        if let resource, !resource.isEmpty {
            items.append(URLQueryItem(name: "resource", value: resource))
        }
        comps.queryItems = items
        req.httpBody = comps.percentEncodedQuery?.data(using: .utf8)

        let (data, response) = try await URLSession.shared.data(for: req)
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            let safe = SecretRedactor.redact(String(decoding: data, as: UTF8.self))
            throw OAuthError.tokenExchangeFailed("Token exchange HTTP \(http.statusCode): \(safe.prefix(160))")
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
    public init() {}
    public func fetch(url: URL) async throws -> Data {
        var req = URLRequest(url: url, timeoutInterval: 10)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await URLSession.shared.data(for: req)
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw OAuthError.metadataMismatch("HTTP \(http.statusCode) from metadata endpoint.")
        }
        return data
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
