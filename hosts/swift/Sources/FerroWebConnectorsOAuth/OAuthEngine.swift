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
        do {
            return try await DirectTokenEndpointClient(transport: transport).exchange(AuthorizationCodeExchange(
                tokenEndpoint: tokenURL,
                client: ClientIdentity(clientID: clientID, tokenAuth: .none),
                code: ZeroizingBuffer(utf8String: code),
                redirectURI: redirectURI,
                codeVerifier: ZeroizingBuffer(utf8String: codeVerifier),
                resource: resource
            ))
        } catch let failure as TokenEndpointFailure {
            throw OAuthError.tokenExchangeFailed(failure.localizedDescription)
        }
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
