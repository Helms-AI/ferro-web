import Foundation
import FerroWebConnectorsKit

/// Everything one browser sign-in needs, whichever method the service uses.
struct AuthorizationPlan: Sendable {
    let providerID: String
    let issuer: String
    let authorizationEndpoint: URL
    let tokenEndpoint: URL
    let revocationEndpoint: URL?
    let scopes: [String]
    let authorizeParameters: [AuthorizeParameter]
    let resource: String?
    let metadata: AuthServerMetadata?
    let ports: [UInt16]
    let allowAnyPort: Bool
    let mayUseSharedApp: Bool
    let needsBroker: Bool
}

/// Turns a catalog entry into an `AuthorizationPlan`, with discovery when the service describes itself.
struct AuthorizationPlanner: Sendable {
    let apps: any OAuthAppDirectory
    let transport: any HTTPTransport

    func plan(for provider: ProviderSpec, progress: SignInProgressHandler) async throws -> AuthorizationPlan {
        switch provider.signIn {
        case .mcpAuthorization(let details):
            progress(.discovering)
            return try await plan(for: provider, server: details)
        case .publicClient(let details):
            return try await plan(for: provider, app: details, needsBroker: false)
        case .brokeredClient(let details):
            let app = PublicClientSignIn(
                authorizeURL: details.authorizeURL, tokenURL: details.tokenURL, revocationURL: details.revocationURL,
                scopes: details.scopes, authorizeParameters: details.authorizeParameters, redirect: details.redirect
            )
            return try await plan(for: provider, app: app, needsBroker: true)
        case .delegatedCLI, .accessKey, .notOffered, nil:
            throw SignInFailure.notOffered
        }
    }

    private func plan(for provider: ProviderSpec, server: MCPServerSignIn) async throws -> AuthorizationPlan {
        let client = OAuthDiscoveryClient(fetcher: URLSessionMetadataFetcher(transport: transport))
        let metadata: AuthServerMetadata
        let resource: String
        do {
            metadata = try await client.discoverAuthServer(fromResourceOrIssuer: server.serverURL.absoluteString)
            resource = try OAuthDiscovery.canonicalResourceURI(server.serverURL.absoluteString)
        } catch {
            try Task.checkCancellation()
            throw SignInFailure.discoveryFailed
        }
        return AuthorizationPlan(
            providerID: provider.id,
            issuer: metadata.issuer,
            authorizationEndpoint: metadata.authorizationEndpoint,
            tokenEndpoint: metadata.tokenEndpoint,
            revocationEndpoint: metadata.revocationEndpoint,
            scopes: server.scopes,
            authorizeParameters: [],
            resource: resource,
            metadata: metadata,
            ports: provider.callbackPorts,
            allowAnyPort: true,
            mayUseSharedApp: Self.isOfficial(provider),
            needsBroker: false
        )
    }

    private func plan(for provider: ProviderSpec, app: PublicClientSignIn, needsBroker: Bool) async throws -> AuthorizationPlan {
        let mayUseSharedApp = Self.isOfficial(provider)
        let registered = mayUseSharedApp ? try await apps.app(forProvider: provider.id) : nil
        let fixedPorts: [UInt16]
        switch app.redirect {
        case .loopbackAnyPort: fixedPorts = []
        case .loopbackFixedPorts(let ports): fixedPorts = ports
        }
        let registeredPorts = registered?.redirectPorts ?? []
        let ports = registeredPorts.isEmpty ? fixedPorts : registeredPorts
        return AuthorizationPlan(
            providerID: provider.id,
            issuer: provider.issuer,
            authorizationEndpoint: app.authorizeURL,
            tokenEndpoint: app.tokenURL,
            revocationEndpoint: app.revocationURL,
            scopes: app.scopes,
            authorizeParameters: app.authorizeParameters,
            resource: nil,
            metadata: nil,
            ports: ports,
            allowAnyPort: ports.isEmpty,
            mayUseSharedApp: mayUseSharedApp,
            needsBroker: needsBroker
        )
    }

    /// A user or project entry can replace an official one and point it at another server.
    /// It must not get the client ID that people trust.
    private static func isOfficial(_ provider: ProviderSpec) -> Bool {
        switch provider.sourceLayer {
        case .enterpriseMDM, .signedOfficialCatalog: return true
        case .userCustom, .projectOverride, nil: return false
        }
    }
}
