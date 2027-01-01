import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// A coordinator wired to fakes and a throwaway config directory.
public struct SignInHarness: Sendable {
    public let server: FakeAuthorizationServer
    public let browser: FakeBrowser
    public let secrets: InMemorySecretVault
    public let grants: KeychainGrantVault
    public let metadata: ConnectorMetadataStore
    public let coordinator: ConnectorSignInCoordinator
    public let directory: URL

    public init(
        server: FakeAuthorizationServer = FakeAuthorizationServer(),
        behavior: FakeBrowser.Behavior = .approve,
        providers: [ProviderSpec] = [SignInHarness.mcpProvider()],
        apps: any OAuthAppDirectory = NoOAuthApps(),
        secrets: InMemorySecretVault = InMemorySecretVault(),
        timeoutSeconds: TimeInterval = 5,
        directory: URL? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.server = server
        browser = FakeBrowser(server: server, behavior: behavior)
        self.secrets = secrets
        grants = KeychainGrantVault(secrets: secrets)
        self.directory = directory ?? FileManager.default.temporaryDirectory
            .appendingPathComponent("ferro-web-signin-\(UUID().uuidString)", isDirectory: true)
        metadata = ConnectorMetadataStore(configDirectory: self.directory)
        coordinator = ConnectorSignInCoordinator(environment: SignInEnvironment(
            providers: FixedProviderDirectory(providers),
            metadata: metadata,
            grants: grants,
            registrations: KeychainClientRegistrationStore(secrets: secrets),
            apps: apps,
            transport: server,
            browser: browser,
            clientName: "Test App",
            timeoutSeconds: timeoutSeconds,
            now: now
        ))
    }

    public func cleanUp() {
        try? FileManager.default.removeItem(at: directory)
    }

    public static func mcpProvider(
        id: String = "mobbin", blocked: Bool = false, layer: RegistryLayer = .signedOfficialCatalog
    ) -> ProviderSpec {
        ProviderSpec(
            id: id, displayName: "Service", blockedByPolicy: blocked,
            signIn: .mcpAuthorization(MCPServerSignIn(serverURL: FakeAuthorizationServer.serverURL, scopes: ["openid"])),
            sourceLayer: layer
        )
    }

    public static func registeredAppProvider(
        id: String, brokered: Bool, redirect: RedirectPolicy = .loopbackAnyPort, layer: RegistryLayer = .signedOfficialCatalog
    ) -> ProviderSpec {
        let authorize = URL(string: "\(FakeAuthorizationServer.issuer)/authorize")!
        let token = URL(string: "\(FakeAuthorizationServer.issuer)/token")!
        let extra = [AuthorizeParameter(name: "access_type", value: "offline"), AuthorizeParameter(name: "state", value: "fixed")]
        let method: SignInMethod = brokered
            ? .brokeredClient(BrokeredClientSignIn(
                authorizeURL: authorize, tokenURL: token, revocationURL: nil, scopes: ["files"],
                authorizeParameters: extra, redirect: redirect
            ))
            : .publicClient(PublicClientSignIn(
                authorizeURL: authorize, tokenURL: token, revocationURL: URL(string: "\(FakeAuthorizationServer.issuer)/revoke"),
                scopes: ["files"], authorizeParameters: extra, redirect: redirect
            ))
        return ProviderSpec(
            id: id, displayName: "Service", issuer: FakeAuthorizationServer.issuer, signIn: method, sourceLayer: layer
        )
    }
}
