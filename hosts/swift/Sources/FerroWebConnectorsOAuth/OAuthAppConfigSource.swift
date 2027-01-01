import CryptoKit
import Foundation
import FerroWebConnectorsKit

/// Supplies the host's registered OAuth apps. Throws `SignInFailure.setupUnavailable` when there are none to trust.
public protocol OAuthAppConfigSource: Sendable {
    func currentConfig() async throws -> OAuthAppConfig
}

/// Keeps the last verified reply, still signed, so that a changed file is noticed when it is read.
public struct OAuthAppConfigCache: Sendable {
    private let file: URL

    public init(configDirectory: URL = FerroWebConnectorsInfo.defaultConfigDirectory()) {
        file = configDirectory.appendingPathComponent("oauth-apps.json")
    }

    func load() -> Data? {
        try? Data(contentsOf: file)
    }

    func save(_ data: Data) throws {
        let files = FileManager.default
        try files.createDirectory(
            at: file.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        try data.write(to: file, options: .atomic)
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
}

/// Fetches the signed config from an address that the host app supplies, and falls back to the last verified one.
public actor RemoteOAuthAppConfigSource: OAuthAppConfigSource {
    private let url: URL
    private let trustedPublicKeys: [String: Curve25519.Signing.PublicKey]
    private let cache: OAuthAppConfigCache
    private let transport: any HTTPTransport
    private let now: @Sendable () -> Date
    private var current: OAuthAppConfig?

    public init(
        url: URL,
        trustedPublicKeys: [String: Curve25519.Signing.PublicKey],
        cache: OAuthAppConfigCache = OAuthAppConfigCache(),
        transport: any HTTPTransport = URLSessionHTTPTransport(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.url = url
        self.trustedPublicKeys = trustedPublicKeys
        self.cache = cache
        self.transport = transport
        self.now = now
    }

    public func currentConfig() async throws -> OAuthAppConfig {
        if let current, current.expiresAt > now() { return current }
        let fetched = await fetch()
        // Read after the request: another process can have saved a newer config in the meantime.
        let saved = cache.load().flatMap { SignedOAuthAppConfig.verifiedConfig(in: $0, trustedPublicKeys: trustedPublicKeys) }
        // An older reply than the saved one is a replay, or comes from a server that is behind.
        if let fetched, fetched.config.issuedAt >= (saved?.issuedAt ?? .distantPast) {
            // Without the saved copy only offline use is lost, so a full disk does not stop the sign-in.
            try? cache.save(fetched.data)
            current = fetched.config
            return fetched.config
        }
        guard let saved else { throw SignInFailure.setupUnavailable }
        current = saved
        return saved
    }

    /// Returns only a reply that is signed by a trusted key and has not expired.
    private func fetch() async -> (data: Data, config: OAuthAppConfig)? {
        guard (try? OAuthDiscovery.validateURL(url.absoluteString, allowLoopbackHTTP: true)) != nil else { return nil }
        var request = URLRequest(url: url, timeoutInterval: 10)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        guard let reply = try? await transport.send(request), reply.isSuccess,
              let config = SignedOAuthAppConfig.verifiedConfig(in: reply.body, trustedPublicKeys: trustedPublicKeys),
              config.expiresAt > now() else { return nil }
        return (reply.body, config)
    }
}

/// Lets the sign-in engine look up apps in an `OAuthAppConfigSource`.
public struct ConfiguredOAuthApps: OAuthAppDirectory {
    private let source: any OAuthAppConfigSource

    public init(source: any OAuthAppConfigSource) {
        self.source = source
    }

    public func app(forProvider providerID: String) async throws -> OAuthApp? {
        let config = try await source.currentConfig()
        return config.apps.first { $0.providerID == providerID }.map { app in
            OAuthApp(
                clientID: app.clientID, brokerURL: app.usesBroker ? config.brokerURL : nil, redirectPorts: app.redirectPorts
            )
        }
    }

    public func clientMetadataDocumentURL() async throws -> URL? {
        try await source.currentConfig().clientMetadataDocumentURL
    }
}
