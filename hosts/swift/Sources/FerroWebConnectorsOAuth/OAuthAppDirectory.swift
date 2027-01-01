import Foundation

/// The public details of an OAuth app that was registered with a provider ahead of time.
public struct OAuthApp: Equatable, Sendable {
    public let clientID: String
    /// Set when the provider needs a client secret, which the broker at this URL adds.
    public let brokerURL: URL?
    /// The exact loopback ports registered with the provider. Empty means "use the catalog's ports".
    public let redirectPorts: [UInt16]

    public init(clientID: String, brokerURL: URL? = nil, redirectPorts: [UInt16] = []) {
        self.clientID = clientID
        self.brokerURL = brokerURL
        self.redirectPorts = redirectPorts
    }
}

/// Looks up registered OAuth apps. This library ships none: the host app supplies them.
public protocol OAuthAppDirectory: Sendable {
    func app(forProvider providerID: String) async throws -> OAuthApp?
    /// Where the host publishes its OAuth client metadata document, if it has one.
    func clientMetadataDocumentURL() async throws -> URL?
}

/// For hosts without registered apps. Services that let apps register themselves still work.
public struct NoOAuthApps: OAuthAppDirectory {
    public init() {}
    public func app(forProvider providerID: String) async throws -> OAuthApp? { nil }
    public func clientMetadataDocumentURL() async throws -> URL? { nil }
}
