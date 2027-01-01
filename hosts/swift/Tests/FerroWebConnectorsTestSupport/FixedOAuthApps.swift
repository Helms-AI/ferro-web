import Foundation
import FerroWebConnectorsOAuth

public struct FixedOAuthApps: OAuthAppDirectory {
    private let apps: [String: OAuthApp]
    private let documentURL: URL?

    public init(apps: [String: OAuthApp] = [:], documentURL: URL? = nil) {
        self.apps = apps
        self.documentURL = documentURL
    }

    public func app(forProvider providerID: String) async throws -> OAuthApp? { apps[providerID] }
    public func clientMetadataDocumentURL() async throws -> URL? { documentURL }
}
