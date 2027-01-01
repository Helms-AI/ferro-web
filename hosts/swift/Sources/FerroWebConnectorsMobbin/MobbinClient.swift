import Foundation
import FerroWebConnectorsKit

public enum MobbinPlatform: String, Codable, CaseIterable, Sendable {
    case ios
    case web
    case android

    public var displayName: String {
        switch self {
        case .ios: return "iOS"
        case .web: return "Web"
        case .android: return "Android"
        }
    }
}

public enum MobbinTransportMode: String, Codable, Sendable {
    case mcpBridge = "mcp_bridge"
    case oauthLease = "oauth_lease"

    public var displayName: String {
        switch self {
        case .mcpBridge: return "MCP Bridge"
        case .oauthLease: return "OAuth Lease"
        }
    }
}

public struct MobbinScreen: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let appName: String
    public let title: String
    public let platform: MobbinPlatform
    public let imageURL: URL?
    /// The screen's page on Mobbin, for credit and for opening it there.
    public let pageURL: URL?

    public init(
        id: String, appName: String, title: String, platform: MobbinPlatform, imageURL: URL? = nil, pageURL: URL? = nil
    ) {
        self.id = id
        self.appName = appName
        self.title = title
        self.platform = platform
        self.imageURL = imageURL
        self.pageURL = pageURL
    }
}

public struct MobbinFlow: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let appName: String
    public let title: String
    public let screenCount: Int

    public init(id: String, appName: String, title: String, screenCount: Int) {
        self.id = id
        self.appName = appName
        self.title = title
        self.screenCount = screenCount
    }
}

public struct MobbinCollection: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let name: String
    public let itemCount: Int

    public init(id: String, name: String, itemCount: Int) {
        self.id = id
        self.name = name
        self.itemCount = itemCount
    }
}

public struct MobbinSearchQuery: Equatable, Sendable {
    public let query: String
    public let platform: MobbinPlatform
    public let limit: Int

    public init(query: String, platform: MobbinPlatform = .web, limit: Int = 12) {
        self.query = query
        self.platform = platform
        self.limit = max(1, min(limit, 50))
    }
}

public enum MobbinClientError: Error, LocalizedError, Equatable, Sendable {
    case emptyQuery
    case transportError(String)
    case notConnected
    case signInExpired
    /// Carries Mobbin's own explanation when it sent one.
    case planRequired(String)
    case unsupportedPlatform(MobbinPlatform)

    public var errorDescription: String? {
        switch self {
        case .emptyQuery: return "Enter a search term to browse Mobbin references."
        case .transportError(let msg): return SecretRedactor.redact(msg)
        case .notConnected: return "Connect Mobbin first. Mobbin needs a Pro, Team or Enterprise plan."
        case .signInExpired: return "Your Mobbin sign-in has expired. Connect Mobbin again."
        case .planRequired(let message):
            return message.isEmpty ? "Mobbin needs a Pro, Team or Enterprise plan." : SecretRedactor.redact(message)
        case .unsupportedPlatform(let platform): return "Mobbin search does not cover \(platform.displayName). Choose iOS or Web."
        }
    }
}

public protocol MobbinTransporting: Sendable {
    func searchScreens(query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinScreen]
    func listFlows(query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinFlow]
    func listCollections(accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinCollection]
}

/// Typed Mobbin client supporting either local/remote MCP bridge reuse or OAuth lease execution.
/// Uses opaque `AccountHandleID` values exclusively (zero raw tokens in client models).
public struct MobbinClient: Sendable {
    public let accountHandle: AccountHandleID
    public let transportMode: MobbinTransportMode
    public let transport: any MobbinTransporting

    public init(
        accountHandle: AccountHandleID,
        transportMode: MobbinTransportMode,
        transport: any MobbinTransporting
    ) {
        self.accountHandle = accountHandle
        self.transportMode = transportMode
        self.transport = transport
    }

    public func searchScreens(_ query: MobbinSearchQuery) async throws -> [MobbinScreen] {
        guard !query.query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MobbinClientError.emptyQuery
        }
        return try await transport.searchScreens(query: query, accountHandle: accountHandle, mode: transportMode)
    }

    public func listFlows(_ query: MobbinSearchQuery) async throws -> [MobbinFlow] {
        guard !query.query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MobbinClientError.emptyQuery
        }
        return try await transport.listFlows(query: query, accountHandle: accountHandle, mode: transportMode)
    }

    public func listCollections() async throws -> [MobbinCollection] {
        return try await transport.listCollections(accountHandle: accountHandle, mode: transportMode)
    }
}
