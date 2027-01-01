import Foundation

/// Opaque handle referencing a stored credential without carrying raw token material.
public struct AccountHandleID: Hashable, Codable, Sendable, CustomStringConvertible {
    public let value: String

    public init(value: String) throws {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !SecretRedactor.looksLikeSecret(trimmed) else {
            throw ConnectorKitError.invalidAccountHandle("Account handle must be non-empty and contain no secrets.")
        }
        self.value = trimmed
    }

    public static func make(providerID: String, label: String, sequence: UInt64) throws -> AccountHandleID {
        let cleanProvider = providerID.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanProvider.isEmpty, !cleanLabel.isEmpty else {
            throw ConnectorKitError.invalidAccountHandle("Provider ID and label must be non-empty.")
        }
        guard !SecretRedactor.looksLikeSecret(cleanProvider), !SecretRedactor.looksLikeSecret(cleanLabel) else {
            throw ConnectorKitError.invalidAccountHandle("Account handle inputs must not contain secrets.")
        }
        return try AccountHandleID(value: "acct_\(cleanProvider)_\(cleanLabel)_\(sequence)")
    }

    public var description: String { value }
}

public enum AuthKind: String, Codable, Sendable, CaseIterable {
    case oauthPKCE = "oauth_pkce"
    case oauthPKCEOrMCP = "oauth_pkce_or_mcp"
    case oauthPKCEOrDevice = "oauth_pkce_or_device"
    case mcpBridge = "mcp_bridge"
    case workloadOrKey = "workload_or_key"

    public var displayName: String {
        switch self {
        case .oauthPKCE: return "OAuth 2.1 (PKCE)"
        case .oauthPKCEOrMCP: return "OAuth 2.1 or MCP Bridge"
        case .oauthPKCEOrDevice: return "OAuth 2.1 or Device Flow"
        case .mcpBridge: return "MCP Bridge"
        case .workloadOrKey: return "Workload Identity or API Key"
        }
    }
}

public enum RegistryLayer: Int, Codable, Comparable, Sendable {
    case enterpriseMDM = 1
    case signedOfficialCatalog = 2
    case userCustom = 3
    case projectOverride = 4

    public static func < (lhs: RegistryLayer, rhs: RegistryLayer) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var displayName: String {
        switch self {
        case .enterpriseMDM: return "Enterprise Policy"
        case .signedOfficialCatalog: return "Official Catalog"
        case .userCustom: return "Custom Override"
        case .projectOverride: return "Project Config"
        }
    }
}

public enum AccountStatus: String, Codable, Sendable {
    case connected
    case needsReauth = "needs_reauth"
    case disconnected
    case circuitOpen = "circuit_open"

    public var displayName: String {
        switch self {
        case .connected: return "Connected"
        case .needsReauth: return "Needs Sign-In"
        case .disconnected: return "Not Connected"
        case .circuitOpen: return "Paused (Re-auth Required)"
        }
    }
}

public struct ProviderSpec: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let displayName: String
    public let category: String
    public let authKind: AuthKind
    public let portalURL: String
    public let issuer: String
    public let authorizeURL: String
    public let tokenURL: String
    public let deviceAuthorizeURL: String?
    public let scopes: [String]
    public let mcpMatchHints: [String]
    public let callbackPorts: [UInt16]
    public let supportsDeviceFlow: Bool
    public let supportsWorkloadIdentity: Bool
    public let blockedByPolicy: Bool
    /// `nil` for older or custom entries that do not declare one.
    public let signIn: SignInMethod?
    public var sourceLayer: RegistryLayer?

    public init(
        id: String,
        displayName: String,
        category: String = "custom",
        authKind: AuthKind = .oauthPKCEOrMCP,
        portalURL: String = "",
        issuer: String = "",
        authorizeURL: String = "",
        tokenURL: String = "",
        deviceAuthorizeURL: String? = nil,
        scopes: [String] = [],
        mcpMatchHints: [String] = [],
        callbackPorts: [UInt16] = [],
        supportsDeviceFlow: Bool = false,
        supportsWorkloadIdentity: Bool = false,
        blockedByPolicy: Bool = false,
        signIn: SignInMethod? = nil,
        sourceLayer: RegistryLayer? = nil
    ) {
        self.id = id
        self.displayName = displayName
        self.category = category
        self.authKind = authKind
        self.portalURL = portalURL
        self.issuer = issuer
        self.authorizeURL = authorizeURL
        self.tokenURL = tokenURL
        self.deviceAuthorizeURL = deviceAuthorizeURL
        self.scopes = scopes
        self.mcpMatchHints = mcpMatchHints
        self.callbackPorts = callbackPorts
        self.supportsDeviceFlow = supportsDeviceFlow
        self.supportsWorkloadIdentity = supportsWorkloadIdentity
        self.blockedByPolicy = blockedByPolicy
        self.signIn = signIn
        self.sourceLayer = sourceLayer
    }

    public var categoryDisplayName: String {
        switch category {
        case "design_reference": return "Design Reference"
        case "design_system": return "Design System"
        case "code_hosting": return "Code Hosting"
        case "issue_tracking": return "Issue Tracking"
        case "knowledge_base": return "Knowledge Base"
        case "cloud_storage": return "Cloud Storage"
        default: return "Custom Service"
        }
    }

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case category
        case authKind = "auth_kind"
        case portalURL = "portal_url"
        case issuer
        case authorizeURL = "authorize_url"
        case tokenURL = "token_url"
        case deviceAuthorizeURL = "device_authorize_url"
        case scopes
        case mcpMatchHints = "mcp_match_hints"
        case callbackPorts = "callback_ports"
        case supportsDeviceFlow = "supports_device_flow"
        case supportsWorkloadIdentity = "supports_workload_identity"
        case blockedByPolicy = "blocked_by_policy"
        case signIn = "sign_in"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.displayName = (try? c.decode(String.self, forKey: .displayName)) ?? id
        self.category = (try? c.decode(String.self, forKey: .category)) ?? "custom"
        self.authKind = (try? c.decode(AuthKind.self, forKey: .authKind)) ?? .oauthPKCEOrMCP
        self.portalURL = (try? c.decode(String.self, forKey: .portalURL)) ?? ""
        self.issuer = (try? c.decode(String.self, forKey: .issuer)) ?? ""
        self.authorizeURL = (try? c.decode(String.self, forKey: .authorizeURL)) ?? ""
        self.tokenURL = (try? c.decode(String.self, forKey: .tokenURL)) ?? ""
        self.deviceAuthorizeURL = try? c.decodeIfPresent(String.self, forKey: .deviceAuthorizeURL)
        self.scopes = (try? c.decode([String].self, forKey: .scopes)) ?? []
        self.mcpMatchHints = (try? c.decode([String].self, forKey: .mcpMatchHints)) ?? []
        self.callbackPorts = (try? c.decode([UInt16].self, forKey: .callbackPorts)) ?? []
        self.supportsDeviceFlow = (try? c.decode(Bool.self, forKey: .supportsDeviceFlow)) ?? false
        self.supportsWorkloadIdentity = (try? c.decode(Bool.self, forKey: .supportsWorkloadIdentity)) ?? false
        self.blockedByPolicy = (try? c.decode(Bool.self, forKey: .blockedByPolicy)) ?? false
        self.signIn = try c.decodeIfPresent(SignInMethod.self, forKey: .signIn)
        self.sourceLayer = nil
    }
}

public struct CatalogSignature: Equatable, Codable, Sendable {
    public let algorithm: String
    public let status: String
    public let keyID: String
    public let value: String

    enum CodingKeys: String, CodingKey {
        case algorithm
        case status
        case keyID = "key_id"
        case value
    }

    public init(algorithm: String = "ed25519", status: String, keyID: String, value: String) {
        self.algorithm = algorithm
        self.status = status
        self.keyID = keyID
        self.value = value
    }
}

public struct CatalogDocument: Equatable, Codable, Sendable {
    public let schemaVersion: Int
    public let catalogVersion: String?
    public let keychainService: String?
    public let signature: CatalogSignature?
    public let providers: [ProviderSpec]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case catalogVersion = "catalog_version"
        case keychainService = "keychain_service"
        case signature
        case providers
    }

    public init(
        schemaVersion: Int = 1,
        catalogVersion: String? = "0.1.0",
        keychainService: String? = FerroWebConnectorsInfo.keychainService,
        signature: CatalogSignature? = nil,
        providers: [ProviderSpec]
    ) {
        self.schemaVersion = schemaVersion
        self.catalogVersion = catalogVersion
        self.keychainService = keychainService
        self.signature = signature
        self.providers = providers
    }
}

/// Metadata-only account record (`accounts.json`, `0600`). Never holds tokens or secrets.
public struct AccountRecord: Identifiable, Equatable, Codable, Sendable {
    public var id: String { accountHandleID }
    public let accountHandleID: String
    public let providerID: String
    public let label: String
    public var isDefault: Bool
    public var status: AccountStatus
    public let authSource: String
    public var updatedAt: String

    enum CodingKeys: String, CodingKey {
        case accountHandleID = "account_handle_id"
        case providerID = "provider_id"
        case label
        case isDefault = "is_default"
        case status
        case authSource = "auth_source"
        case updatedAt = "updated_at"
    }

    public init(
        accountHandleID: String,
        providerID: String,
        label: String,
        isDefault: Bool,
        status: AccountStatus,
        authSource: String,
        updatedAt: String
    ) {
        self.accountHandleID = accountHandleID
        self.providerID = providerID
        self.label = label
        self.isDefault = isDefault
        self.status = status
        self.authSource = authSource
        self.updatedAt = updatedAt
    }
}

public struct GrantRecord: Equatable, Codable, Sendable {
    public let appID: String
    public let accountHandleID: String
    public let providerID: String
    public let scopes: [String]
    public let grantedAt: String

    enum CodingKeys: String, CodingKey {
        case appID = "app_id"
        case accountHandleID = "account_handle_id"
        case providerID = "provider_id"
        case scopes
        case grantedAt = "granted_at"
    }

    public init(appID: String, accountHandleID: String, providerID: String, scopes: [String], grantedAt: String) {
        self.appID = appID
        self.accountHandleID = accountHandleID
        self.providerID = providerID
        self.scopes = scopes
        self.grantedAt = grantedAt
    }
}

public struct ConnectorEvent: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let kind: String
    public let providerID: String
    public let accountHandleID: String
    public let detail: String
    public let timestamp: String

    enum CodingKeys: String, CodingKey {
        case id
        case kind
        case providerID = "provider_id"
        case accountHandleID = "account_handle_id"
        case detail
        case timestamp
    }

    public init(id: String, kind: String, providerID: String, accountHandleID: String, detail: String, timestamp: String) {
        self.id = id
        self.kind = kind
        self.providerID = providerID
        self.accountHandleID = accountHandleID
        self.detail = detail
        self.timestamp = timestamp
    }
}

public struct DeadLetterEntry: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let accountHandleID: String
    public let reason: String
    public let timestamp: String

    public init(id: String, accountHandleID: String, reason: String, timestamp: String) {
        self.id = id
        self.accountHandleID = accountHandleID
        self.reason = reason
        self.timestamp = timestamp
    }
}

public enum ConnectorKitError: Error, LocalizedError, Equatable, Sendable {
    case invalidAccountHandle(String)
    case secretRejectedFromMetadata(String)
    case catalogVerificationFailed(String)
    case circuitOpen(String)
    case refreshFailed(String)
    case lockFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidAccountHandle(let msg): return msg
        case .secretRejectedFromMetadata(let msg): return msg
        case .catalogVerificationFailed(let msg): return msg
        case .circuitOpen(let msg): return msg
        case .refreshFailed(let msg): return msg
        case .lockFailed(let msg): return msg
        }
    }
}
