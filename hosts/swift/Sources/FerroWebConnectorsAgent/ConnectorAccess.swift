import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// What an app can do with connected services, whether an agent or the app itself holds the sign-ins.
/// Every call throws a `ConnectorAccessFailure`.
public protocol ConnectorAccess: Sendable {
    func connect(provider: String) async throws -> AccountRecord
    func disconnect(account: AccountHandleID) async throws -> DisconnectOutcome
    /// Account state only, never tokens.
    func list() async throws -> [AccountRecord]
    /// Uses the default account of the service.
    func lease(provider: String, scopes: [String], app: String) async throws -> AccessTokenLease
}

public enum ConnectorAccessFailure: Error, LocalizedError, Equatable, Sendable {
    /// No agent answered. Nothing was started, so another way may be tried.
    case agentUnavailable
    /// The agent took the request and then went silent. The request may still have taken effect.
    case agentStoppedResponding
    case unsupportedAgentVersion
    case approvalRequired
    case malformedMessage
    case access(AccessTokenFailure)
    /// Carries the code and message of a `SignInFailure`.
    case signIn(code: String, message: String)

    public init(_ failure: SignInFailure) {
        self = .signIn(code: failure.code, message: failure.localizedDescription)
    }

    public var code: String {
        switch self {
        case .agentUnavailable: return "agent_unavailable"
        case .agentStoppedResponding: return "agent_stopped_responding"
        case .unsupportedAgentVersion: return "unsupported_agent_version"
        case .approvalRequired: return "approval_required"
        case .malformedMessage: return "malformed_message"
        case .access(let failure): return failure.rawValue
        case .signIn(let code, _): return code
        }
    }

    public var errorDescription: String? {
        switch self {
        case .agentUnavailable: return "The connector service isn't running."
        case .agentStoppedResponding: return "The connector service stopped responding. Try again."
        case .unsupportedAgentVersion: return "The connector service and this app need the same version. Update both."
        case .approvalRequired: return "Approve this app before it can use the account."
        case .malformedMessage: return "The connector service sent a reply that could not be read."
        case .access(let failure): return failure.errorDescription
        case .signIn(_, let message): return message
        }
    }
}

extension ConnectorAccessFailure: Codable {
    private enum CodingKeys: String, CodingKey {
        case code, message
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let code = try c.decode(String.self, forKey: .code)
        let own: [ConnectorAccessFailure] = [
            .agentUnavailable, .agentStoppedResponding, .unsupportedAgentVersion, .approvalRequired, .malformedMessage,
        ]
        if let match = own.first(where: { $0.code == code }) {
            self = match
        } else if let failure = AccessTokenFailure(rawValue: code) {
            self = .access(failure)
        } else {
            self = .signIn(code: code, message: try c.decode(String.self, forKey: .message))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(code, forKey: .code)
        try c.encode(localizedDescription, forKey: .message)
    }
}

/// Runs the sign-in engine inside the app. The app holds the sign-ins itself, so no approval is involved.
public struct InProcessConnectorAccess: ConnectorAccess {
    private let coordinator: ConnectorSignInCoordinator

    public init(coordinator: ConnectorSignInCoordinator) {
        self.coordinator = coordinator
    }

    public func connect(provider: String) async throws -> AccountRecord {
        do {
            return try await coordinator.signIn(providerID: provider)
        } catch let failure as SignInFailure {
            throw ConnectorAccessFailure(failure)
        }
    }

    public func disconnect(account: AccountHandleID) async throws -> DisconnectOutcome {
        await coordinator.disconnect(account)
    }

    public func list() async throws -> [AccountRecord] {
        await coordinator.accounts()
    }

    public func lease(provider: String, scopes: [String], app: String) async throws -> AccessTokenLease {
        let accounts = await coordinator.accounts().filter { $0.providerID == provider }
        guard let account = accounts.first(where: \.isDefault) ?? accounts.first,
              let handle = try? AccountHandleID(value: account.accountHandleID) else {
            throw ConnectorAccessFailure.access(.notConnected)
        }
        do {
            return try await coordinator.lease(for: handle, scopes: scopes)
        } catch let failure as AccessTokenFailure {
            throw ConnectorAccessFailure.access(failure)
        }
    }
}

/// Uses the agent, and the app's own engine only when no agent answers.
public struct FallbackConnectorAccess: ConnectorAccess {
    private let preferred: any ConnectorAccess
    private let fallback: any ConnectorAccess

    public init(preferred: any ConnectorAccess, fallback: any ConnectorAccess) {
        self.preferred = preferred
        self.fallback = fallback
    }

    public func connect(provider: String) async throws -> AccountRecord {
        try await choose { try await $0.connect(provider: provider) }
    }

    public func disconnect(account: AccountHandleID) async throws -> DisconnectOutcome {
        try await choose { try await $0.disconnect(account: account) }
    }

    public func list() async throws -> [AccountRecord] {
        try await choose { try await $0.list() }
    }

    public func lease(provider: String, scopes: [String], app: String) async throws -> AccessTokenLease {
        try await choose { try await $0.lease(provider: provider, scopes: scopes, app: app) }
    }

    private func choose<Value: Sendable>(_ call: @Sendable (any ConnectorAccess) async throws -> Value) async throws -> Value {
        do {
            return try await call(preferred)
        } catch ConnectorAccessFailure.agentUnavailable {
            return try await call(fallback)
        }
    }
}
