import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// How many seconds the client waits for each kind of answer.
public struct AgentPatience: Sendable {
    public let hello: TimeInterval
    public let command: TimeInterval
    /// Long, because a person is signing in.
    public let connect: TimeInterval

    public init(hello: TimeInterval = 3, command: TimeInterval = 30, connect: TimeInterval = 330) {
        self.hello = hello
        self.command = command
        self.connect = connect
    }
}

/// Uses the sign-ins that the connector agent holds.
///
/// Each call first asks the agent whether it is there. So `.agentUnavailable` always means that nothing was started.
public struct ConnectorAgentClient: ConnectorAccess {
    private let channel: any AgentChannel
    private let patience: AgentPatience

    public init(channel: any AgentChannel = XPCAgentChannel(), patience: AgentPatience = AgentPatience()) {
        self.channel = channel
        self.patience = patience
    }

    public func connect(provider: String) async throws -> AccountRecord {
        guard case .account(let account) = try await ask(.connect(providerID: provider), seconds: patience.connect) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        return account
    }

    public func disconnect(account: AccountHandleID) async throws -> DisconnectOutcome {
        guard case .disconnected(let outcome) = try await ask(.disconnect(account: account), seconds: patience.command) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        return outcome
    }

    public func list() async throws -> [AccountRecord] {
        guard case .accounts(let accounts) = try await ask(.list, seconds: patience.command) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        return accounts
    }

    public func lease(provider: String, scopes: [String], app: String) async throws -> AccessTokenLease {
        let request = LeaseRequest(providerID: provider, scopes: scopes, appID: app)
        guard case .lease(let lease) = try await ask(.lease(request), seconds: patience.command) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        return lease
    }

    private func ask(_ command: AgentCommand, seconds: TimeInterval) async throws -> AgentAnswer {
        guard case .ready = try await exchange(.hello, seconds: patience.hello, silence: .agentUnavailable) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        return try await exchange(command, seconds: seconds, silence: .agentStoppedResponding)
    }

    private func exchange(
        _ command: AgentCommand, seconds: TimeInterval, silence: ConnectorAccessFailure
    ) async throws -> AgentAnswer {
        let message = try AgentMessageCoder.encode(AgentRequest(command: command))
        let data: Data
        do {
            data = try await firstAnswer(to: message, within: seconds, silence: silence)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw silence
        }
        guard let version = try? AgentMessageCoder.decode(VersionOnly.self, from: data) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        guard version.contract_version == ConnectorAgentContract.version else {
            throw ConnectorAccessFailure.unsupportedAgentVersion
        }
        guard let reply = try? AgentMessageCoder.decode(AgentReply.self, from: data) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        if case .failure(let failure) = reply.answer { throw failure }
        return reply.answer
    }

    /// Returns on time even when the channel ignores cancellation.
    private func firstAnswer(to message: Data, within seconds: TimeInterval, silence: ConnectorAccessFailure) async throws -> Data {
        let result = FirstResult<Data>()
        let sending = Task { [channel] in
            do {
                result.finish(.success(try await channel.send(message)))
            } catch {
                result.finish(.failure(error))
            }
        }
        let deadline = Task {
            try await Task.sleep(for: .seconds(seconds))
            result.finish(.failure(silence))
        }
        defer {
            sending.cancel()
            deadline.cancel()
        }
        return try await withTaskCancellationHandler {
            try await result.value()
        } onCancel: {
            result.finish(.failure(CancellationError()))
        }
    }

    private struct VersionOnly: Decodable {
        let contract_version: Int
    }
}
