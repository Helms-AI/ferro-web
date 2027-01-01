import Foundation

/// Carries one message to the agent and returns its answer.
public protocol AgentChannel: Sendable {
    func send(_ message: Data) async throws -> Data
}

/// Reaches the agent over XPC. `launchd` starts the agent when the first message arrives.
public struct XPCAgentChannel: AgentChannel {
    private let makeConnection: @Sendable () -> NSXPCConnection

    /// Pass a `codeSigningRequirement` in release builds, so that only the real agent can answer.
    public init(
        machServiceName: String = ConnectorAgentContract.machServiceName, codeSigningRequirement: String? = nil
    ) {
        makeConnection = {
            let connection = NSXPCConnection(machServiceName: machServiceName)
            if let codeSigningRequirement { connection.setCodeSigningRequirement(codeSigningRequirement) }
            return connection
        }
    }

    public init(endpoint: NSXPCListenerEndpoint) {
        let endpoint = UncheckedEndpoint(value: endpoint)
        makeConnection = { NSXPCConnection(listenerEndpoint: endpoint.value) }
    }

    public func send(_ message: Data) async throws -> Data {
        let call = XPCCall(connection: makeConnection())
        return try await withTaskCancellationHandler {
            try await call.run(message)
        } onCancel: {
            call.finish(.failure(CancellationError()))
        }
    }

    /// An endpoint is an immutable token, but Foundation does not mark it as safe to share.
    private struct UncheckedEndpoint: @unchecked Sendable {
        let value: NSXPCListenerEndpoint
    }
}

/// One request on its own connection. The reply, an error and a closed connection race, and the first one counts.
private final class XPCCall: @unchecked Sendable {
    private let connection: NSXPCConnection
    private let result = FirstResult<Data>()

    init(connection: NSXPCConnection) {
        self.connection = connection
        connection.remoteObjectInterface = NSXPCInterface(with: ConnectorAgentProtocol.self)
    }

    func run(_ message: Data) async throws -> Data {
        connection.invalidationHandler = { [result] in result.finish(.failure(ConnectorAccessFailure.agentUnavailable)) }
        connection.interruptionHandler = { [result] in result.finish(.failure(ConnectorAccessFailure.agentUnavailable)) }
        connection.resume()
        let proxy = connection.remoteObjectProxyWithErrorHandler { [result] _ in
            result.finish(.failure(ConnectorAccessFailure.agentUnavailable))
        }
        if let agent = proxy as? any ConnectorAgentProtocol {
            agent.handle(message) { [result] in result.finish(.success($0)) }
        } else {
            result.finish(.failure(ConnectorAccessFailure.agentUnavailable))
        }
        defer { connection.invalidate() }
        return try await result.value()
    }

    func finish(_ outcome: Result<Data, any Error>) {
        result.finish(outcome)
    }
}

/// Keeps the first result it is given and ignores the rest.
final class FirstResult<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var outcome: Result<Value, any Error>?
    private var waiter: CheckedContinuation<Value, any Error>?

    func finish(_ result: Result<Value, any Error>) {
        let waiting: CheckedContinuation<Value, any Error>? = lock.withLock {
            guard outcome == nil else { return nil }
            outcome = result
            defer { waiter = nil }
            return waiter
        }
        waiting?.resume(with: result)
    }

    /// Call once.
    func value() async throws -> Value {
        try await withCheckedThrowingContinuation { continuation in
            let ready: Result<Value, any Error>? = lock.withLock {
                if outcome == nil { waiter = continuation }
                return outcome
            }
            if let ready { continuation.resume(with: ready) }
        }
    }
}
