import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsAgent

/// A stand-in agent with one connected Mobbin account and one approved app.
private final class FakeAgent: NSObject, ConnectorAgentProtocol, NSXPCListenerDelegate, @unchecked Sendable {
    let account = AccountRecord(
        accountHandleID: "acct_mobbin_default_1", providerID: "mobbin", label: "agent", isDefault: true,
        status: .connected, authSource: "mcp_authorization", updatedAt: "2026-12-31T00:00:00Z"
    )
    var version = ConnectorAgentContract.version
    var ignores: Set<String> = []

    func answer(_ command: AgentCommand) -> AgentAnswer {
        switch command {
        case .hello: return .ready
        case .list: return .accounts([account])
        case .connect(let provider):
            return provider == "mobbin" ? .account(account) : .failure(ConnectorAccessFailure(SignInFailure.notOffered))
        case .disconnect: return .disconnected(.revoked)
        case .lease(let request):
            guard let handle = try? AccountHandleID(value: account.accountHandleID) else { return .failure(.malformedMessage) }
            let grant = AppGrant(appID: "approved", providerID: "mobbin", account: handle, scopes: ["openid"], approvedAt: Date())
            do {
                try AppGrant.requireApproval(for: request, account: handle, in: [grant])
            } catch {
                return .failure(.approvalRequired)
            }
            return .lease(AccessTokenLease(
                providerID: "mobbin", account: handle, accessToken: ZeroizingBuffer(utf8String: "agent-token"),
                scopes: request.scopes, tokenExpiresAt: nil, maximumLifetime: 60, now: Date()
            ))
        }
    }

    func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
        guard let message = try? AgentMessageCoder.decode(AgentRequest.self, from: request),
              !ignores.contains(message.command.name),
              let data = try? AgentMessageCoder.encode(AgentReply(contractVersion: version, answer: answer(message.command))) else { return }
        reply(data)
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: ConnectorAgentProtocol.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }
}

private struct DirectChannel: AgentChannel {
    let agent: FakeAgent
    func send(_ message: Data) async throws -> Data {
        await withCheckedContinuation { continuation in
            agent.handle(message) { continuation.resume(returning: $0) }
        }
    }
}

/// Never answers and ignores cancellation, like a stuck process.
private struct SilentChannel: AgentChannel {
    func send(_ message: Data) async throws -> Data {
        // Suspends for good. A loop around `Task.sleep` would spin once cancelled and take a thread from other tests.
        await withUnsafeContinuation { (_: UnsafeContinuation<Data, Never>) in }
    }
}

private final class CallCounter: ConnectorAccess, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var calls: Int { lock.withLock { count } }
    private func used() -> ConnectorAccessFailure { lock.withLock { count += 1 }; return .access(.notConnected) }
    func connect(provider: String) async throws -> AccountRecord { throw used() }
    func disconnect(account: AccountHandleID) async throws -> DisconnectOutcome { throw used() }
    func list() async throws -> [AccountRecord] { throw used() }
    func lease(provider: String, scopes: [String], app: String) async throws -> AccessTokenLease { throw used() }
}

final class ConnectorAgentClientTests: XCTestCase {
    private func client(_ channel: any AgentChannel) -> ConnectorAgentClient {
        ConnectorAgentClient(channel: channel, patience: AgentPatience(hello: 0.3, command: 0.3, connect: 0.3))
    }

    private func failure(_ body: () async throws -> Void) async -> ConnectorAccessFailure? {
        do { try await body(); return nil } catch { return error as? ConnectorAccessFailure }
    }

    func testEveryCallOverRealXPC() async throws {
        let agent = FakeAgent()
        let listener = NSXPCListener.anonymous()
        listener.delegate = agent
        listener.resume()
        defer { listener.invalidate() }
        let client = ConnectorAgentClient(channel: XPCAgentChannel(endpoint: listener.endpoint))

        let connected = try await client.connect(provider: "mobbin")
        XCTAssertEqual(connected, agent.account)
        let listed = try await client.list()
        XCTAssertEqual(listed, [agent.account])
        let lease = try await client.lease(provider: "mobbin", scopes: ["openid"], app: "approved")
        XCTAssertEqual(lease.accessToken.exposeUTF8(), "agent-token")
        let outcome = try await client.disconnect(account: AccountHandleID(value: agent.account.accountHandleID))
        XCTAssertEqual(outcome, .revoked)
    }

    func testAnAppWithoutApprovalIsToldSo() async throws {
        let client = client(DirectChannel(agent: FakeAgent()))
        let got = await failure { _ = try await client.lease(provider: "mobbin", scopes: ["openid"], app: "stranger") }
        XCTAssertEqual(got, .approvalRequired)
    }

    func testASignInFailureKeepsItsCodeAndMessage() async throws {
        let client = client(DirectChannel(agent: FakeAgent()))
        let got = await failure { _ = try await client.connect(provider: "s3") }
        XCTAssertEqual(got, .signIn(code: "not_offered", message: SignInFailure.notOffered.localizedDescription))
    }

    func testAMissingAgentIsNamedAndDoesNotHang() async throws {
        let begin = Date()
        let missing = ConnectorAgentClient(channel: XPCAgentChannel(machServiceName: "ai.ferro.test.\(UUID().uuidString)"))
        let whenMissing = await failure { _ = try await missing.list() }
        XCTAssertEqual(whenMissing, .agentUnavailable)
        let whenSilent = await failure { _ = try await self.client(SilentChannel()).list() }
        XCTAssertEqual(whenSilent, .agentUnavailable)
        XCTAssertLessThan(Date().timeIntervalSince(begin), 5)
    }

    func testAnAgentThatStopsMidwayIsNotCalledMissing() async throws {
        let agent = FakeAgent()
        agent.ignores = ["connect"]
        let counter = CallCounter()
        let access = FallbackConnectorAccess(preferred: client(DirectChannel(agent: agent)), fallback: counter)
        let got = await failure { _ = try await access.connect(provider: "mobbin") }
        XCTAssertEqual(got, .agentStoppedResponding)
        XCTAssertEqual(counter.calls, 0, "the agent may still finish, so the app must not start a second sign-in")
    }

    func testAnotherContractVersionIsRefused() async throws {
        let agent = FakeAgent()
        agent.version = 2
        let got = await failure { _ = try await self.client(DirectChannel(agent: agent)).list() }
        XCTAssertEqual(got, .unsupportedAgentVersion)
    }

    func testWithoutAnAgentTheAppSignsInByItself() async throws {
        let h = SignInHarness()
        defer { h.cleanUp() }
        let access = FallbackConnectorAccess(
            preferred: client(SilentChannel()), fallback: InProcessConnectorAccess(coordinator: h.coordinator)
        )
        let account = try await access.connect(provider: "mobbin")
        let listed = try await access.list()
        XCTAssertEqual(listed, [account])
        let lease = try await access.lease(provider: "mobbin", scopes: ["openid"], app: "me")
        XCTAssertEqual(lease.account.value, account.accountHandleID)
        let handle = try AccountHandleID(value: account.accountHandleID)
        let outcome = try await access.disconnect(account: handle)
        XCTAssertEqual(outcome, .revoked)
        let got = await failure { _ = try await access.lease(provider: "mobbin", scopes: [], app: "me") }
        XCTAssertEqual(got, .access(.notConnected))
        let refused = await failure { _ = try await access.connect(provider: "missing") }
        XCTAssertEqual(refused, ConnectorAccessFailure(SignInFailure.notOffered))
    }

    func testWithAnAgentTheAppDoesNotUseItsOwnSignIn() async throws {
        let counter = CallCounter()
        let access = FallbackConnectorAccess(preferred: client(DirectChannel(agent: FakeAgent())), fallback: counter)
        let listed = try await access.list()
        XCTAssertEqual(listed.map(\.label), ["agent"])
        XCTAssertEqual(counter.calls, 0)
    }
}
