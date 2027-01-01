import Darwin
import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsOAuth

final class ConnectorSignInCoordinatorTests: XCTestCase {
    private final class ProgressLog: @unchecked Sendable {
        private let lock = NSLock()
        private var steps: [SignInProgress] = []
        func add(_ step: SignInProgress) { lock.withLock { steps.append(step) } }
        var all: [SignInProgress] { lock.withLock { steps } }
    }

    private func harness(
        _ behavior: FakeBrowser.Behavior = .approve,
        server: FakeAuthorizationServer = FakeAuthorizationServer(),
        providers: [ProviderSpec] = [SignInHarness.mcpProvider()],
        apps: any OAuthAppDirectory = NoOAuthApps(),
        timeoutSeconds: TimeInterval = 5
    ) -> SignInHarness {
        let made = SignInHarness(server: server, behavior: behavior, providers: providers, apps: apps, timeoutSeconds: timeoutSeconds)
        addTeardownBlock { made.cleanUp() }
        return made
    }

    private func failure(_ harness: SignInHarness, providerID: String = "mobbin") async -> SignInFailure? {
        do {
            _ = try await harness.coordinator.signIn(providerID: providerID)
            return nil
        } catch {
            return error as? SignInFailure
        }
    }

    private func redirectPort(_ harness: SignInHarness) throws -> UInt16 {
        let url = try XCTUnwrap(harness.browser.openedURLs.last)
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems
        let redirect = try XCTUnwrap(items?.first { $0.name == "redirect_uri" }?.value)
        return UInt16(try XCTUnwrap(URL(string: redirect)?.port))
    }

    private func isListening(_ port: UInt16) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        defer { Darwin.close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        } == 0
    }

    func testOneClickSignInToAnMCPService() async throws {
        let h = harness()
        let log = ProgressLog()
        let account = try await h.coordinator.signIn(providerID: "mobbin", label: "default") { log.add($0) }

        XCTAssertEqual(account.providerID, "mobbin")
        XCTAssertEqual(account.status, .connected)
        XCTAssertEqual(h.metadata.loadAccounts(), [account])
        let grant = try XCTUnwrap(try h.grants.loadGrant(for: AccountHandleID(value: account.accountHandleID)))
        XCTAssertEqual(grant.issuer, FakeAuthorizationServer.issuer)
        XCTAssertNotNil(grant.refreshToken)
        XCTAssertNotNil(grant.expiresAt)
        XCTAssertEqual(grant.revocationEndpoint?.absoluteString, "https://auth.example.com/revoke")

        let opened = try XCTUnwrap(h.browser.openedURLs.first)
        XCTAssertEqual(log.all, [.discovering, .registering, .waitingForBrowser(opened), .exchangingCode, .connected])
    }

    func testTheMCPResourceIsTheServerAddress() async throws {
        let h = harness()
        _ = try await h.coordinator.signIn(providerID: "mobbin")
        let exchange = try XCTUnwrap(h.server.requests(to: "/token").first)
        XCTAssertEqual(exchange.formFields["resource"], "https://mcp.example.com/mcp")
        XCTAssertTrue(try XCTUnwrap(h.browser.openedURLs.first).absoluteString.contains("resource=https://mcp.example.com/mcp"))
    }

    func testPublicClientUsesTheRegisteredAppAndSendsNoResource() async throws {
        let h = harness(
            providers: [SignInHarness.registeredAppProvider(id: "dropbox", brokered: false)],
            apps: FixedOAuthApps(apps: ["dropbox": OAuthApp(clientID: "public-id")])
        )
        let account = try await h.coordinator.signIn(providerID: "dropbox")
        let items = URLComponents(url: try XCTUnwrap(h.browser.openedURLs.first), resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(items.first { $0.name == "client_id" }?.value, "public-id")
        XCTAssertEqual(items.first { $0.name == "access_type" }?.value, "offline")
        XCTAssertEqual(items.filter { $0.name == "state" }.count, 1, "the catalog cannot replace protocol fields")
        XCTAssertNil(items.first { $0.name == "resource" })
        XCTAssertEqual(account.authSource, "public_client")
    }

    func testBrokeredClientExchangesTheCodeOnlyThroughTheBroker() async throws {
        let h = harness(
            providers: [SignInHarness.registeredAppProvider(id: "figma", brokered: true)],
            apps: FixedOAuthApps(apps: ["figma": OAuthApp(clientID: "id", brokerURL: FakeAuthorizationServer.brokerURL)])
        )
        _ = try await h.coordinator.signIn(providerID: "figma")
        XCTAssertEqual(h.server.requests.map { $0.url?.absoluteString }, ["https://broker.example.com/v1/token/figma"])
    }

    func testBrokerProblemsAreNamed() async throws {
        let provider = SignInHarness.registeredAppProvider(id: "figma", brokered: true)
        let down = harness(
            providers: [provider],
            apps: FixedOAuthApps(apps: ["figma": OAuthApp(clientID: "id", brokerURL: FakeAuthorizationServer.brokerURL)])
        )
        down.server.update { $0.brokerStatus = 503 }
        let whenDown = await failure(down, providerID: "figma")
        XCTAssertEqual(whenDown, .brokerUnavailable)

        let missing = harness(providers: [provider], apps: FixedOAuthApps(apps: ["figma": OAuthApp(clientID: "id")]))
        let whenMissing = await failure(missing, providerID: "figma")
        XCTAssertEqual(whenMissing, .setupUnavailable)
        XCTAssertTrue(missing.browser.openedURLs.isEmpty)
    }

    func testAProjectEntryCannotUseTheSharedApp() async throws {
        let h = harness(
            providers: [SignInHarness.registeredAppProvider(id: "dropbox", brokered: false, layer: .projectOverride)],
            apps: FixedOAuthApps(apps: ["dropbox": OAuthApp(clientID: "public-id")])
        )
        let got = await failure(h, providerID: "dropbox")
        XCTAssertEqual(got, .registrationRefused)
        XCTAssertTrue(h.browser.openedURLs.isEmpty)
    }

    func testUntrustedRepliesAreRejected() async throws {
        let cases: [(FakeBrowser.Behavior, SignInFailure)] = [
            (.tamperWithState, .stateMismatch),
            (.answerFromAnotherIssuer, .issuerMismatch),
            (.omitIssuer, .issuerMismatch),
            (.deny, .denied("access_denied")),
        ]
        for (behavior, expected) in cases {
            let h = harness(behavior)
            let got = await failure(h)
            XCTAssertEqual(got, expected)
            XCTAssertTrue(h.server.requests(to: "/token").isEmpty)
            XCTAssertTrue(h.metadata.loadAccounts().isEmpty)
        }
    }

    func testABrowserThatDoesNotOpenClosesTheLoopback() async throws {
        let h = harness(.failToOpen)
        let got = await failure(h)
        XCTAssertEqual(got, .browserDidNotOpen)
        XCTAssertFalse(isListening(try redirectPort(h)))
    }

    func testTimeoutClosesTheLoopback() async throws {
        let h = harness(.neverReturn, timeoutSeconds: 0.3)
        let got = await failure(h)
        XCTAssertEqual(got, .timedOut)
        XCTAssertFalse(isListening(try redirectPort(h)))
    }

    func testCancelEndsTheSignInPromptly() async throws {
        let h = harness(.neverReturn, timeoutSeconds: 30)
        let started = expectation(description: "browser opened")
        let task = Task {
            try await h.coordinator.signIn(providerID: "mobbin") { step in
                if case .waitingForBrowser = step { started.fulfill() }
            }
        }
        await fulfillment(of: [started], timeout: 5)
        let begin = Date()
        await h.coordinator.cancel()
        do {
            _ = try await task.value
            XCTFail("Expected cancellation")
        } catch {
            XCTAssertEqual(error as? SignInFailure, .cancelled)
        }
        XCTAssertLessThan(Date().timeIntervalSince(begin), 2)
        XCTAssertFalse(isListening(try redirectPort(h)))
        XCTAssertTrue(h.metadata.loadAccounts().isEmpty)
    }

    func testBrowserProbesDoNotUseUpTheSignIn() async throws {
        let h = harness(.probeThenApprove)
        let got = await failure(h)
        XCTAssertNil(got)
    }

    func testReconnectingKeepsOneAccount() async throws {
        let h = harness()
        let first = try await h.coordinator.signIn(providerID: "mobbin")
        try h.metadata.updateStatus(handleID: first.accountHandleID, status: .needsReauth)
        let second = try await h.coordinator.signIn(providerID: "mobbin")

        XCTAssertEqual(first.accountHandleID, second.accountHandleID)
        XCTAssertEqual(h.metadata.loadAccounts().map(\.status), [.connected])
        let grant = try XCTUnwrap(try h.grants.loadGrant(for: AccountHandleID(value: second.accountHandleID)))
        XCTAssertNotEqual(grant.accessToken.exposeUTF8(), "access-1")

        let other = try await h.coordinator.signIn(providerID: "mobbin", label: "work")
        XCTAssertNotEqual(other.accountHandleID, first.accountHandleID)
        XCTAssertEqual(h.metadata.loadAccounts().count, 2)
    }

    func testPolicyAndUnsupportedMethodsNeverOpenABrowser() async throws {
        let h = harness(providers: [
            SignInHarness.mcpProvider(blocked: true),
            ProviderSpec(id: "s3", displayName: "S3", signIn: .accessKey(AccessKeySignIn(fields: []))),
            ProviderSpec(id: "old", displayName: "Old"),
        ])
        let blocked = await failure(h)
        XCTAssertEqual(blocked, .policyDenied)
        for id in ["s3", "old", "missing"] {
            let got = await failure(h, providerID: id)
            XCTAssertEqual(got, .notOffered, id)
        }
        XCTAssertTrue(h.browser.openedURLs.isEmpty)
    }

    func testNetworkAndRegistrationProblemsAreNamed() async throws {
        let offline = harness()
        offline.server.update { $0.isOffline = true }
        let whenOffline = await failure(offline)
        XCTAssertEqual(whenOffline, .discoveryFailed)

        let refusing = harness()
        refusing.server.update { $0.registrationStatus = 403 }
        let whenRefused = await failure(refusing)
        XCTAssertEqual(whenRefused, .registrationRefused)
    }

    func testAnAccountIsNotListedWhenItsGrantCannotBeSaved() async throws {
        struct RefusingVault: GrantVault {
            func storeGrant(_ grant: StoredGrant, for account: AccountHandleID) throws { throw GrantVaultError.storeFailed }
            func loadGrant(for account: AccountHandleID) throws -> StoredGrant? { nil }
            func deleteGrant(for account: AccountHandleID) {}
        }
        let server = FakeAuthorizationServer()
        let h = harness(server: server)
        let coordinator = ConnectorSignInCoordinator(environment: SignInEnvironment(
            providers: FixedProviderDirectory([SignInHarness.mcpProvider()]), metadata: h.metadata, grants: RefusingVault(),
            registrations: KeychainClientRegistrationStore(secrets: InMemorySecretVault()),
            transport: server, browser: FakeBrowser(server: server)
        ))
        do {
            _ = try await coordinator.signIn(providerID: "mobbin")
            XCTFail("Expected a failure")
        } catch {
            XCTAssertEqual(error as? SignInFailure, .couldNotSave)
        }
        XCTAssertTrue(h.metadata.loadAccounts().isEmpty)
    }

    func testFixedPortsNeverFallBackToAnotherPort() throws {
        let blocker = LoopbackCallbackServer()
        let busy = try blocker.start()
        defer { blocker.stop() }
        let receiver = LoopbackCallbackServer()
        XCTAssertThrowsError(try receiver.open(ports: [busy], allowAnyPort: false))
        let fallback = try receiver.open(ports: [busy], allowAnyPort: true)
        receiver.close()
        XCTAssertFalse(fallback.contains(":\(busy)/"))
    }

    func testRemovingAnAccountNeverReusesALiveHandle() throws {
        let h = harness()
        let a = try h.metadata.addAccount(providerID: "x", label: "default", authSource: "t")
        let b = try h.metadata.addAccount(providerID: "x", label: "default", authSource: "t")
        try h.metadata.removeAccount(handleID: a.accountHandleID)
        let c = try h.metadata.addAccount(providerID: "x", label: "default", authSource: "t")
        XCTAssertNotEqual(b.accountHandleID, c.accountHandleID)
    }
}
