import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsOAuth

final class AccessAndDisconnectTests: XCTestCase {
    /// A clock the test moves by hand.
    private final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var offset: TimeInterval = 0
        func advance(_ seconds: TimeInterval) { lock.withLock { offset += seconds } }
        func now() -> Date { Date(timeIntervalSince1970: 1_800_000_000 + lock.withLock { offset }) }
    }

    private func connected(
        clock: Clock = Clock(), server: FakeAuthorizationServer = FakeAuthorizationServer()
    ) async throws -> (SignInHarness, AccountHandleID) {
        let harness = SignInHarness(server: server, now: { clock.now() })
        addTeardownBlock { harness.cleanUp() }
        let account = try await harness.coordinator.signIn(providerID: "mobbin")
        return (harness, try AccountHandleID(value: account.accountHandleID))
    }

    private func failure(_ body: () async throws -> ZeroizingBuffer) async -> AccessTokenFailure? {
        do { _ = try await body(); return nil } catch { return error as? AccessTokenFailure }
    }

    private func status(_ harness: SignInHarness) -> AccountStatus? { harness.metadata.loadAccounts().first?.status }

    func testAFreshTokenIsReturnedWithoutTheNetwork() async throws {
        let (h, handle) = try await connected()
        let before = h.server.requests.count
        let token = try await h.coordinator.accessToken(for: handle)
        XCTAssertEqual(token.exposeUTF8(), try h.grants.loadGrant(for: handle)?.accessToken.exposeUTF8())
        XCTAssertEqual(h.server.requests.count, before)
    }

    func testFiveCallersCauseOneRefreshAndTheNewRefreshTokenIsKept() async throws {
        let clock = Clock()
        let (h, handle) = try await connected(clock: clock)
        let old = try h.grants.loadGrant(for: handle)?.refreshToken?.exposeUTF8()
        h.server.update { $0.refreshDelay = .milliseconds(50) }
        clock.advance(3600 - 59)

        let tokens = try await withThrowingTaskGroup(of: String?.self) { group in
            for _ in 0..<5 { group.addTask { try await h.coordinator.accessToken(for: handle).exposeUTF8() } }
            return try await group.reduce(into: [String?]()) { $0.append($1) }
        }
        XCTAssertEqual(h.server.refreshCount(), 1)
        XCTAssertEqual(tokens.count, 5)
        XCTAssertEqual(Set(tokens).count, 1)
        let rotated = try h.grants.loadGrant(for: handle)?.refreshToken?.exposeUTF8()
        XCTAssertNotEqual(rotated, old)

        clock.advance(3600)
        _ = try await h.coordinator.accessToken(for: handle)
        XCTAssertEqual(h.server.refreshCount(), 2, "the rotated refresh token must work the next time")
    }

    func testTwoProcessesShareOneRefresh() async throws {
        let clock = Clock()
        let (h, handle) = try await connected(clock: clock)
        let other = SignInHarness(server: h.server, secrets: h.secrets, directory: h.directory, now: { clock.now() })
        h.server.update { $0.refreshDelay = .milliseconds(100) }
        clock.advance(3600)
        async let first = h.coordinator.accessToken(for: handle)
        async let second = other.coordinator.accessToken(for: handle)
        let (a, b) = try await (first, second)
        XCTAssertEqual(a.exposeUTF8(), b.exposeUTF8())
        XCTAssertEqual(h.server.refreshCount(), 1)
    }

    func testARevokedSignInNeedsThePersonAgain() async throws {
        let clock = Clock()
        let (h, handle) = try await connected(clock: clock)
        h.server.revokeEverything()
        clock.advance(3600)
        let first = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertEqual(first, .needsSignIn)
        XCTAssertEqual(status(h), .needsReauth)
        let second = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertEqual(second, .needsSignIn)
        XCTAssertEqual(h.server.refreshCount(), 1, "a dead refresh token is not tried again")

        _ = try await h.coordinator.signIn(providerID: "mobbin")
        clock.advance(3600)
        let recovered = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertNil(recovered, "signing in again must close the breaker")
    }

    func testAnOutageKeepsTheSignIn() async throws {
        let clock = Clock()
        let (h, handle) = try await connected(clock: clock)
        clock.advance(3600)
        h.server.update { $0.isOffline = true }
        let got = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertEqual(got, .temporarilyUnavailable)
        XCTAssertEqual(status(h), .connected)
        h.server.update { $0.isOffline = false }
        let after = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertNil(after)
    }

    func testWithoutARefreshTokenTheAccessTokenIsUsedUntilItExpires() async throws {
        let clock = Clock()
        let server = FakeAuthorizationServer()
        server.update { $0.issuesRefreshToken = false }
        let (h, handle) = try await connected(clock: clock, server: server)
        clock.advance(3600 - 30)
        let nearTheEnd = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertNil(nearTheEnd)
        clock.advance(31)
        let expired = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertEqual(expired, .needsSignIn)
        XCTAssertEqual(status(h), .needsReauth)
    }

    func testARejectedTokenIsReplacedOnlyOnce() async throws {
        let (h, handle) = try await connected()
        let rejected = try await h.coordinator.accessToken(for: handle)
        let renewed = try await h.coordinator.renewedAccessToken(for: handle, replacing: rejected)
        XCTAssertNotEqual(renewed.exposeUTF8(), rejected.exposeUTF8())
        let again = try await h.coordinator.renewedAccessToken(for: handle, replacing: rejected)
        XCTAssertEqual(again.exposeUTF8(), renewed.exposeUTF8(), "another caller already replaced it")
        XCTAssertEqual(h.server.refreshCount(), 1)
    }

    func testALockedKeychainDoesNotEndTheSignIn() async throws {
        let (h, handle) = try await connected()
        let saved = try XCTUnwrap(try h.grants.loadGrant(for: handle))
        h.grants.deleteGrant(for: handle)
        let whileLocked = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertEqual(whileLocked, .needsSignIn)
        try h.grants.storeGrant(saved, for: handle)
        let afterUnlock = await failure { try await h.coordinator.accessToken(for: handle) }
        XCTAssertNil(afterUnlock, "a locked Keychain looks like a missing item, so the account must recover")
    }

    func testAnUnknownAccountIsNotConnected() async throws {
        let (h, _) = try await connected()
        let unknown = try AccountHandleID(value: "acct_mobbin_other_9")
        let got = await failure { try await h.coordinator.accessToken(for: unknown) }
        XCTAssertEqual(got, .notConnected)
    }

    func testDisconnectRevokesAndRemovesEverything() async throws {
        let (h, handle) = try await connected()
        let refresh = try h.grants.loadGrant(for: handle)?.refreshToken?.exposeUTF8()
        let outcome = await h.coordinator.disconnect(handle)
        XCTAssertEqual(outcome, .revoked)
        XCTAssertEqual(h.server.requests(to: "/revoke").first?.formFields["token"], refresh)
        XCTAssertEqual(h.server.requests(to: "/revoke").first?.formFields["token_type_hint"], "refresh_token")
        XCTAssertNil(try h.grants.loadGrant(for: handle))
        XCTAssertTrue(h.metadata.loadAccounts().isEmpty)
    }

    func testDisconnectRemovesEverythingEvenWhenRevokingFails() async throws {
        let breakers: [@Sendable (inout FakeAuthorizationServer.Settings) -> Void] = [
            { $0.revokeStatus = 500 }, { $0.isOffline = true },
        ]
        for breakIt in breakers {
            let (h, handle) = try await connected()
            h.server.update(breakIt)
            let outcome = await h.coordinator.disconnect(handle)
            XCTAssertEqual(outcome, .removedOnThisMacOnly)
            XCTAssertNil(try h.grants.loadGrant(for: handle))
            XCTAssertTrue(h.metadata.loadAccounts().isEmpty)
        }
    }

    func testDisconnectRemovesAnUnreadableItemAndReportsAnUnknownAccount() async throws {
        let (h, handle) = try await connected()
        _ = h.secrets.storeSecret(accountHandle: handle, secret: ZeroizingBuffer(utf8String: "bare"))
        let outcome = await h.coordinator.disconnect(handle)
        XCTAssertEqual(outcome, .removedOnThisMacOnly)
        XCTAssertFalse(h.secrets.hasSecret(accountHandle: handle))
        let again = await h.coordinator.disconnect(handle)
        XCTAssertEqual(again, .wasNotConnected)
    }

    func testARefreshThatFinishesAfterDisconnectSavesNothing() async throws {
        let clock = Clock()
        let (h, handle) = try await connected(clock: clock)
        h.server.update { $0.refreshDelay = .milliseconds(200) }
        clock.advance(3600)
        let refresh = Task { try await h.coordinator.accessToken(for: handle) }
        while h.server.refreshCount() == 0 { try await Task.sleep(for: .milliseconds(5)) }
        _ = await h.coordinator.disconnect(handle)
        let got = await failure { try await refresh.value }
        XCTAssertEqual(got, .notConnected)
        XCTAssertNil(try h.grants.loadGrant(for: handle))
    }

    func testABrokeredAccountIsRevokedThroughTheBroker() async throws {
        let h = SignInHarness(
            providers: [SignInHarness.registeredAppProvider(id: "figma", brokered: true)],
            apps: FixedOAuthApps(apps: ["figma": OAuthApp(clientID: "id", brokerURL: FakeAuthorizationServer.brokerURL)])
        )
        addTeardownBlock { h.cleanUp() }
        let account = try await h.coordinator.signIn(providerID: "figma")
        let outcome = await h.coordinator.disconnect(try AccountHandleID(value: account.accountHandleID))
        XCTAssertEqual(outcome, .revoked)
        XCTAssertEqual(h.server.requests.last?.url?.absoluteString, "https://broker.example.com/v1/revoke/figma")
    }

    func testRemovingTheDefaultAccountPromotesAnother() async throws {
        let (h, handle) = try await connected()
        let work = try await h.coordinator.signIn(providerID: "mobbin", label: "work")
        _ = await h.coordinator.disconnect(handle)
        XCTAssertEqual(h.metadata.loadAccounts().filter(\.isDefault).map(\.accountHandleID), [work.accountHandleID])
    }
}
