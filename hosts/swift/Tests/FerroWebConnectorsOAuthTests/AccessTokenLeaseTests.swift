import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsOAuth

final class AccessTokenLeaseTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let account = try! AccountHandleID(value: "acct_mobbin_default_1")

    private func lease(tokenLifetime: TimeInterval?, maximumLifetime: TimeInterval = 300) -> AccessTokenLease {
        AccessTokenLease(
            providerID: "mobbin", account: account, accessToken: ZeroizingBuffer(utf8String: "at"), scopes: [],
            tokenExpiresAt: tokenLifetime.map { now.addingTimeInterval($0) }, maximumLifetime: maximumLifetime, now: now
        )
    }

    func testALeaseNeverOutlivesTheToken() throws {
        XCTAssertEqual(lease(tokenLifetime: 120).expiresAt, now.addingTimeInterval(120))
        XCTAssertEqual(lease(tokenLifetime: 3600).expiresAt, now.addingTimeInterval(300))
        XCTAssertEqual(lease(tokenLifetime: nil).expiresAt, now.addingTimeInterval(300))
        XCTAssertFalse(lease(tokenLifetime: -5).isValid(at: now))
        XCTAssertTrue(lease(tokenLifetime: 120).isValid(at: now.addingTimeInterval(119)))
        XCTAssertFalse(lease(tokenLifetime: 120).isValid(at: now.addingTimeInterval(120)))
    }

    func testALeaseThatClaimsToOutliveTheTokenIsCutWhenRead() throws {
        let text = #"{"provider_id":"mobbin","account_handle_id":"acct_mobbin_default_1","access_token":"at","scopes":[],"expires_at":2000,"token_expires_at":1000}"#
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        let lease = try decoder.decode(AccessTokenLease.self, from: Data(text.utf8))
        XCTAssertEqual(lease.expiresAt, Date(timeIntervalSince1970: 1000))
    }

    func testDescribingALeaseShowsNoToken() {
        var dumped = ""
        let lease = AccessTokenLease(
            providerID: "mobbin", account: account, accessToken: ZeroizingBuffer(utf8String: "very-secret"), scopes: [],
            tokenExpiresAt: nil, maximumLifetime: 1, now: now
        )
        dump(lease, to: &dumped)
        XCTAssertFalse("\(lease)\(String(reflecting: lease))\(dumped)".contains("very-secret"))
    }

    func testTheCoordinatorLeasesOnlyGrantedScopes() async throws {
        let h = SignInHarness()
        defer { h.cleanUp() }
        let record = try await h.coordinator.signIn(providerID: "mobbin")
        let handle = try AccountHandleID(value: record.accountHandleID)
        let lease = try await h.coordinator.lease(for: handle, scopes: ["openid"], maximumLifetime: 60)
        XCTAssertEqual(lease.providerID, "mobbin")
        XCTAssertEqual(lease.accessToken.exposeUTF8(), try h.grants.loadGrant(for: handle)?.accessToken.exposeUTF8())
        do {
            _ = try await h.coordinator.lease(for: handle, scopes: ["openid", "admin"], maximumLifetime: 60)
            XCTFail("Expected a refusal")
        } catch {
            XCTAssertEqual(error as? AccessTokenFailure, .scopeNotGranted)
        }
    }

    func testScopesSeparatedByCommasAreUnderstood() {
        XCTAssertEqual(StoredGrant.scopeSet("repo,read:user"), ["repo", "read:user"])
        XCTAssertEqual(StoredGrant.scopeSet("a b"), ["a", "b"])
    }
}
