import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth
import FerroWebConnectorsTestSupport
@testable import FerroWebAccounts

/// The sign-in server plus the address that describes the signed-in person.
private final class AccountServer: HTTPTransport, @unchecked Sendable {
    let sessions = FakeAuthorizationServer()
    private let lock = NSLock()
    private var status = 200
    private var name = "Ada"
    private(set) var deletions = 0

    func answer(with status: Int) { lock.withLock { self.status = status } }
    func rename(_ name: String) { lock.withLock { self.name = name } }

    func send(_ request: URLRequest) async throws -> HTTPReply {
        guard request.url?.path == "/v1/account" else { return try await sessions.send(request) }
        if sessions.isOffline { throw URLError(.notConnectedToInternet) }
        return lock.withLock {
            guard request.value(forHTTPHeaderField: "Authorization")?.hasPrefix("Bearer access-") == true else {
                return .json("{}", status: 401)
            }
            guard status == 200 else { return .json("{}", status: status) }
            if request.httpMethod == "DELETE" {
                deletions += 1
                return .json("", status: 204)
            }
            return .json(#"{"id":"1","name":"\#(name)","email":"ada@example.com","provider":"github"}"#)
        }
    }
}

final class AccountClientTests: XCTestCase {
    private let server = AccountServer()
    private let secrets = InMemorySecretVault()
    private lazy var browser = FakeBrowser(server: server.sessions)
    private lazy var folder: URL = {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("accounts-\(UUID().uuidString)")
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        return folder
    }()

    private func client(behavior: FakeBrowser.Behavior = .approve) -> AccountClient {
        browser = FakeBrowser(server: server.sessions, behavior: behavior)
        return AccountClient(
            service: AccountService(
                name: "Example", issuer: URL(string: FakeAuthorizationServer.issuer)!,
                authorizeURL: URL(string: "https://auth.example.com/authorize")!,
                tokenURL: URL(string: "https://auth.example.com/token")!,
                revocationURL: URL(string: "https://auth.example.com/revoke")!,
                accountURL: URL(string: "https://auth.example.com/v1/account")!,
                clientID: "example-app", scopes: ["account"], appVersion: "1.2.0"
            ),
            folder: folder, secrets: secrets, transport: server, browser: browser
        )
    }

    private let ada = AccountProfile(id: "1", name: "Ada", email: "ada@example.com", provider: "github")

    func testTheAddressesFollowFromTheIssuer() {
        let service = AccountService(
            name: "Example", issuer: URL(string: "https://accounts.example.com")!, clientID: "app", scopes: ["account"], appVersion: nil)
        XCTAssertEqual(service.authorizeURL.absoluteString, "https://accounts.example.com/authorize")
        XCTAssertEqual(service.tokenURL.absoluteString, "https://accounts.example.com/oauth/token")
        XCTAssertEqual(service.revocationURL.absoluteString, "https://accounts.example.com/oauth/token")
        XCTAssertEqual(service.accountURL.absoluteString, "https://accounts.example.com/v1/account")
    }

    func testSigningInReturnsThePersonAndSendsTheAppVersion() async throws {
        let client = client()
        let before = await client.savedState()
        XCTAssertEqual(before, .signedOut)
        let person = try await client.signIn()
        XCTAssertEqual(person, ada)
        let opened = try XCTUnwrap(browser.openedURLs.first?.absoluteString)
        XCTAssertTrue(opened.contains("app_version=1.2.0"))
        XCTAssertTrue(opened.contains("client_id=example-app"))
    }

    func testTheAccountIsThereAfterARestartWithoutTheNetwork() async throws {
        _ = try await client().signIn()
        server.sessions.update { $0.isOffline = true }
        let restarted = client()
        let saved = await restarted.savedState()
        XCTAssertEqual(saved, .signedIn(ada))
        // An outage must not lock anyone out.
        let checked = await restarted.checkedState()
        XCTAssertEqual(checked, .signedIn(ada))
    }

    func testAServerProblemKeepsThePersonSignedIn() async throws {
        let client = client()
        _ = try await client.signIn()
        server.answer(with: 503)
        let state = await client.checkedState()
        XCTAssertEqual(state, .signedIn(ada))
    }

    func testACheckPicksUpANewName() async throws {
        let client = client()
        _ = try await client.signIn()
        server.rename("Ada L")
        let state = await client.checkedState()
        XCTAssertEqual(state.profile?.name, "Ada L")
        let saved = await self.client().savedState()
        XCTAssertEqual(saved.profile?.name, "Ada L")
    }

    func testAnAccountThatWasDeletedElsewhereSignsOut() async throws {
        let client = client()
        _ = try await client.signIn()
        server.sessions.revokeEverything()
        server.answer(with: 401)
        let state = await client.checkedState()
        XCTAssertEqual(state, .signedOut)
        let saved = await self.client().savedState()
        XCTAssertEqual(saved, .signedOut)
    }

    func testSigningOutForgetsThePerson() async throws {
        let client = client()
        _ = try await client.signIn()
        await client.signOut()
        let state = await client.savedState()
        XCTAssertEqual(state, .signedOut)
        XCTAssertEqual(server.sessions.requests(to: "/revoke").count, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: folder.appendingPathComponent("profile.json").path))
    }

    func testDeletingTheAccountTellsTheServerFirst() async throws {
        let client = client()
        _ = try await client.signIn()
        server.sessions.update { $0.isOffline = true }
        do {
            try await client.deleteAccount()
            XCTFail("An account cannot be deleted without the server.")
        } catch { XCTAssertEqual(error as? AccountFailure, .notReachable) }
        var state = await client.savedState()
        XCTAssertEqual(state, .signedIn(ada))

        server.sessions.update { $0.isOffline = false }
        try await client.deleteAccount()
        XCTAssertEqual(server.deletions, 1)
        state = await client.savedState()
        XCTAssertEqual(state, .signedOut)
    }

    func testAFailedProfileRequestLeavesNoHalfSignIn() async throws {
        server.answer(with: 500)
        let client = client()
        do {
            _ = try await client.signIn()
            XCTFail("The person is unknown.")
        } catch { XCTAssertEqual(error as? AccountFailure, .notReachable) }
        let state = await client.savedState()
        XCTAssertEqual(state, .signedOut)
    }

    func testCancellingInTheBrowserIsReported() async throws {
        let client = client(behavior: .deny)
        do {
            _ = try await client.signIn()
            XCTFail("The person refused.")
        } catch { XCTAssertEqual(error as? SignInFailure, .denied("access_denied")) }
    }
}
