import XCTest
@testable import FerroWebConnectorsKit

final class StoredGrantTests: XCTestCase {
    private func makeGrant(refreshToken: String? = "refresh-value-2") throws -> StoredGrant {
        StoredGrant(
            accessToken: ZeroizingBuffer(utf8String: "access-value-1"),
            refreshToken: refreshToken.map { ZeroizingBuffer(utf8String: $0) },
            expiresAt: Date(timeIntervalSince1970: 1_800_000_000),
            scope: "openid",
            issuer: "https://auth.example.com",
            clientID: "client-3",
            clientAuth: .none,
            resource: "https://api.example.com/mcp",
            tokenEndpoint: try XCTUnwrap(URL(string: "https://auth.example.com/token")),
            revocationEndpoint: URL(string: "https://auth.example.com/revoke")
        )
    }

    func testGrantRoundTripsThroughTheVaultAsOneItem() throws {
        let secrets = InMemorySecretVault()
        let vault = KeychainGrantVault(secrets: secrets)
        let handle = try AccountHandleID.make(providerID: "mobbin", label: "default", sequence: 1)
        XCTAssertNil(try vault.loadGrant(for: handle))

        try vault.storeGrant(try makeGrant(), for: handle)

        let loaded = try XCTUnwrap(try vault.loadGrant(for: handle))
        XCTAssertEqual(loaded.accessToken.exposeUTF8(), "access-value-1")
        XCTAssertEqual(loaded.refreshToken?.exposeUTF8(), "refresh-value-2")
        XCTAssertEqual(loaded.expiresAt, Date(timeIntervalSince1970: 1_800_000_000))
        XCTAssertEqual(loaded.scope, "openid")
        XCTAssertEqual(loaded.issuer, "https://auth.example.com")
        XCTAssertEqual(loaded.clientID, "client-3")
        XCTAssertEqual(loaded.resource, "https://api.example.com/mcp")
        XCTAssertEqual(loaded.tokenEndpoint.absoluteString, "https://auth.example.com/token")
        XCTAssertEqual(loaded.revocationEndpoint?.absoluteString, "https://auth.example.com/revoke")

        vault.deleteGrant(for: handle)
        XCTAssertFalse(secrets.hasSecret(accountHandle: handle))
    }

    func testAnItemThatIsNotAGrantIsReportedAndNotReturned() throws {
        let secrets = InMemorySecretVault()
        let handle = try AccountHandleID.make(providerID: "mobbin", label: "default", sequence: 1)
        _ = secrets.storeSecret(accountHandle: handle, secret: ZeroizingBuffer(utf8String: "bare-legacy-token"))

        XCTAssertThrowsError(try KeychainGrantVault(secrets: secrets).loadGrant(for: handle)) { error in
            XCTAssertEqual(error as? GrantVaultError, .unreadableGrant)
            XCTAssertFalse("\(error) \(error.localizedDescription)".contains("bare-legacy-token"))
        }
    }

    func testARefusedWriteIsAnError() throws {
        struct RefusingVault: SecretVault {
            let vaultID = "refusing"
            func storeSecret(accountHandle: AccountHandleID, secret: ZeroizingBuffer) -> Bool { false }
            func loadSecret(accountHandle: AccountHandleID) -> ZeroizingBuffer? { nil }
            func hasSecret(accountHandle: AccountHandleID) -> Bool { false }
            func deleteSecret(accountHandle: AccountHandleID) {}
        }
        let handle = try AccountHandleID.make(providerID: "mobbin", label: "default", sequence: 1)
        XCTAssertThrowsError(try KeychainGrantVault(secrets: RefusingVault()).storeGrant(try makeGrant(), for: handle)) {
            XCTAssertEqual($0 as? GrantVaultError, .storeFailed)
        }
    }

    func testAGrantNeverLandsInTheConfigDirectory() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ferro-web-grant-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = ConnectorMetadataStore(configDirectory: directory)
        let account = try store.addAccount(providerID: "mobbin", label: "default", authSource: "mcp_authorization")
        let grant = try makeGrant()
        try KeychainGrantVault(secrets: InMemorySecretVault())
            .storeGrant(grant, for: try AccountHandleID(value: account.accountHandleID))
        try store.emitEvent(kind: "connected", providerID: "mobbin", accountHandleID: account.accountHandleID, detail: "\(grant)")
        try store.appendAudit(category: "sign_in", detail: String(reflecting: grant))

        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        XCTAssertEqual(Set(files.map(\.lastPathComponent)), ["accounts.json", "events.jsonl", "audit.jsonl"])
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            XCTAssertFalse(text.contains("access-value-1"), file.lastPathComponent)
            XCTAssertFalse(text.contains("refresh-value-2"), file.lastPathComponent)
        }
    }

    func testDescribingAGrantShowsNoToken() throws {
        var dumped = ""
        let grant = try makeGrant()
        dump(grant, to: &dumped)
        for text in ["\(grant)", String(reflecting: grant), dumped] {
            XCTAssertFalse(text.contains("access-value-1"))
            XCTAssertFalse(text.contains("refresh-value-2"))
        }
    }

    func testRedactorMasksTokensInJSONBodies() {
        let body = #"{"access_token":"at-1","refresh_token" : "rt-2","client_secret":"cs-3","id_token":"it-4","error":"bad"}"#
        let clean = SecretRedactor.redact(body)
        for secret in ["at-1", "rt-2", "cs-3", "it-4"] {
            XCTAssertFalse(clean.contains(secret), clean)
        }
        XCTAssertTrue(clean.contains(#""error":"bad""#))
    }
}
