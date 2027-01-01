import CryptoKit
import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsOAuth

final class OAuthAppConfigSourceTests: XCTestCase {
    private let key = Curve25519.Signing.PrivateKey()
    private let start = Date(timeIntervalSince1970: 1_800_000_000)
    private let url = URL(string: "https://apps.example.com/v1/apps")!
    private var directory = URL(fileURLWithPath: "/dev/null")

    override func setUp() {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("ferro-web-apps-\(UUID().uuidString)")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: directory)
    }

    /// Serves whatever the test sets, or fails like a missing network.
    private final class Reply: @unchecked Sendable {
        private let lock = NSLock()
        private var body: String?
        func set(_ body: String?) { lock.withLock { self.body = body } }
        func get() throws -> HTTPReply {
            guard let body = lock.withLock({ body }) else { throw URLError(.notConnectedToInternet) }
            return .json(body)
        }
    }

    private func payload(clientID: String = "figma-id", issued: TimeInterval = 0, lifetime: TimeInterval = 3600, schema: Int = 1) -> String {
        let issuedAt = Int(start.timeIntervalSince1970 + issued)
        return #"{"schema_version":\#(schema),"issued_at":\#(issuedAt),"expires_at":\#(issuedAt + Int(lifetime)),"broker_url":"https://broker.example.com","client_metadata_document_url":"https://apps.example.com/client.json","apps":[{"provider_id":"figma","client_id":"\#(clientID)","uses_broker":true,"redirect_ports":[]},{"provider_id":"dropbox","client_id":"dropbox-id","redirect_ports":[47821]}]}"#
    }

    private func signed(_ payload: String, by signer: Curve25519.Signing.PrivateKey? = nil, keyID: String = "k1") throws -> String {
        let data = Data(payload.utf8)
        let signature = try (signer ?? key).signature(for: data).base64EncodedString()
        return #"{"payload":"\#(data.base64EncodedString())","signature":{"algorithm":"ed25519","status":"signed","key_id":"\#(keyID)","value":"\#(signature)"}}"#
    }

    private func source(_ transport: any HTTPTransport, now: Date? = nil) -> RemoteOAuthAppConfigSource {
        let moment = now ?? start
        return RemoteOAuthAppConfigSource(
            url: url, trustedPublicKeys: ["k1": key.publicKey],
            cache: OAuthAppConfigCache(configDirectory: directory), transport: transport, now: { moment }
        )
    }

    private func figmaID(_ source: RemoteOAuthAppConfigSource) async throws -> String? {
        try await source.currentConfig().apps.first { $0.providerID == "figma" }?.clientID
    }

    private func failure(_ source: RemoteOAuthAppConfigSource) async -> SignInFailure? {
        do { _ = try await source.currentConfig(); return nil } catch { return error as? SignInFailure }
    }

    func testAVerifiedReplyIsUsedAndKeptForOfflineUse() async throws {
        let reply = Reply()
        reply.set(try signed(payload()))
        let transport = RecordingTransport { _ in try reply.get() }
        let online = source(transport)
        let first = try await figmaID(online)
        _ = try await figmaID(online)
        XCTAssertEqual(first, "figma-id")
        XCTAssertEqual(transport.requests.count, 1, "a current config is not fetched again")

        let file = directory.appendingPathComponent("oauth-apps.json")
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)

        reply.set(nil)
        let offline = try await figmaID(source(transport, now: start.addingTimeInterval(86_400)))
        XCTAssertEqual(offline, "figma-id", "the last verified config works without a network")
    }

    func testABadSignatureIsRejected() async throws {
        let forged = try signed(payload(clientID: "evil"), by: Curve25519.Signing.PrivateKey())
        let unknownKey = try signed(payload(clientID: "evil"), keyID: "k2")
        let swapped = try signed(payload()).replacingOccurrences(
            of: Data(payload().utf8).base64EncodedString(), with: Data(payload(clientID: "evil").utf8).base64EncodedString()
        )
        for body in [forged, unknownKey, swapped, "{}", "<html>"] {
            let transport = RecordingTransport { _ in .json(body) }
            let got = await failure(source(transport))
            XCTAssertEqual(got, .setupUnavailable)
            XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("oauth-apps.json").path))
        }

        let good = try signed(payload())
        _ = try await source(RecordingTransport { _ in .json(good) }).currentConfig()
        let kept = try await figmaID(source(RecordingTransport { _ in .json(forged) }, now: start.addingTimeInterval(7200)))
        XCTAssertEqual(kept, "figma-id")
    }

    func testAnExpiredReplyFallsBackToTheCache() async throws {
        let good = try signed(payload(issued: 100))
        _ = try await source(RecordingTransport { _ in .json(good) }).currentConfig()
        let later = start.addingTimeInterval(10_000)
        let stale = try signed(payload(clientID: "stale", issued: 200, lifetime: 60))
        let got = try await figmaID(source(RecordingTransport { _ in .json(stale) }, now: later))
        XCTAssertEqual(got, "figma-id")
    }

    func testAnExpiredReplyWithoutACacheIsNotUsed() async throws {
        let stale = try signed(payload(lifetime: 60))
        let got = await failure(source(RecordingTransport { _ in .json(stale) }, now: start.addingTimeInterval(61)))
        XCTAssertEqual(got, .setupUnavailable)
    }

    func testAnOlderReplyCannotReplaceANewerOne() async throws {
        let newer = try signed(payload(clientID: "newer", issued: 500, lifetime: 10))
        _ = try await source(RecordingTransport { _ in .json(newer) }).currentConfig()
        let older = try signed(payload(clientID: "older", issued: 0, lifetime: 86_400))
        let got = try await figmaID(source(RecordingTransport { _ in .json(older) }, now: start.addingTimeInterval(1000)))
        XCTAssertEqual(got, "newer")
    }

    func testNoCacheAndNoNetworkSaysSo() async throws {
        let got = await failure(source(RecordingTransport { _ in throw URLError(.notConnectedToInternet) }))
        XCTAssertEqual(got, .setupUnavailable)
        XCTAssertTrue(SignInFailure.setupUnavailable.localizedDescription.hasPrefix("Sign-in setup unavailable"))
    }

    func testAChangedCacheFileIsNotTrusted() async throws {
        let good = try signed(payload())
        _ = try await source(RecordingTransport { _ in .json(good) }).currentConfig()
        let forged = try signed(payload(clientID: "evil"), by: Curve25519.Signing.PrivateKey())
        try Data(forged.utf8).write(to: directory.appendingPathComponent("oauth-apps.json"))
        let got = await failure(source(RecordingTransport { _ in throw URLError(.timedOut) }))
        XCTAssertEqual(got, .setupUnavailable)
    }

    func testUnsafeOrUnknownContentIsRejected() async throws {
        let plainHTTP = payload().replacingOccurrences(of: "https://broker", with: "http://broker")
        for text in [plainHTTP, payload(schema: 2)] {
            let body = try signed(text)
            let got = await failure(source(RecordingTransport { _ in .json(body) }))
            XCTAssertEqual(got, .setupUnavailable)
        }
    }

    func testTheRegistrarReadsAppsFromTheConfig() async throws {
        let body = try signed(payload())
        let apps = ConfiguredOAuthApps(source: source(RecordingTransport { _ in .json(body) }))
        let figma = try await apps.app(forProvider: "figma")
        XCTAssertEqual(figma, OAuthApp(clientID: "figma-id", brokerURL: URL(string: "https://broker.example.com")))
        let dropbox = try await apps.app(forProvider: "dropbox")
        XCTAssertEqual(dropbox, OAuthApp(clientID: "dropbox-id", redirectPorts: [47821]))
        let unknown = try await apps.app(forProvider: "canva")
        XCTAssertNil(unknown)
        let document = try await apps.clientMetadataDocumentURL()
        XCTAssertEqual(document?.absoluteString, "https://apps.example.com/client.json")
    }

    func testSignInWithAConfiguredApp() async throws {
        let body = try signed(payload())
        let h = SignInHarness(
            providers: [SignInHarness.registeredAppProvider(id: "figma", brokered: true)],
            apps: ConfiguredOAuthApps(source: source(RecordingTransport { _ in .json(body) }))
        )
        defer { h.cleanUp() }
        let account = try await h.coordinator.signIn(providerID: "figma")
        XCTAssertEqual(account.status, .connected)
        XCTAssertEqual(h.server.requests.first?.formFields["client_id"], "figma-id")
    }

    func testOfflineWithoutSetupOnlySelfRegisteringServicesWork() async throws {
        let apps = ConfiguredOAuthApps(source: source(RecordingTransport { _ in throw URLError(.timedOut) }))
        let h = SignInHarness(
            providers: [SignInHarness.mcpProvider(), SignInHarness.registeredAppProvider(id: "figma", brokered: true)], apps: apps
        )
        defer { h.cleanUp() }
        _ = try await h.coordinator.signIn(providerID: "mobbin")
        do {
            _ = try await h.coordinator.signIn(providerID: "figma")
            XCTFail("Expected a failure")
        } catch {
            XCTAssertEqual(error as? SignInFailure, .setupUnavailable)
        }
    }
}
