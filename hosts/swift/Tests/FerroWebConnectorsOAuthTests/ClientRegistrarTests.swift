import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsOAuth

final class ClientRegistrarTests: XCTestCase {
    private let issuer = "https://desk-auth.example.com"
    private let documentURL = URL(string: "https://apps.example.com/oauth/client.json")!
    private let redirects = ["http://127.0.0.1:47821/oauth/callback", "http://127.0.0.1:47822/oauth/callback"]

    private func metadata(registration: Bool, documents: Bool = false) throws -> AuthServerMetadata {
        AuthServerMetadata(
            issuer: issuer,
            authorizationEndpoint: try XCTUnwrap(URL(string: "\(issuer)/authorize")),
            tokenEndpoint: try XCTUnwrap(URL(string: "\(issuer)/token")),
            registrationEndpoint: registration ? URL(string: "\(issuer)/register") : nil,
            codeChallengeMethodsSupported: ["S256"],
            clientIDMetadataDocumentSupported: documents
        )
    }

    private func request(
        _ metadata: AuthServerMetadata?, redirectURI: String? = nil, mayUseSharedApp: Bool = true
    ) -> ClientRegistrationRequest {
        ClientRegistrationRequest(
            providerID: "mobbin", issuer: issuer, metadata: metadata, clientName: "Ferro",
            redirectURI: redirectURI ?? redirects[0], acceptedRedirectURIs: redirects, mayUseSharedApp: mayUseSharedApp
        )
    }

    private func makeChain(
        apps: any OAuthAppDirectory = NoOAuthApps(),
        store: any ClientRegistrationStore = KeychainClientRegistrationStore(secrets: InMemorySecretVault()),
        transport: any HTTPTransport
    ) -> RegistrarChain {
        .standard(apps: apps, store: store, transport: transport)
    }

    private func failure(_ body: () async throws -> Void) async -> SignInFailure? {
        do { try await body(); return nil } catch { return error as? SignInFailure }
    }

    func testAShippedClientIDWinsAndNothingIsRegistered() async throws {
        let transport = RecordingTransport { _ in .json("{}", status: 500) }
        let apps = FixedOAuthApps(apps: ["mobbin": OAuthApp(clientID: "shipped")], documentURL: documentURL)
        let identity = try await makeChain(apps: apps, transport: transport)
            .identity(for: request(metadata(registration: true, documents: true)))
        XCTAssertEqual(identity.clientID, "shipped")
        XCTAssertTrue(transport.requests.isEmpty)
    }

    func testAnAppWithABrokerIsUsedThroughThatBroker() async throws {
        let broker = try XCTUnwrap(URL(string: "https://broker.example.com"))
        let apps = FixedOAuthApps(apps: ["mobbin": OAuthApp(clientID: "shipped", brokerURL: broker)])
        let identity = try await makeChain(apps: apps, transport: RecordingTransport { _ in .json("{}") })
            .identity(for: request(nil))
        guard case .brokered(let url) = identity.tokenAuth else { return XCTFail("\(identity.tokenAuth)") }
        XCTAssertEqual(url, broker)
    }

    func testAMetadataDocumentIsUsedWithoutRegistering() async throws {
        let transport = RecordingTransport { _ in .json("{}", status: 500) }
        let identity = try await makeChain(apps: FixedOAuthApps(documentURL: documentURL), transport: transport)
            .identity(for: request(metadata(registration: true, documents: true)))
        XCTAssertEqual(identity.clientID, documentURL.absoluteString)
        guard case .none = identity.tokenAuth else { return XCTFail("Expected a public client") }
        XCTAssertTrue(transport.requests.isEmpty)
    }

    func testSelfRegistrationHappensOnceAndIsReused() async throws {
        let transport = RecordingTransport { _ in .json(#"{"client_id":"registered"}"#, status: 201) }
        let store = KeychainClientRegistrationStore(secrets: InMemorySecretVault())
        let first = try await makeChain(store: store, transport: transport).identity(for: request(metadata(registration: true)))
        let second = try await makeChain(store: store, transport: transport)
            .identity(for: request(metadata(registration: true), redirectURI: redirects[1]))
        XCTAssertEqual(first.clientID, "registered")
        XCTAssertEqual(second.clientID, "registered")

        XCTAssertEqual(transport.requests.map { $0.url?.absoluteString }, ["\(issuer)/register"])
        struct Body: Decodable { let redirect_uris: [String]; let client_name: String; let token_endpoint_auth_method: String }
        let body = try JSONDecoder().decode(Body.self, from: try XCTUnwrap(transport.requests.first?.httpBody))
        XCTAssertEqual(body.redirect_uris, redirects)
        XCTAssertEqual(body.client_name, "Ferro")
        XCTAssertEqual(body.token_endpoint_auth_method, "none")
    }

    func testARegistrationThatDoesNotCoverThisRedirectIsReplaced() async throws {
        let transport = RecordingTransport { _ in .json(#"{"client_id":"registered"}"#) }
        let chain = makeChain(transport: transport)
        _ = try await chain.identity(for: request(metadata(registration: true)))
        _ = try await chain.identity(for: request(metadata(registration: true), redirectURI: "http://127.0.0.1:60001/oauth/callback"))
        XCTAssertEqual(transport.requests.count, 2)
    }

    func testAnExpiredRegistrationIsReplaced() async throws {
        let transport = RecordingTransport { _ in
            .json(#"{"client_id":"registered","client_secret":"s-1","client_secret_expires_at":1000}"#)
        }
        let chain = makeChain(transport: transport)
        _ = try await chain.identity(for: request(metadata(registration: true)))
        _ = try await chain.identity(for: request(metadata(registration: true)))
        XCTAssertEqual(transport.requests.count, 2)
    }

    func testNoWayToIdentifyTheAppIsRefused() async throws {
        let chain = makeChain(transport: RecordingTransport { _ in .json("{}") })
        let bare = try metadata(registration: false, documents: true)
        let withoutDocument = await failure { _ = try await chain.identity(for: self.request(bare)) }
        let withoutMetadata = await failure { _ = try await chain.identity(for: self.request(nil)) }
        XCTAssertEqual(withoutDocument, .registrationRefused)
        XCTAssertEqual(withoutMetadata, .registrationRefused)
    }

    func testARefusedRegistrationIsReported() async throws {
        for status in [400, 403, 500] {
            let chain = makeChain(transport: RecordingTransport { _ in .json("{}", status: status) })
            let metadata = try metadata(registration: true)
            let got = await failure { _ = try await chain.identity(for: self.request(metadata)) }
            XCTAssertEqual(got, .registrationRefused)
        }
    }

    func testAServiceThatRegistersItselfDoesNotNeedTheSetup() async throws {
        struct Unavailable: OAuthAppDirectory {
            func app(forProvider providerID: String) async throws -> OAuthApp? { throw SignInFailure.setupUnavailable }
            func clientMetadataDocumentURL() async throws -> URL? { throw SignInFailure.setupUnavailable }
        }
        let chain = makeChain(apps: Unavailable(), transport: RecordingTransport { _ in .json(#"{"client_id":"registered"}"#) })
        let identity = try await chain.identity(for: request(metadata(registration: true, documents: true)))
        XCTAssertEqual(identity.clientID, "registered")
        let got = await failure { _ = try await chain.identity(for: self.request(nil)) }
        XCTAssertEqual(got, .setupUnavailable, "the real cause is reported when nothing else works")
    }

    func testACustomEntryCannotBorrowTheSharedApp() async throws {
        let apps = FixedOAuthApps(apps: ["mobbin": OAuthApp(clientID: "shipped")])
        let chain = makeChain(apps: apps, transport: RecordingTransport { _ in .json("{}") })
        let got = await failure { _ = try await chain.identity(for: self.request(nil, mayUseSharedApp: false)) }
        XCTAssertEqual(got, .registrationRefused)
    }

    func testARegisteredSecretIsKeptOnlyInTheVault() async throws {
        let store = KeychainClientRegistrationStore(secrets: InMemorySecretVault())
        let transport = RecordingTransport { _ in .json(#"{"client_id":"registered","client_secret":"s-1"}"#) }
        let identity = try await makeChain(store: store, transport: transport).identity(for: request(metadata(registration: true)))

        guard case .registeredSecret(let registered) = identity.tokenAuth else { return XCTFail("Expected a secret") }
        XCTAssertEqual(registered.secret.exposeUTF8(), "s-1")
        XCTAssertEqual(registered.placement, .basicHeader, "RFC 7591 default when the server names no method")
        XCTAssertFalse("\(identity)".contains("s-1"))

        let record = try XCTUnwrap(store.registration(forIssuer: issuer))
        XCTAssertFalse("\(record)".contains("s-1"))
        store.removeRegistration(forIssuer: issuer)
        XCTAssertNil(store.registration(forIssuer: issuer))
    }

    func testEveryFailureHasAPlainMessageAndAStableCode() {
        let all: [SignInFailure] = [
            .policyDenied, .browserDidNotOpen, .cancelled, .timedOut, .denied("x"), .stateMismatch, .issuerMismatch,
            .discoveryFailed, .registrationRefused, .tokenExchangeFailed(status: 400), .brokerUnavailable, .planRequired,
            .notOffered, .setupUnavailable, .couldNotSave,
        ]
        XCTAssertEqual(Set(all.map(\.code)).count, all.count)
        for failure in all {
            let message = failure.localizedDescription
            XCTAssertTrue(message.hasSuffix("."), message)
            XCTAssertFalse(message.lowercased().contains("client id"), message)
        }
        XCTAssertFalse(SignInFailure.denied("Bearer abc123").localizedDescription.contains("abc123"))
    }
}
