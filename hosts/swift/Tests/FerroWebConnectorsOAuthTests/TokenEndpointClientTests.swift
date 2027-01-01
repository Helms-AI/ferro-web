import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsOAuth

final class TokenEndpointClientTests: XCTestCase {
    private let tokenURL = URL(string: "https://auth.example.com/token")!
    private let revokeURL = URL(string: "https://auth.example.com/revoke")!
    private let brokerURL = URL(string: "https://broker.example.com/base")!

    private func exchange(auth: TokenEndpointAuth = .none, resource: String? = "https://api.example.com/mcp") -> AuthorizationCodeExchange {
        AuthorizationCodeExchange(
            tokenEndpoint: tokenURL,
            client: ClientIdentity(clientID: "cid", tokenAuth: auth),
            code: ZeroizingBuffer(utf8String: "code-1"),
            redirectURI: "http://127.0.0.1:5000/oauth/callback",
            codeVerifier: ZeroizingBuffer(utf8String: "verifier-1"),
            resource: resource
        )
    }

    private func refresh(auth: TokenEndpointAuth = .none) -> RefreshTokenExchange {
        RefreshTokenExchange(
            tokenEndpoint: tokenURL,
            client: ClientIdentity(clientID: "cid", tokenAuth: auth),
            refreshToken: ZeroizingBuffer(utf8String: "refresh-1"),
            resource: "https://api.example.com/mcp"
        )
    }

    private func failure(_ body: () async throws -> Void) async -> TokenEndpointFailure? {
        do { try await body(); return nil } catch { return error as? TokenEndpointFailure }
    }

    func testExchangeSendsVerifierAndResourceButNoSecret() async throws {
        let transport = RecordingTransport { _ in .json(#"{"access_token":"at","refresh_token":"rt","expires_in":"3600","scope":"openid"}"#) }
        let lease = try await DirectTokenEndpointClient(transport: transport).exchange(exchange())

        let request = try XCTUnwrap(transport.requests.first)
        XCTAssertEqual(request.url, tokenURL)
        XCTAssertEqual(request.formFields, [
            "grant_type": "authorization_code", "client_id": "cid", "code": "code-1",
            "redirect_uri": "http://127.0.0.1:5000/oauth/callback", "code_verifier": "verifier-1",
            "resource": "https://api.example.com/mcp",
        ])
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        XCTAssertEqual(lease.expiresInSeconds, 3600, "some servers send the lifetime as text")
    }

    func testResourceIsLeftOutWhenTheServiceHasNone() async throws {
        let transport = RecordingTransport { _ in .json(#"{"access_token":"at"}"#) }
        _ = try await DirectTokenEndpointClient(transport: transport).exchange(exchange(resource: nil))
        XCTAssertNil(transport.requests.first?.formFields["resource"])
    }

    func testRegisteredSecretUsesTheMethodTheServerAssigned() async throws {
        let transport = RecordingTransport { _ in .json(#"{"access_token":"at"}"#) }
        let client = DirectTokenEndpointClient(transport: transport)
        let secret = ZeroizingBuffer(utf8String: "s:1")
        _ = try await client.exchange(exchange(auth: .registeredSecret(RegisteredClientSecret(secret: secret, placement: .basicHeader))))
        _ = try await client.exchange(exchange(auth: .registeredSecret(RegisteredClientSecret(secret: secret, placement: .requestBody))))

        let header = "Basic " + Data("cid:s%3A1".utf8).base64EncodedString()
        XCTAssertEqual(transport.requests[0].value(forHTTPHeaderField: "Authorization"), header)
        XCTAssertNil(transport.requests[0].formFields["client_secret"])
        XCTAssertNil(transport.requests[1].value(forHTTPHeaderField: "Authorization"))
        XCTAssertEqual(transport.requests[1].formFields["client_secret"], "s:1")
    }

    func testARenewedGrantKeepsTheRotatedRefreshToken() async throws {
        let transport = RecordingTransport { _ in .json(#"{"access_token":"at-2","refresh_token":"refresh-2","expires_in":60}"#) }
        let lease = try await DirectTokenEndpointClient(transport: transport).refresh(refresh())
        XCTAssertEqual(transport.requests.first?.formFields["grant_type"], "refresh_token")
        XCTAssertEqual(transport.requests.first?.formFields["refresh_token"], "refresh-1")

        let now = Date(timeIntervalSince1970: 1_000)
        let old = StoredGrant(
            accessToken: ZeroizingBuffer(utf8String: "at-1"), refreshToken: ZeroizingBuffer(utf8String: "refresh-1"),
            expiresAt: now, scope: "openid", issuer: "https://auth.example.com", clientID: "cid", clientAuth: .none,
            resource: nil, tokenEndpoint: tokenURL, revocationEndpoint: nil
        )
        let renewed = old.renewed(with: lease, now: now)
        XCTAssertEqual(renewed.accessToken.exposeUTF8(), "at-2")
        XCTAssertEqual(renewed.refreshToken?.exposeUTF8(), "refresh-2")
        XCTAssertEqual(renewed.expiresAt, now.addingTimeInterval(60))
        XCTAssertEqual(renewed.scope, "openid")

        let withoutRotation = TokenLeaseResponse(
            accessToken: ZeroizingBuffer(utf8String: "at-3"), refreshToken: nil, expiresInSeconds: nil, scope: nil
        )
        XCTAssertEqual(old.renewed(with: withoutRotation, now: now).refreshToken?.exposeUTF8(), "refresh-1")
    }

    func testRefusalsAreClassified() async {
        let cases: [(HTTPReply, TokenEndpointFailure)] = [
            (.json(#"{"error":"invalid_grant"}"#, status: 400), .invalidGrant),
            (.json(#"{"error":"bad_refresh_token"}"#), .invalidGrant),
            (.json(#"{"error":"invalid_client"}"#, status: 401), .invalidClient),
            (.json("busy", status: 503), .rejected(status: 503, detail: "busy")),
            (.json(#"{"token_type":"bearer"}"#), .malformedReply),
            (.json("<html>"), .malformedReply),
        ]
        for (reply, expected) in cases {
            let client = DirectTokenEndpointClient(transport: RecordingTransport { _ in reply })
            let got = await failure { _ = try await client.refresh(self.refresh()) }
            XCTAssertEqual(got, expected)
        }
        let offline = DirectTokenEndpointClient(transport: RecordingTransport { _ in throw URLError(.notConnectedToInternet) })
        let got = await failure { _ = try await offline.refresh(self.refresh()) }
        XCTAssertEqual(got, .unreachable)
    }

    func testCancellationIsNotReportedAsAnOutage() async {
        let client = DirectTokenEndpointClient(transport: RecordingTransport { _ in throw URLError(.cancelled) })
        do {
            _ = try await client.refresh(refresh())
            XCTFail("Expected cancellation")
        } catch {
            XCTAssertTrue(error is CancellationError, "\(error)")
        }
    }

    func testRevokeNamesTheKindOfToken() async throws {
        let transport = RecordingTransport { _ in .json("", status: 200) }
        try await DirectTokenEndpointClient(transport: transport).revoke(TokenRevocation(
            revocationEndpoint: revokeURL, client: ClientIdentity(clientID: "cid", tokenAuth: .none),
            token: ZeroizingBuffer(utf8String: "refresh-1"), kind: .refreshToken
        ))
        XCTAssertEqual(transport.requests.first?.url, revokeURL)
        XCTAssertEqual(transport.requests.first?.formFields, [
            "client_id": "cid", "token": "refresh-1", "token_type_hint": "refresh_token",
        ])
    }

    func testBrokeredClientCallsOnlyTheBroker() async throws {
        let transport = RecordingTransport { _ in .json(#"{"access_token":"at"}"#) }
        let client = BrokeredTokenEndpointClient(brokerURL: brokerURL, providerID: "figma", transport: transport)
        _ = try await client.exchange(exchange(auth: .brokered(brokerURL)))
        _ = try await client.refresh(refresh(auth: .brokered(brokerURL)))
        try await client.revoke(TokenRevocation(
            revocationEndpoint: revokeURL, client: ClientIdentity(clientID: "cid", tokenAuth: .brokered(brokerURL)),
            token: ZeroizingBuffer(utf8String: "at"), kind: .accessToken
        ))
        XCTAssertEqual(transport.requests.map { $0.url?.absoluteString }, [
            "https://broker.example.com/base/v1/token/figma",
            "https://broker.example.com/base/v1/token/figma",
            "https://broker.example.com/base/v1/revoke/figma",
        ])
        XCTAssertTrue(transport.requests.allSatisfy { $0.formFields["client_secret"] == nil })
    }

    func testRefusalTextNeverRepeatsASecret() async {
        let echo = #"{"error":"server_error","hint":"code-1 verifier-1","access_token":"leaked-at"}"#
        let client = DirectTokenEndpointClient(transport: RecordingTransport { _ in .json(echo, status: 400) })
        let got = await failure { _ = try await client.exchange(self.exchange()) }
        guard case .rejected(let status, let detail) = got else { return XCTFail("\(String(describing: got))") }
        XCTAssertEqual(status, 400)
        for secret in ["code-1", "verifier-1", "leaked-at"] { XCTAssertFalse(detail.contains(secret), detail) }
    }

    func testClientAuthPicksTheMatchingClient() {
        let transport = RecordingTransport { _ in .json("{}") }
        let clients = LiveTokenEndpointClients(transport: transport)
        XCTAssertTrue(clients.client(for: .none, providerID: "dropbox") is DirectTokenEndpointClient)
        XCTAssertTrue(clients.client(for: .brokered(brokerURL), providerID: "figma") is BrokeredTokenEndpointClient)
    }

    func testClientAuthSurvivesTheVault() throws {
        let vault = KeychainGrantVault(secrets: InMemorySecretVault())
        let handle = try AccountHandleID.make(providerID: "x", label: "default", sequence: 1)
        func store(_ auth: TokenEndpointAuth) throws -> TokenEndpointAuth {
            try vault.storeGrant(StoredGrant(
                accessToken: ZeroizingBuffer(utf8String: "at"), refreshToken: nil, expiresAt: nil, scope: nil,
                issuer: "https://auth.example.com", clientID: "cid", clientAuth: auth, resource: nil,
                tokenEndpoint: tokenURL, revocationEndpoint: nil
            ), for: handle)
            return try XCTUnwrap(try vault.loadGrant(for: handle)).clientAuth
        }
        guard case .none = try store(.none) else { return XCTFail() }
        guard case .brokered(let url) = try store(.brokered(brokerURL)) else { return XCTFail() }
        XCTAssertEqual(url, brokerURL)
        let secret = RegisteredClientSecret(secret: ZeroizingBuffer(utf8String: "s-1"), placement: .requestBody)
        guard case .registeredSecret(let back) = try store(.registeredSecret(secret)) else { return XCTFail() }
        XCTAssertEqual(back.secret.exposeUTF8(), "s-1")
        XCTAssertEqual(back.placement, .requestBody)
    }
}
