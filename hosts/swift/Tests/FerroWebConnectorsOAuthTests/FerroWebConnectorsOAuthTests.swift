import XCTest
import Darwin
@testable import FerroWebConnectorsOAuth

final class FerroWebConnectorsOAuthTests: XCTestCase {
    func testDiscoveryRFC9728AndRFC8414AndDCR() throws {
        XCTAssertEqual(try OAuthDiscovery.canonicalResourceURI("https://API.Example.com:443/#frag"), "https://api.example.com")
        let cands = try OAuthDiscovery.protectedResourceMetadataCandidates(for: "https://mcp.example.com/v1/api/")
        XCTAssertEqual(cands.count, 2)
        XCTAssertEqual(cands[0].url.absoluteString, "https://mcp.example.com/.well-known/oauth-protected-resource/v1/api")
        XCTAssertEqual(cands[0].expectedResource, "https://mcp.example.com/v1/api")

        let prmData = Data(#"{"resource":"https://mcp.example.com/v1/api","authorization_servers":["https://auth.example.com"]}"#.utf8)
        let prm = try OAuthDiscovery.parseProtectedResourceMetadata(data: prmData, expectedResource: "https://mcp.example.com/v1/api")
        XCTAssertEqual(prm.authorizationServers, ["https://auth.example.com"])

        let dupData = Data(#"{"resource":"https://a.test","resource":"https://b.test","authorization_servers":["https://auth.test"]}"#.utf8)
        XCTAssertThrowsError(try OAuthDiscovery.parseProtectedResourceMetadata(data: dupData, expectedResource: "https://a.test"))

        let asURLs = try OAuthDiscovery.authServerMetadataURLs(for: "https://auth.example.com/tenant1")
        XCTAssertEqual(asURLs.count, 3)

        let noS256 = Data(#"{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/auth","token_endpoint":"https://auth.example.com/token","code_challenge_methods_supported":["plain"]}"#.utf8)
        XCTAssertThrowsError(try OAuthDiscovery.parseAuthServerMetadata(data: noS256, expectedIssuer: "https://auth.example.com"))

        let dcrReq = try OAuthDiscovery.encodeDCRRequest(clientName: "Ferro Web", redirectURI: "http://127.0.0.1:4444/oauth/callback")
        XCTAssertTrue(String(decoding: dcrReq, as: UTF8.self).contains("\"application_type\":\"native\""))
        let dcrResp = try OAuthDiscovery.parseDCRResponse(data: Data(#"{"client_id":"cid_42"}"#.utf8))
        XCTAssertEqual(dcrResp.clientID, "cid_42")
    }

    func testPKCECallbackCSRFAndIssuerValidation() throws {
        let pair = PKCE.fromEntropy(Data(repeating: 7, count: 32))
        XCTAssertEqual(pair.verifier.count, 43)
        XCTAssertEqual(pair.challenge.count, 43)

        let url = try OAuthCallbackValidator.buildAuthorizationURL(
            authorizationEndpoint: URL(string: "https://auth.example.com/auth")!,
            clientID: "cid_1",
            redirectURI: "http://127.0.0.1:5000/oauth/callback",
            codeChallenge: pair.challenge,
            state: "st_1",
            resource: "https://api.example.com",
            scope: "read"
        )
        XCTAssertTrue(url.absoluteString.contains("code_challenge_method=S256"))
        XCTAssertFalse(url.absoluteString.contains("prompt=consent"))

        XCTAssertThrowsError(try OAuthCallbackValidator.validate(
            queryItems: [URLQueryItem(name: "code", value: "abc"), URLQueryItem(name: "state", value: "WRONG")],
            expectedState: "st_1",
            expectedIssuer: "https://auth.example.com"
        ))
        XCTAssertThrowsError(try OAuthCallbackValidator.validate(
            queryItems: [URLQueryItem(name: "code", value: "a"), URLQueryItem(name: "code", value: "b"), URLQueryItem(name: "state", value: "st_1")],
            expectedState: "st_1",
            expectedIssuer: "https://auth.example.com"
        ))
        XCTAssertThrowsError(try OAuthCallbackValidator.validate(
            queryItems: [URLQueryItem(name: "code", value: "a"), URLQueryItem(name: "state", value: "st_1"), URLQueryItem(name: "iss", value: "https://evil.test")],
            expectedState: "st_1",
            expectedIssuer: "https://auth.example.com",
            requireIssuer: true
        ))
        let ok = try OAuthCallbackValidator.validate(
            queryItems: [URLQueryItem(name: "code", value: "code_ok"), URLQueryItem(name: "state", value: "st_1"), URLQueryItem(name: "iss", value: "https://auth.example.com")],
            expectedState: "st_1",
            expectedIssuer: "https://auth.example.com",
            requireIssuer: true
        )
        XCTAssertEqual(ok.code, "code_ok")
    }

    func testLoopbackServerCSPAndSingleUse() async throws {
        let rendered = String(decoding: LoopbackCallbackServer.renderHTTPResponse(status: "200 OK", title: "Done", message: "<script>bad</script>"), as: UTF8.self)
        XCTAssertTrue(rendered.contains("Content-Security-Policy: \(LoopbackCallbackServer.contentSecurityPolicy)"))
        XCTAssertTrue(rendered.contains("X-Content-Type-Options: nosniff"))
        XCTAssertFalse(rendered.contains("<script>"))

        let server = LoopbackCallbackServer()
        let port = try server.start()
        XCTAssertGreaterThan(port, 0)

        let waitTask = Task {
            await server.waitForCallback(expectedState: "nonce_99", timeoutSeconds: 5)
        }
        try await Task.sleep(for: .milliseconds(50))
        let callbackURL = URL(string: "http://127.0.0.1:\(port)/oauth/callback?code=c_123&state=nonce_99")!
        let (_, resp) = try await URLSession.shared.data(from: callbackURL)
        let http = try XCTUnwrap(resp as? HTTPURLResponse)
        XCTAssertEqual(http.statusCode, 200)
        XCTAssertNotNil(http.value(forHTTPHeaderField: "Content-Security-Policy"))

        let outcome = await waitTask.value
        switch outcome {
        case .success(let cb): XCTAssertEqual(cb.code, "c_123")
        case .failure(let err): XCTFail("Expected success, got \(err)")
        }

        // Second wait must fail with single-use consumed error
        let second = await server.waitForCallback(expectedState: "nonce_99", timeoutSeconds: 1)
        if case .failure(.loopbackAlreadyConsumed) = second {} else {
            XCTFail("Expected loopbackAlreadyConsumed, got \(second)")
        }
    }

    func testDeviceFlowAndWorkloadIdentity() throws {
        XCTAssertEqual(DevicePollState.classify(errorCode: "authorization_pending"), .pending)
        XCTAssertEqual(DevicePollState.classify(errorCode: "slow_down"), .slowDown)
        XCTAssertEqual(DevicePollState.classify(errorCode: "expired_token"), .expired)

        let claim = WorkloadIdentityClaim(
            issuer: "https://token.actions.githubusercontent.com",
            subject: "repo:Helms-AI/ferro-web:ref:refs/heads/main",
            audience: "https://api.example.com",
            assertionJWT: "hdr.body.sig",
            expiresAt: Date().addingTimeInterval(300)
        )
        XCTAssertNoThrow(try claim.validate(expectedAudience: "https://api.example.com"))
        XCTAssertThrowsError(try claim.validate(expectedAudience: "https://wrong.example.com"))
    }
}
