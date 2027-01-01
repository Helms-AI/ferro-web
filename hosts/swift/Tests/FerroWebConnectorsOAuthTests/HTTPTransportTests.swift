import XCTest
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsOAuth

final class HTTPTransportTests: XCTestCase {
    private let tokenURL = URL(string: "https://auth.example.com/token")!

    func testTokenExchangeGoesThroughTheTransport() async throws {
        let transport = RecordingTransport { _ in .json(#"{"access_token":"at-1","expires_in":60}"#) }
        let lease = try await LiveOAuthTokenExchanger(transport: transport).exchangeCode(
            tokenURL: tokenURL, clientID: "cid", code: "co+de", redirectURI: "http://127.0.0.1:5000/oauth/callback",
            codeVerifier: "verifier", resource: nil
        )
        XCTAssertEqual(lease.accessToken.exposeUTF8(), "at-1")
        XCTAssertEqual(transport.requests.count, 1)
        XCTAssertEqual(transport.requests.first?.formFields["code"], "co+de", "a plus sign must survive form encoding")
    }

    func testMetadataFetchGoesThroughTheTransport() async throws {
        let transport = RecordingTransport { _ in .json("{}", status: 404) }
        do {
            _ = try await URLSessionMetadataFetcher(transport: transport).fetch(url: tokenURL)
            XCTFail("Expected a failure for HTTP 404")
        } catch let error as OAuthError {
            XCTAssertEqual(error, .metadataMismatch("HTTP 404 from metadata endpoint."))
        }
        XCTAssertEqual(transport.requests.map(\.url), [tokenURL])
    }

    func testRedirectsAreFollowedOnlyForPlainReads() throws {
        let target = URLRequest(url: try XCTUnwrap(URL(string: "https://other.example.com/")))
        let insecure = URLRequest(url: try XCTUnwrap(URL(string: "http://other.example.com/")))
        var post = URLRequest(url: tokenURL)
        post.httpMethod = "POST"
        var authorized = URLRequest(url: tokenURL)
        authorized.setValue("Bearer t", forHTTPHeaderField: "Authorization")

        XCTAssertTrue(RedirectGuard.mayFollow(from: URLRequest(url: tokenURL), to: target))
        XCTAssertFalse(RedirectGuard.mayFollow(from: URLRequest(url: tokenURL), to: insecure))
        XCTAssertFalse(RedirectGuard.mayFollow(from: post, to: target))
        XCTAssertFalse(RedirectGuard.mayFollow(from: authorized, to: target))
    }

    func testHeaderLookupIgnoresCase() {
        let reply = HTTPReply(statusCode: 200, headers: ["mcp-session-id": "s1"], body: Data())
        XCTAssertEqual(reply.header("Mcp-Session-Id"), "s1")
    }
}
