import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsMobbin

final class MCPMobbinTransportTests: XCTestCase {
    private let account = try! AccountHandleID(value: "acct_mobbin_default_1")
    private static let tools = #"""
    [{"name":"search_screens","inputSchema":{"type":"object","properties":{"limit":{"type":"integer","maximum":30}}}},
     {"name":"search_flows","inputSchema":{"type":"object","properties":{"limit":{"type":"integer","maximum":10}}}},
     {"name":"list_collections"}]
    """#

    private final class CallLog: @unchecked Sendable {
        private let lock = NSLock()
        private var entries: [String] = []
        func add(_ name: String, _ body: String) { lock.withLock { entries.append("\(name) \(body)") } }
        var all: [String] { lock.withLock { entries } }
    }

    private func client(
        pages: [String] = [MCPMobbinTransportTests.tools], tokens: FakeAccessTokens = FakeAccessTokens(),
        result: @escaping @Sendable (String, String) -> String
    ) -> (MobbinClient, FakeMCPServer) {
        let server = FakeMCPServer(pages: pages, handler: result)
        let transport = MCPMobbinTransport(serverURL: FakeMCPServer.url, tokens: tokens, transport: server)
        return (MobbinClient(accountHandle: account, transportMode: .oauthLease, transport: transport), server)
    }

    private func failure(_ body: () async throws -> Void) async -> MobbinClientError? {
        do { try await body(); return nil } catch { return error as? MobbinClientError }
    }

    private static func text(_ json: String, isError: Bool = false) -> String {
        let quoted = String(decoding: try! JSONEncoder().encode(json), as: UTF8.self)
        return #"{"content":[{"type":"image","data":"AA==","mimeType":"image/webp"},{"type":"text","text":\#(quoted)}],"isError":\#(isError)}"#
    }

    func testScreensAreReadFromTextOrStructuredResults() async throws {
        let body = #"{"query":"q","screens":[{"id":"s-1","image_url":"https://img.example.com/1","mobbin_url":"https://mobbin.com/screens/s-1","app_name":"Linear","platform":"web"},{"app_name":"no id"}]}"#
        let log = CallLog()
        for reply in [Self.text(body), #"{"content":[],"structuredContent":\#(body)}"#] {
            let (mobbin, _) = client { name, arguments in log.add(name, arguments); return reply }
            let screens = try await mobbin.searchScreens(MobbinSearchQuery(query: "pricing", platform: .web, limit: 50))
            XCTAssertEqual(screens, [MobbinScreen(
                id: "s-1", appName: "Linear", title: "Linear", platform: .web,
                imageURL: URL(string: "https://img.example.com/1"), pageURL: URL(string: "https://mobbin.com/screens/s-1")
            )])
        }
        let call = try XCTUnwrap(log.all.first)
        XCTAssertTrue(call.hasPrefix("search_screens "))
        XCTAssertTrue(call.contains(#""limit":30"#), "the limit stays inside what the tool accepts: \(call)")
        XCTAssertTrue(call.contains(#""query":"pricing""#) && call.contains(#""platform":"web""#))
    }

    func testFlowsAndCollections() async throws {
        let (mobbin, _) = client { name, _ in
            name == "search_flows"
                ? Self.text(#"{"flows":[{"id":"f-1","name":"Connecting","app_name":"HubSpot","platform":"web","screen_count":8}]}"#)
                : Self.text(#"{"collections":[{"id":"all-saved","name":"All saved","counts":{"ios":{"screens":1,"flows":2},"web":{"screens":3,"flows":4},"sections":5}}]}"#)
        }
        let flows = try await mobbin.listFlows(MobbinSearchQuery(query: "connect"))
        XCTAssertEqual(flows, [MobbinFlow(id: "f-1", appName: "HubSpot", title: "Connecting", screenCount: 8)])
        let collections = try await mobbin.listCollections()
        XCTAssertEqual(collections, [MobbinCollection(id: "all-saved", name: "All saved", itemCount: 15)])
    }

    func testToolNamesComeFromTheServerAndAreReadOnce() async throws {
        let log = CallLog()
        let (mobbin, server) = client(pages: [#"[{"name":"mobbin.search_screens"}]"#]) { name, body in
            log.add(name, body); return Self.text(#"{"screens":[]}"#)
        }
        _ = try await mobbin.searchScreens(MobbinSearchQuery(query: "a"))
        _ = try await mobbin.searchScreens(MobbinSearchQuery(query: "b"))
        XCTAssertTrue(log.all.allSatisfy { $0.hasPrefix("mobbin.search_screens ") })
        XCTAssertEqual(server.requests("tools/list").count, 1)

        let missing = await failure { _ = try await mobbin.listCollections() }
        XCTAssertEqual(missing, .transportError("Mobbin does not offer this to apps right now."))
    }

    func testAPlanProblemIsNamedAndKeepsMobbinsWords() async throws {
        let (mobbin, _) = client { _, _ in
            Self.text("Mobbin MCP requires a paid plan. Upgrade at https://mobbin.com/pricing", isError: true)
        }
        let got = await failure { _ = try await mobbin.searchScreens(MobbinSearchQuery(query: "a")) }
        guard case .planRequired(let message) = got else { return XCTFail("\(String(describing: got))") }
        XCTAssertTrue(message.contains("https://mobbin.com/pricing"))
        XCTAssertEqual(MobbinClientError.planRequired("").localizedDescription, "Mobbin needs a Pro, Team or Enterprise plan.")
    }

    func testOtherToolProblemsAreNotCalledPlanProblems() async throws {
        let (mobbin, _) = client { _, _ in Self.text("The query is too long for this planner.", isError: true) }
        let got = await failure { _ = try await mobbin.searchScreens(MobbinSearchQuery(query: "a")) }
        XCTAssertEqual(got, .transportError("The query is too long for this planner."))
    }

    func testTheNotConnectedMessageSaysWhatToDo() async throws {
        let (mobbin, _) = client(tokens: FakeAccessTokens(failure: .notConnected)) { _, _ in "{}" }
        let got = await failure { _ = try await mobbin.searchScreens(MobbinSearchQuery(query: "a")) }
        XCTAssertEqual(got, .notConnected)
        let message = MobbinClientError.notConnected.localizedDescription
        XCTAssertTrue(message.hasPrefix("Connect Mobbin first"))
        XCTAssertNil(message.range(of: #"[A-Z]+_[A-Z]+"#, options: .regularExpression), "no environment variable names")

        let (expired, _) = client(tokens: FakeAccessTokens(failure: .needsSignIn)) { _, _ in "{}" }
        let whenExpired = await failure { _ = try await expired.searchScreens(MobbinSearchQuery(query: "a")) }
        XCTAssertEqual(whenExpired, .signInExpired)
    }

    func testAndroidIsRefusedBeforeAnyRequest() async throws {
        let (mobbin, server) = client { _, _ in "{}" }
        let got = await failure { _ = try await mobbin.searchScreens(MobbinSearchQuery(query: "a", platform: .android)) }
        XCTAssertEqual(got, .unsupportedPlatform(.android))
        XCTAssertTrue(server.methods.isEmpty)
    }

    func testAnUnreadableResultIsAnError() async throws {
        let (mobbin, _) = client { _, _ in Self.text("no json here") }
        let got = await failure { _ = try await mobbin.searchScreens(MobbinSearchQuery(query: "a")) }
        XCTAssertEqual(got, .transportError("Mobbin sent a reply that could not be read."))
    }
}
