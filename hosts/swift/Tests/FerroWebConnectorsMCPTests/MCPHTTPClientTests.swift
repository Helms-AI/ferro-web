import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth
import FerroWebConnectorsTestSupport
@testable import FerroWebConnectorsMCP

final class MCPHTTPClientTests: XCTestCase {
    private let account = try! AccountHandleID(value: "acct_mobbin_default_1")

    private func makeClient(_ server: FakeMCPServer, tokens: FakeAccessTokens = FakeAccessTokens()) -> MCPHTTPClient {
        MCPHTTPClient(
            serverURL: FakeMCPServer.url, account: account, tokens: tokens, transport: server,
            clientInfo: MCPClientInfo(name: "Test", version: "1")
        )
    }

    private func failure(_ body: () async throws -> Void) async -> MCPClientFailure? {
        do { try await body(); return nil } catch { return error as? MCPClientFailure }
    }

    func testTheSessionIsOpenedOnceAndNamedOnEveryRequest() async throws {
        let server = FakeMCPServer(pages: [#"[{"name":"search_screens","description":"Find"}]"#])
        let client = makeClient(server)
        let tools = try await client.listTools()
        _ = try await client.callTool("search_screens", arguments: ["limit": .integer(1)])

        XCTAssertEqual(tools.map(\.name), ["search_screens"])
        XCTAssertEqual(server.methods, ["initialize", "notifications/initialized", "tools/list", "tools/call"])
        XCTAssertNil(server.requests("initialize").first?.value(forHTTPHeaderField: "Mcp-Session-Id"))
        for method in ["notifications/initialized", "tools/list", "tools/call"] {
            let request = try XCTUnwrap(server.requests(method).first)
            XCTAssertEqual(request.value(forHTTPHeaderField: "Mcp-Session-Id"), "session-0", method)
            XCTAssertEqual(request.value(forHTTPHeaderField: "MCP-Protocol-Version"), "2025-06-18", method)
            XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), "application/json, text/event-stream")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer token-1")
        }
    }

    func testJSONAndEventRepliesGiveTheSameResult() async throws {
        for style in [FakeMCPServer.ReplyStyle.json, .events] {
            let server = FakeMCPServer(style: style) { name, arguments in
                XCTAssertEqual(name, "echo")
                XCTAssertTrue(arguments.contains(#""query":"caf\u00e9""#) || arguments.contains("café"))
                return #"{"content":[{"type":"text","text":"hi"},{"type":"image","data":"AA==","mimeType":"image/webp"},{"type":"audio"}],"structuredContent":{"n":3,"x":1.5,"ok":true,"none":null},"isError":false}"#
            }
            let result = try await makeClient(server).callTool("echo", arguments: ["query": .string("café")])
            XCTAssertEqual(result.content, [.text("hi"), .image(data: "AA==", mimeType: "image/webp"), .other(type: "audio")])
            XCTAssertEqual(result.structuredContent, .object(["n": .integer(3), "x": .number(1.5), "ok": .bool(true), "none": .null]))
            XCTAssertFalse(result.isError)
        }
    }

    func testEveryPageOfToolsIsRead() async throws {
        let server = FakeMCPServer(pages: [#"[{"name":"a"}]"#, #"[{"name":"b"}]"#])
        let tools = try await makeClient(server).listTools()
        XCTAssertEqual(tools.map(\.name), ["a", "b"])
    }

    func testARejectedTokenIsRenewedOnce() async throws {
        let server = FakeMCPServer()
        let tokens = FakeAccessTokens()
        let client = makeClient(server, tokens: tokens)
        _ = try await client.listTools()
        server.accept(tokens: ["token-2"])
        _ = try await client.listTools()
        let renewals = await tokens.renewals
        let expired = await tokens.expiredAccounts
        XCTAssertEqual(renewals, 1)
        XCTAssertEqual(expired, [])
    }

    func testASecondRejectionNeedsThePerson() async throws {
        let server = FakeMCPServer(acceptedTokens: [])
        let tokens = FakeAccessTokens()
        let client = makeClient(server, tokens: tokens)
        let got = await failure { _ = try await client.listTools() }
        XCTAssertEqual(got, .needsSignIn)
        let renewals = await tokens.renewals
        let expired = await tokens.expiredAccounts
        XCTAssertEqual(renewals, 1)
        XCTAssertEqual(expired, [account])
        XCTAssertEqual(server.methods, ["initialize", "initialize"])
    }

    func testAnEndedSessionIsReopenedOnce() async throws {
        let server = FakeMCPServer()
        let client = makeClient(server)
        _ = try await client.listTools()
        server.endSession()
        _ = try await client.listTools()
        XCTAssertEqual(server.requests("initialize").count, 2)

        server.answerEverything(status: 404)
        let got = await failure { _ = try await client.listTools() }
        XCTAssertEqual(got, .httpStatus(404))
    }

    func testProblemsAreNamedAndCarryNoSecret() async throws {
        let server = FakeMCPServer()
        let client = makeClient(server)
        _ = try await client.listTools()
        for (status, expected) in [(403, MCPClientFailure.forbidden), (429, .rateLimited), (500, .httpStatus(500))] {
            server.answerEverything(status: status)
            let got = await failure { _ = try await client.listTools() }
            XCTAssertEqual(got, expected)
        }

        let refused = MCPClientFailure.serverError(code: 1, message: SecretRedactor.redact("Bearer abc"))
        XCTAssertFalse(refused.localizedDescription.contains("abc"))

        let offline = MCPHTTPClient(
            serverURL: FakeMCPServer.url, account: account, tokens: FakeAccessTokens(),
            transport: RecordingTransport { _ in throw URLError(.timedOut) }, clientInfo: MCPClientInfo(name: "T", version: "1")
        )
        let whenOffline = await failure { _ = try await offline.listTools() }
        XCTAssertEqual(whenOffline, .unreachable)

        let signedOut = makeClient(server, tokens: FakeAccessTokens(failure: .notConnected))
        let whenSignedOut = await failure { _ = try await signedOut.listTools() }
        XCTAssertEqual(whenSignedOut, .notConnected)
    }

    func testAnUnsupportedProtocolVersionIsRefused() async throws {
        let transport = RecordingTransport { _ in
            .json(#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"1999-01-01"}}"#)
        }
        let client = MCPHTTPClient(
            serverURL: FakeMCPServer.url, account: account, tokens: FakeAccessTokens(), transport: transport,
            clientInfo: MCPClientInfo(name: "T", version: "1")
        )
        let got = await failure { _ = try await client.listTools() }
        XCTAssertEqual(got, .unsupportedProtocolVersion("1999-01-01"))
    }

    func testParallelCallsShareOneSession() async throws {
        let server = FakeMCPServer()
        let client = makeClient(server)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<8 { group.addTask { _ = try await client.callTool("x", arguments: [:]) } }
            try await group.waitForAll()
        }
        XCTAssertEqual(server.requests("initialize").count, 1)
        XCTAssertEqual(server.requests("tools/call").count, 8)
    }
}
