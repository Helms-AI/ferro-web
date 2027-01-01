import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// An in-memory MCP server that speaks Streamable HTTP.
public final class FakeMCPServer: HTTPTransport, @unchecked Sendable {
    public enum ReplyStyle: Sendable { case json, events }

    /// Answers `tools/call` with the JSON text of a `result` object.
    public typealias ToolHandler = @Sendable (_ name: String, _ arguments: String) -> String

    public static let url = URL(string: "https://mcp.example.com/mcp")!

    private struct Call: Decodable {
        struct Parameters: Decodable { let name: String?; let cursor: String? }
        let id: Int?
        let method: String
        let params: Parameters?
    }

    private let lock = NSLock()
    private let style: ReplyStyle
    private let pages: [String]
    private let handler: ToolHandler
    private var acceptedTokens: Set<String>
    private var sessionNumber = 0
    private var log: [(method: String, request: URLRequest)] = []
    private var overrideStatus: Int?

    /// `pages` holds the JSON text of each `tools` array that `tools/list` returns.
    public init(
        style: ReplyStyle = .json,
        acceptedTokens: Set<String> = ["token-1"],
        pages: [String] = ["[]"],
        handler: @escaping ToolHandler = { _, _ in #"{"content":[]}"# }
    ) {
        self.style = style
        self.acceptedTokens = acceptedTokens
        self.pages = pages
        self.handler = handler
    }

    public func accept(tokens: Set<String>) { lock.withLock { acceptedTokens = tokens } }
    public func endSession() { lock.withLock { sessionNumber += 1 } }
    public func answerEverything(status: Int?) { lock.withLock { overrideStatus = status } }
    public var methods: [String] { lock.withLock { log.map(\.method) } }
    public func requests(_ method: String) -> [URLRequest] { lock.withLock { log.filter { $0.method == method }.map(\.request) } }

    public func send(_ request: URLRequest) async throws -> HTTPReply {
        guard let body = request.httpBody, let call = try? JSONDecoder().decode(Call.self, from: body) else {
            return .json("{}", status: 400)
        }
        return lock.withLock { answer(call, request: request, body: body) }
    }

    private func answer(_ call: Call, request: URLRequest, body: Data) -> HTTPReply {
        log.append((call.method, request))
        if let overrideStatus { return .json("{}", status: overrideStatus) }
        let token = request.value(forHTTPHeaderField: "Authorization")?.replacingOccurrences(of: "Bearer ", with: "") ?? ""
        guard acceptedTokens.contains(token) else { return .json(#"{"error":"unauthorized"}"#, status: 401) }
        let session = "session-\(sessionNumber)"
        if call.method != "initialize", request.value(forHTTPHeaderField: "Mcp-Session-Id") != session {
            return .json("{}", status: 404)
        }
        guard let id = call.id else { return HTTPReply(statusCode: 202, headers: [:], body: Data()) }
        switch call.method {
        case "initialize":
            let result = #"{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1"}}"#
            return reply(id: id, member: #""result":\#(result)"#, headers: ["Mcp-Session-Id": session])
        case "tools/list":
            let index = Int(call.params?.cursor ?? "0") ?? 0
            let next = index + 1 < pages.count ? #","nextCursor":"\#(index + 1)""# : ""
            return reply(id: id, member: #""result":{"tools":\#(pages[index])\#(next)}"#)
        case "tools/call":
            return reply(id: id, member: #""result":\#(handler(call.params?.name ?? "", String(decoding: body, as: UTF8.self)))"#)
        default:
            return reply(id: id, member: #""error":{"code":-32601,"message":"Unknown method Bearer abc"}"#)
        }
    }

    private func reply(id: Int, member: String, headers: [String: String] = [:]) -> HTTPReply {
        let message = #"{"jsonrpc":"2.0","id":\#(id),\#(member)}"#
        switch style {
        case .json:
            return .json(message, headers: headers)
        case .events:
            let notice = #"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#
            // A message may be split over several `data:` lines.
            let split = message.replacingOccurrences(of: #""jsonrpc":"2.0","#, with: "\"jsonrpc\":\"2.0\",\r\ndata: ")
            let text = ": hello\r\n\r\nevent: message\r\ndata: \(notice)\r\n\r\nid: 7\r\nevent: message\r\ndata: \(split)\r\n\r\n"
            return HTTPReply(
                statusCode: 200,
                headers: headers.merging(["content-type": "text/event-stream; charset=utf-8"]) { given, _ in given },
                body: Data(text.utf8)
            )
        }
    }
}

/// Hands out `token-1`, then `token-2` after one renewal.
public actor FakeAccessTokens: AccessTokenProviding {
    public private(set) var renewals = 0
    public private(set) var expiredAccounts: [AccountHandleID] = []
    private let failure: AccessTokenFailure?

    public init(failure: AccessTokenFailure? = nil) {
        self.failure = failure
    }

    public func accessToken(for account: AccountHandleID) async throws -> ZeroizingBuffer {
        if let failure { throw failure }
        return ZeroizingBuffer(utf8String: "token-\(renewals + 1)")
    }

    public func renewedAccessToken(for account: AccountHandleID, replacing rejected: ZeroizingBuffer) async throws -> ZeroizingBuffer {
        if rejected.exposeUTF8() == "token-\(renewals + 1)" { renewals += 1 }
        return ZeroizingBuffer(utf8String: "token-\(renewals + 1)")
    }

    public func reportSignInExpired(for account: AccountHandleID) async {
        expiredAccounts.append(account)
    }
}
