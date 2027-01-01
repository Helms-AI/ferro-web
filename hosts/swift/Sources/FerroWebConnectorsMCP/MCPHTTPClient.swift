import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// Calls one MCP server over Streamable HTTP as one signed-in account.
///
/// Opens a session when first needed, reopens it once if the server ended it, and renews a rejected token once.
public actor MCPHTTPClient {
    private struct Session: Sendable {
        /// Tells this session apart from a later one, including for servers that send no session ID.
        let number: Int
        let id: String?
        let protocolVersion: String
    }

    private struct SessionEnded: Error {}

    public static let preferredProtocolVersion = "2025-11-25"
    private static let supportedProtocolVersions: Set<String> = ["2025-11-25", "2025-06-18", "2025-03-26"]
    private static let maximumToolPages = 50

    private let serverURL: URL
    private let account: AccountHandleID
    private let tokens: any AccessTokenProviding
    private let transport: any HTTPTransport
    private let clientInfo: MCPClientInfo
    private let timeoutSeconds: TimeInterval
    private var opening: Task<Session, Error>?
    private var sessionCount = 0
    private var lastRequestID = 0

    public init(
        serverURL: URL,
        account: AccountHandleID,
        tokens: any AccessTokenProviding,
        transport: any HTTPTransport = URLSessionHTTPTransport(),
        clientInfo: MCPClientInfo = MCPClientInfo(name: "ferro-web-connectors", version: FerroWebConnectorsInfo.version),
        timeoutSeconds: TimeInterval = 60
    ) {
        self.serverURL = serverURL
        self.account = account
        self.tokens = tokens
        self.transport = transport
        self.clientInfo = clientInfo
        self.timeoutSeconds = timeoutSeconds
    }

    public func listTools() async throws -> [MCPTool] {
        var tools: [MCPTool] = []
        var cursor: String?
        for _ in 0..<Self.maximumToolPages {
            let page: ListToolsResult = try await request("tools/list", ListToolsParameters(cursor: cursor))
            tools += page.tools
            guard let next = page.nextCursor, !next.isEmpty else { break }
            cursor = next
        }
        return tools
    }

    public func callTool(_ name: String, arguments: [String: JSONValue]) async throws -> MCPToolResult {
        try await request("tools/call", CallToolParameters(name: name, arguments: arguments))
    }

    // MARK: Session

    private func request<Parameters: Encodable & Sendable, Result: Decodable & Sendable>(
        _ method: String, _ parameters: Parameters
    ) async throws -> Result {
        let session = try await currentSession()
        do {
            return try await exchange(method, parameters, session: session)
        } catch is SessionEnded {
            if let latest = try? await opening?.value, latest.number == session.number { opening = nil }
            let fresh = try await currentSession()
            do {
                return try await exchange(method, parameters, session: fresh)
            } catch is SessionEnded {
                throw MCPClientFailure.httpStatus(404)
            }
        }
    }

    private func currentSession() async throws -> Session {
        if let opening { return try await opening.value }
        sessionCount += 1
        let number = sessionCount
        let task = Task { try await self.openSession(number: number) }
        opening = task
        do {
            return try await task.value
        } catch {
            if opening == task { opening = nil }
            throw error
        }
    }

    private func openSession(number: Int) async throws -> Session {
        let parameters = InitializeParameters(protocolVersion: Self.preferredProtocolVersion, clientInfo: clientInfo)
        let id = nextRequestID()
        let reply = try await post(MCPRequest(id: id, method: "initialize", params: parameters), session: nil)
        let result: InitializeResult = try Self.result(in: reply, id: id)
        guard Self.supportedProtocolVersions.contains(result.protocolVersion) else {
            throw MCPClientFailure.unsupportedProtocolVersion(result.protocolVersion)
        }
        let session = Session(number: number, id: reply.header("Mcp-Session-Id"), protocolVersion: result.protocolVersion)
        do {
            _ = try await post(MCPRequest(id: nil, method: "notifications/initialized", params: NoParameters()), session: session)
        } catch is SessionEnded {
            throw MCPClientFailure.httpStatus(404)
        }
        return session
    }

    // MARK: One HTTP exchange

    private func exchange<Parameters: Encodable, Result: Decodable>(
        _ method: String, _ parameters: Parameters, session: Session
    ) async throws -> Result {
        let id = nextRequestID()
        let reply = try await post(MCPRequest(id: id, method: method, params: parameters), session: session)
        return try Self.result(in: reply, id: id)
    }

    private func nextRequestID() -> Int {
        lastRequestID += 1
        return lastRequestID
    }

    private func post<Parameters: Encodable>(_ message: MCPRequest<Parameters>, session: Session?) async throws -> HTTPReply {
        var request = URLRequest(url: serverURL, timeoutInterval: timeoutSeconds)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json, text/event-stream", forHTTPHeaderField: "Accept")
        if let session {
            request.setValue(session.protocolVersion, forHTTPHeaderField: "MCP-Protocol-Version")
            if let id = session.id { request.setValue(id, forHTTPHeaderField: "Mcp-Session-Id") }
        }
        request.httpBody = try JSONEncoder().encode(message)

        let reply = try await sendSignedIn(request)
        switch reply.statusCode {
        case 200...299: return reply
        case 403: throw MCPClientFailure.forbidden
        case 404 where session?.id != nil: throw SessionEnded()
        case 429: throw MCPClientFailure.rateLimited
        default: throw MCPClientFailure.httpStatus(reply.statusCode)
        }
    }

    private func sendSignedIn(_ request: URLRequest) async throws -> HTTPReply {
        do {
            let token = try await tokens.accessToken(for: account)
            let reply = try await send(request, token: token)
            guard reply.statusCode == 401 else { return reply }

            let renewed = try await tokens.renewedAccessToken(for: account, replacing: token)
            let retried = try await send(request, token: renewed)
            guard retried.statusCode == 401 else { return retried }
        } catch let failure as AccessTokenFailure {
            throw MCPClientFailure(failure)
        }
        await tokens.reportSignInExpired(for: account)
        throw MCPClientFailure.needsSignIn
    }

    private func send(_ request: URLRequest, token: ZeroizingBuffer) async throws -> HTTPReply {
        var request = request
        request.setValue("Bearer \(token.exposeUTF8() ?? "")", forHTTPHeaderField: "Authorization")
        do {
            return try await transport.send(request)
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw MCPClientFailure.unreachable
        }
    }

    private static func result<Result: Decodable>(in reply: HTTPReply, id: Int) throws -> Result {
        let isStream = reply.header("Content-Type")?.lowercased().hasPrefix("text/event-stream") ?? false
        let messages = isStream ? ServerSentEvents.messages(in: reply.body) : [reply.body]
        for message in messages {
            guard let answer = try? JSONDecoder().decode(MCPReply<Result>.self, from: message), answer.id == id else { continue }
            if let error = answer.error {
                throw MCPClientFailure.serverError(code: error.code, message: SecretRedactor.redact(error.message))
            }
            if let result = answer.result { return result }
        }
        throw MCPClientFailure.malformedReply
    }
}
