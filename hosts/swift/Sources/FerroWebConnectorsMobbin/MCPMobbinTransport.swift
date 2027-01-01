import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsMCP
import FerroWebConnectorsOAuth

/// Searches Mobbin through its MCP server, as the signed-in person.
public actor MCPMobbinTransport: MobbinTransporting {
    private enum Capability: String {
        case searchScreens = "search_screens"
        case searchFlows = "search_flows"
        case listCollections = "list_collections"
    }

    private struct Connection {
        let client: MCPHTTPClient
        var tools: [MCPTool]?
    }

    private let serverURL: URL
    private let tokens: any AccessTokenProviding
    private let transport: any HTTPTransport
    private var connections: [AccountHandleID: Connection] = [:]

    /// `serverURL` comes from the `mobbin` entry of the provider catalog.
    public init(serverURL: URL, tokens: any AccessTokenProviding, transport: any HTTPTransport = URLSessionHTTPTransport()) {
        self.serverURL = serverURL
        self.tokens = tokens
        self.transport = transport
    }

    public func searchScreens(
        query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode
    ) async throws -> [MobbinScreen] {
        let found: ScreenList = try await search(.searchScreens, query: query, account: accountHandle)
        return found.screens.compactMap { $0.value?.screen(fallbackPlatform: query.platform) }
    }

    public func listFlows(
        query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode
    ) async throws -> [MobbinFlow] {
        let found: FlowList = try await search(.searchFlows, query: query, account: accountHandle)
        return found.flows.compactMap { $0.value?.flow }
    }

    public func listCollections(accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinCollection] {
        let found: CollectionList = try await call(.listCollections, account: accountHandle) { _ in [:] }
        return found.collections.compactMap { $0.value?.collection }
    }

    private func search<Found: Decodable>(
        _ capability: Capability, query: MobbinSearchQuery, account: AccountHandleID
    ) async throws -> Found {
        guard query.platform != .android else { throw MobbinClientError.unsupportedPlatform(query.platform) }
        return try await call(capability, account: account) { tool in
            [
                "query": .string(query.query),
                "platform": .string(query.platform.rawValue),
                "limit": .integer(min(query.limit, tool.largestLimit ?? query.limit)),
            ]
        }
    }

    private func call<Found: Decodable>(
        _ capability: Capability, account: AccountHandleID, arguments: (MCPTool) -> [String: JSONValue]
    ) async throws -> Found {
        let result: MCPToolResult
        do {
            let client = connection(for: account).client
            let tool = try await tool(for: capability, account: account)
            result = try await client.callTool(tool.name, arguments: arguments(tool))
        } catch let failure as MCPClientFailure {
            throw MobbinClientError(failure)
        }
        guard !result.isError else { throw MobbinClientError(toolMessage: result.text) }
        guard let found: Found = Self.read(result) else {
            throw MobbinClientError.transportError("Mobbin sent a reply that could not be read.")
        }
        return found
    }

    private func connection(for account: AccountHandleID) -> Connection {
        if let existing = connections[account] { return existing }
        let made = Connection(client: MCPHTTPClient(
            serverURL: serverURL, account: account, tokens: tokens, transport: transport
        ))
        connections[account] = made
        return made
    }

    private func tool(for capability: Capability, account: AccountHandleID) async throws -> MCPTool {
        var tools = connection(for: account).tools ?? []
        if tools.isEmpty {
            tools = try await connection(for: account).client.listTools()
            connections[account]?.tools = tools
        }
        // Some servers put their own name in front, as in `mobbin.search_screens`.
        guard let match = tools.first(where: { $0.name == capability.rawValue })
            ?? tools.first(where: { $0.name.hasSuffix(capability.rawValue) }) else {
            throw MobbinClientError.transportError("Mobbin does not offer this to apps right now.")
        }
        return match
    }

    private static func read<Found: Decodable>(_ result: MCPToolResult) -> Found? {
        if let found = try? result.structuredContent?.decode(Found.self) { return found }
        for case .text(let text) in result.content {
            if let found = try? JSONDecoder().decode(Found.self, from: Data(text.utf8)) { return found }
        }
        return nil
    }
}

extension MCPTool {
    /// The largest `limit` the tool accepts, if it says so.
    fileprivate var largestLimit: Int? {
        guard case .object(let schema) = inputSchema, case .object(let properties) = schema["properties"],
              case .object(let limit) = properties["limit"], case .integer(let maximum) = limit["maximum"] else { return nil }
        return maximum
    }
}

extension MobbinClientError {
    init(_ failure: MCPClientFailure) {
        switch failure {
        case .notConnected: self = .notConnected
        case .needsSignIn: self = .signInExpired
        case .httpStatus(402): self = .planRequired("")
        case .serverError(_, let message): self = MobbinClientError(toolMessage: message)
        default: self = .transportError(failure.localizedDescription)
        }
    }

    /// Mobbin reports a plan problem as the text of a failed tool call, without a code.
    init(toolMessage: String) {
        let phrases = #"\b(paid plan|free usage limit|AI credits|upgrade|(pro|team|enterprise) plan)\b"#
        let isPlanProblem = toolMessage.range(of: phrases, options: [.regularExpression, .caseInsensitive]) != nil
        self = isPlanProblem ? .planRequired(toolMessage) : .transportError(toolMessage)
    }
}

// MARK: - Reply shapes

/// Keeps one bad entry from hiding the rest of a list.
private struct Lenient<Value: Decodable>: Decodable {
    let value: Value?

    init(from decoder: Decoder) throws {
        value = try? Value(from: decoder)
    }
}

private struct ScreenList: Decodable { let screens: [Lenient<ScreenEntry>] }
private struct FlowList: Decodable { let flows: [Lenient<FlowEntry>] }
private struct CollectionList: Decodable { let collections: [Lenient<CollectionEntry>] }

private struct ScreenEntry: Decodable {
    let id: String
    let app_name: String?
    let platform: String?
    let image_url: String?
    let mobbin_url: String?

    func screen(fallbackPlatform: MobbinPlatform) -> MobbinScreen {
        let app = app_name ?? "Unknown app"
        return MobbinScreen(
            id: id, appName: app, title: app,
            platform: platform.flatMap(MobbinPlatform.init(rawValue:)) ?? fallbackPlatform,
            imageURL: image_url.flatMap(URL.init(string:)), pageURL: mobbin_url.flatMap(URL.init(string:))
        )
    }
}

private struct FlowEntry: Decodable {
    let id: String
    let name: String
    let app_name: String?
    let screen_count: Int?

    var flow: MobbinFlow {
        MobbinFlow(id: id, appName: app_name ?? "Unknown app", title: name, screenCount: screen_count ?? 0)
    }
}

private struct CollectionEntry: Decodable {
    struct Platform: Decodable {
        let screens: Int?
        let flows: Int?
        var total: Int { (screens ?? 0) + (flows ?? 0) }
    }

    struct Counts: Decodable {
        let ios: Platform?
        let web: Platform?
        let sections: Int?
        var total: Int { (ios?.total ?? 0) + (web?.total ?? 0) + (sections ?? 0) }
    }

    let id: String
    let name: String
    let counts: Counts?

    var collection: MobbinCollection { MobbinCollection(id: id, name: name, itemCount: counts?.total ?? 0) }
}
