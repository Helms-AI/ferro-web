import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

public struct MCPClientInfo: Codable, Equatable, Sendable {
    public let name: String
    public let version: String

    public init(name: String, version: String) {
        self.name = name
        self.version = version
    }
}

public struct MCPTool: Decodable, Equatable, Sendable {
    public let name: String
    public let description: String?
    public let inputSchema: JSONValue?

    public init(name: String, description: String? = nil, inputSchema: JSONValue? = nil) {
        self.name = name
        self.description = description
        self.inputSchema = inputSchema
    }
}

public enum MCPContent: Equatable, Sendable {
    case text(String)
    case image(data: String, mimeType: String)
    /// A kind this client does not use.
    case other(type: String)
}

extension MCPContent: Decodable {
    private enum CodingKeys: String, CodingKey {
        case type, text, data, mimeType
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let type = try c.decode(String.self, forKey: .type)
        switch type {
        case "text":
            self = .text(try c.decode(String.self, forKey: .text))
        case "image":
            self = .image(data: try c.decode(String.self, forKey: .data), mimeType: try c.decode(String.self, forKey: .mimeType))
        default:
            self = .other(type: type)
        }
    }
}

public struct MCPToolResult: Decodable, Equatable, Sendable {
    public let content: [MCPContent]
    public let structuredContent: JSONValue?
    /// The tool ran and reported a problem. `content` says what it was.
    public let isError: Bool

    private enum CodingKeys: String, CodingKey {
        case content, structuredContent, isError
    }

    public init(content: [MCPContent], structuredContent: JSONValue? = nil, isError: Bool = false) {
        self.content = content
        self.structuredContent = structuredContent
        self.isError = isError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        content = try c.decodeIfPresent([MCPContent].self, forKey: .content) ?? []
        structuredContent = try c.decodeIfPresent(JSONValue.self, forKey: .structuredContent)
        isError = try c.decodeIfPresent(Bool.self, forKey: .isError) ?? false
    }

    /// All text parts, one per line.
    public var text: String {
        content.compactMap { if case .text(let text) = $0 { return text } else { return nil } }.joined(separator: "\n")
    }
}

public enum MCPClientFailure: Error, LocalizedError, Equatable, Sendable {
    case notConnected
    case needsSignIn
    case forbidden
    case rateLimited
    case unreachable
    case httpStatus(Int)
    case malformedReply
    case unsupportedProtocolVersion(String)
    /// The server answered with a JSON-RPC error. Secrets are removed from `message`.
    case serverError(code: Int, message: String)

    init(_ failure: AccessTokenFailure) {
        switch failure {
        case .notConnected: self = .notConnected
        case .needsSignIn: self = .needsSignIn
        case .temporarilyUnavailable: self = .unreachable
        case .scopeNotGranted: self = .forbidden
        }
    }

    public var errorDescription: String? {
        switch self {
        case .notConnected: return AccessTokenFailure.notConnected.errorDescription
        case .needsSignIn: return AccessTokenFailure.needsSignIn.errorDescription
        case .forbidden: return "This account is not allowed to do that."
        case .rateLimited: return "The service is receiving too many requests. Wait a minute and try again."
        case .unreachable: return AccessTokenFailure.temporarilyUnavailable.errorDescription
        case .httpStatus(let status): return "The service answered with HTTP \(status)."
        case .malformedReply: return "The service sent a reply that could not be read."
        case .unsupportedProtocolVersion(let version): return "The service uses MCP version \(version), which is not supported."
        case .serverError(_, let message): return message
        }
    }
}
