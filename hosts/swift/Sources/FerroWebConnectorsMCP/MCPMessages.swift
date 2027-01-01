import Foundation

struct MCPRequest<Parameters: Encodable>: Encodable {
    let jsonrpc = "2.0"
    /// `nil` for a notification, which gets no answer.
    let id: Int?
    let method: String
    let params: Parameters
}

struct MCPReply<Result: Decodable>: Decodable {
    struct Failure: Decodable {
        let code: Int
        let message: String
    }

    let id: Int?
    let result: Result?
    let error: Failure?
}

struct NoParameters: Encodable {}

struct InitializeParameters: Encodable {
    let protocolVersion: String
    let capabilities = NoParameters()
    let clientInfo: MCPClientInfo
}

struct InitializeResult: Decodable {
    let protocolVersion: String
}

struct ListToolsParameters: Encodable {
    let cursor: String?
}

struct ListToolsResult: Decodable {
    let tools: [MCPTool]
    let nextCursor: String?
}

struct CallToolParameters: Encodable {
    let name: String
    let arguments: [String: JSONValue]
}

/// Splits a `text/event-stream` body into the data of each event.
enum ServerSentEvents {
    static func messages(in body: Data) -> [Data] {
        var messages: [Data] = []
        var lines: [Substring] = []
        func finish() {
            if !lines.isEmpty { messages.append(Data(lines.joined(separator: "\n").utf8)) }
            lines = []
        }
        // A carriage return and newline form one character in Swift, so normalize first.
        let text = String(decoding: body, as: UTF8.self)
            .replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if line.isEmpty {
                finish()
            } else if line.hasPrefix("data:") {
                let value = line.dropFirst(5)
                lines.append(value.hasPrefix(" ") ? value.dropFirst() : value)
            }
        }
        finish()
        return messages
    }
}
