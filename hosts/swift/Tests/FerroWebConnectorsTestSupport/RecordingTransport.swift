import Foundation
import FerroWebConnectorsOAuth

/// Answers requests from a closure and keeps every request it saw. Never opens a network connection.
public final class RecordingTransport: HTTPTransport, @unchecked Sendable {
    public typealias Responder = @Sendable (URLRequest) async throws -> HTTPReply

    private let lock = NSLock()
    private var recorded: [URLRequest] = []
    private let respond: Responder

    public init(respond: @escaping Responder) {
        self.respond = respond
    }

    public var requests: [URLRequest] {
        lock.withLock { recorded }
    }

    public func send(_ request: URLRequest) async throws -> HTTPReply {
        lock.withLock { recorded.append(request) }
        return try await respond(request)
    }
}

extension HTTPReply {
    public static func json(_ text: String, status: Int = 200, headers: [String: String] = [:]) -> HTTPReply {
        HTTPReply(
            statusCode: status,
            headers: headers.merging(["Content-Type": "application/json"]) { given, _ in given },
            body: Data(text.utf8)
        )
    }
}

extension URLRequest {
    /// Decodes an `application/x-www-form-urlencoded` body the way a server does (`+` is a space).
    public var formFields: [String: String] {
        guard let body = httpBody else { return [:] }
        var fields: [String: String] = [:]
        for pair in String(decoding: body, as: UTF8.self).split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map {
                $0.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? ""
            }
            guard let name = parts.first else { continue }
            fields[name] = parts.count > 1 ? parts[1] : ""
        }
        return fields
    }
}
