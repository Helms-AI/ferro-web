import Foundation

public struct HTTPReply: Sendable {
    public let statusCode: Int
    public let headers: [String: String]
    public let body: Data

    public init(statusCode: Int, headers: [String: String], body: Data) {
        self.statusCode = statusCode
        self.headers = headers
        self.body = body
    }

    public var isSuccess: Bool { (200...299).contains(statusCode) }

    public func header(_ name: String) -> String? {
        headers.first { $0.key.caseInsensitiveCompare(name) == .orderedSame }?.value
    }
}

/// The only way the sign-in engine reaches the network. Tests replace it with a fake server.
public protocol HTTPTransport: Sendable {
    func send(_ request: URLRequest) async throws -> HTTPReply
}

/// Live transport. Keeps no cookies or cache, and never carries a code, token or secret to a redirect target.
public struct URLSessionHTTPTransport: HTTPTransport {
    private static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.urlCache = nil
        return URLSession(configuration: configuration, delegate: RedirectGuard(), delegateQueue: nil)
    }()

    public init() {}

    public func send(_ request: URLRequest) async throws -> HTTPReply {
        let (data, response) = try await Self.session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }
        var headers: [String: String] = [:]
        for (name, value) in http.allHeaderFields {
            if let name = name as? String, let value = value as? String { headers[name] = value }
        }
        return HTTPReply(statusCode: http.statusCode, headers: headers, body: data)
    }
}

final class RedirectGuard: NSObject, URLSessionTaskDelegate {
    static func mayFollow(from original: URLRequest, to target: URLRequest) -> Bool {
        (original.httpMethod ?? "GET") == "GET"
            && original.value(forHTTPHeaderField: "Authorization") == nil
            && target.url?.scheme?.lowercased() == "https"
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        let allowed = task.originalRequest.map { Self.mayFollow(from: $0, to: request) } ?? false
        completionHandler(allowed ? request : nil)
    }
}
