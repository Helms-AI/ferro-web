import Foundation
import Darwin

/// RFC 8252 hardened loopback callback server (`127.0.0.1:0` with optional `callbackPorts` fallback).
/// Enforces single-use consumption, HTML escaping, and strict CSP headers.
public final class LoopbackCallbackServer: @unchecked Sendable {
    public static let contentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"

    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var assignedPort: UInt16 = 0
    private var consumed = false

    public init() {}

    deinit {
        stop()
    }

    public var redirectURI: String? {
        lock.lock(); defer { lock.unlock() }
        guard assignedPort > 0 else { return nil }
        return "http://127.0.0.1:\(assignedPort)/oauth/callback"
    }

    public func start(callbackPorts: [UInt16] = []) throws -> UInt16 {
        lock.lock(); defer { lock.unlock() }
        if listenFD >= 0 && assignedPort > 0 { return assignedPort }
        consumed = false

        var lastErrno: Int32 = 0
        for candidate in callbackPorts + [0] {
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                lastErrno = errno
                continue
            }
            var reuse: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = in_port_t(candidate).bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

            let bindRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if bindRes != 0 {
                lastErrno = errno
                Darwin.close(fd)
                continue
            }
            guard Darwin.listen(fd, 2) == 0 else {
                lastErrno = errno
                Darwin.close(fd)
                continue
            }
            var boundAddr = sockaddr_in()
            var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let nameRes = withUnsafeMutablePointer(to: &boundAddr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.getsockname(fd, sockPtr, &boundLen)
                }
            }
            guard nameRes == 0 else {
                lastErrno = errno
                Darwin.close(fd)
                continue
            }
            listenFD = fd
            assignedPort = UInt16(bigEndian: boundAddr.sin_port)
            return assignedPort
        }
        throw OAuthError.loopbackBindFailed("Could not bind loopback callback socket (errno \(lastErrno)).")
    }

    public func stop() {
        lock.lock()
        let fd = listenFD
        listenFD = -1
        assignedPort = 0
        lock.unlock()
        if fd >= 0 { Darwin.close(fd) }
    }

    public func waitForCallback(
        expectedState: String,
        expectedIssuer: String? = nil,
        requireIssuer: Bool = false,
        timeoutSeconds: TimeInterval = 180
    ) async -> Result<ValidatedOAuthCallback, OAuthError> {
        let fd: Int32 = {
            lock.lock(); defer { lock.unlock() }
            if consumed { return -2 }
            return listenFD
        }()
        if fd == -2 { return .failure(.loopbackAlreadyConsumed) }
        guard fd >= 0 else {
            return .failure(.loopbackBindFailed("Callback server is not running."))
        }

        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            if Task.isCancelled {
                stop()
                return .failure(.invalidCallback("Authorization cancelled."))
            }
            let accepted = await Task.detached(priority: .userInitiated) { () -> Int32 in
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                guard Darwin.poll(&pfd, 1, 100) > 0 else { return -1 }
                return Darwin.accept(fd, nil, nil)
            }.value
            if accepted < 0 { continue }

            let alreadyConsumed: Bool = lock.withLock {
                let prev = consumed
                consumed = true
                return prev
            }
            defer {
                Darwin.close(accepted)
                stop()
            }
            if alreadyConsumed {
                Self.sendHTTP(clientFD: accepted, status: "409 Conflict", title: "Link Already Used", message: "This authorization callback has already been processed.")
                return .failure(.loopbackAlreadyConsumed)
            }
            return Self.handleClient(
                clientFD: accepted,
                expectedState: expectedState,
                expectedIssuer: expectedIssuer,
                requireIssuer: requireIssuer
            )
        }
        stop()
        return .failure(.loopbackTimeout)
    }

    public static func renderHTTPResponse(status: String, title: String, message: String) -> Data {
        let safeTitle = escapeHTML(title)
        let safeMessage = escapeHTML(message)
        let body = """
        <!doctype html>
        <html><head><meta charset="utf-8"><title>\(safeTitle)</title>
        <style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0b0d12;color:#f1f5f9;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
        .card{background:#131720;border:1px solid #272e3f;border-radius:10px;padding:28px 32px;max-width:440px;text-align:center}
        h1{font-size:18px;margin:0 0 10px}p{font-size:13.5px;color:#a1adbf;line-height:1.5;margin:0}</style></head>
        <body><div class="card"><h1>\(safeTitle)</h1><p>\(safeMessage)</p></div></body></html>
        """
        let bodyData = Data(body.utf8)
        let headers = [
            "HTTP/1.1 \(status)",
            "Content-Type: text/html; charset=utf-8",
            "Content-Security-Policy: \(contentSecurityPolicy)",
            "X-Content-Type-Options: nosniff",
            "Cache-Control: no-store",
            "Content-Length: \(bodyData.count)",
            "Connection: close",
            "",
            "",
        ].joined(separator: "\r\n")
        var response = Data(headers.utf8)
        response.append(bodyData)
        return response
    }

    private static func handleClient(
        clientFD: Int32,
        expectedState: String,
        expectedIssuer: String?,
        requireIssuer: Bool
    ) -> Result<ValidatedOAuthCallback, OAuthError> {
        var buffer = [UInt8](repeating: 0, count: 8192)
        let n = Darwin.recv(clientFD, &buffer, buffer.count, 0)
        guard n > 0 else {
            sendHTTP(clientFD: clientFD, status: "400 Bad Request", title: "Invalid Request", message: "No callback data received.")
            return .failure(.invalidCallback("Empty loopback callback request."))
        }
        let text = String(decoding: buffer.prefix(n), as: UTF8.self)
        guard let firstLine = text.split(whereSeparator: \.isNewline).first else {
            sendHTTP(clientFD: clientFD, status: "400 Bad Request", title: "Invalid Request", message: "Malformed HTTP callback.")
            return .failure(.invalidCallback("Malformed HTTP callback."))
        }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2,
              let comps = URLComponents(string: "http://127.0.0.1\(parts[1])") else {
            sendHTTP(clientFD: clientFD, status: "400 Bad Request", title: "Invalid Callback", message: "Could not parse callback URL.")
            return .failure(.invalidCallback("Could not parse callback URL."))
        }
        do {
            let validated = try OAuthCallbackValidator.validate(
                queryItems: comps.queryItems ?? [],
                expectedState: expectedState,
                expectedIssuer: expectedIssuer,
                requireIssuer: requireIssuer
            )
            sendHTTP(
                clientFD: clientFD,
                status: "200 OK",
                title: "Authorization Complete",
                message: "You can close this browser tab and return to your app."
            )
            return .success(validated)
        } catch let err as OAuthError {
            sendHTTP(
                clientFD: clientFD,
                status: "400 Bad Request",
                title: "Authorization Failed",
                message: err.errorDescription ?? "Verification failed."
            )
            return .failure(err)
        } catch {
            sendHTTP(clientFD: clientFD, status: "400 Bad Request", title: "Authorization Failed", message: "Verification failed.")
            return .failure(.invalidCallback("Verification failed."))
        }
    }

    private static func sendHTTP(clientFD: Int32, status: String, title: String, message: String) {
        let data = renderHTTPResponse(status: status, title: title, message: message)
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let written = Darwin.send(clientFD, base.advanced(by: sent), raw.count - sent, 0)
                if written <= 0 { break }
                sent += written
            }
        }
    }

    private static func escapeHTML(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }
}
