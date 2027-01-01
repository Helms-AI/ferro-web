import Foundation
import FerroWebConnectorsOAuth

/// Plays the person's browser: visits the sign-in page and sends a real GET to the loopback address.
public final class FakeBrowser: BrowserOpening, @unchecked Sendable {
    public enum Behavior: Sendable {
        case approve
        case deny
        case tamperWithState
        case answerFromAnotherIssuer
        case omitIssuer
        case failToOpen
        case neverReturn
        /// Opens an idle connection and asks for the site icon first, as real browsers do.
        case probeThenApprove
    }

    private let server: FakeAuthorizationServer
    private let behavior: Behavior
    private let lock = NSLock()
    private var visited: [URL] = []

    public init(server: FakeAuthorizationServer, behavior: Behavior = .approve) {
        self.server = server
        self.behavior = behavior
    }

    public var openedURLs: [URL] { lock.withLock { visited } }

    public func open(_ url: URL) async -> Bool {
        lock.withLock { visited.append(url) }
        let query = FakeAuthorizationServer.query(of: url)
        let redirect = query["redirect_uri"] ?? ""
        let state = query["state"] ?? ""
        switch behavior {
        case .approve:
            visit(server.approve(url))
        case .deny:
            visit(FakeAuthorizationServer.redirect(redirect, [
                URLQueryItem(name: "error", value: "access_denied"), URLQueryItem(name: "state", value: state),
                URLQueryItem(name: "iss", value: FakeAuthorizationServer.issuer),
            ]))
        case .tamperWithState:
            visit(FakeAuthorizationServer.redirect(redirect, [
                URLQueryItem(name: "code", value: "stolen"), URLQueryItem(name: "state", value: "wrong"),
            ]))
        case .answerFromAnotherIssuer:
            visit(FakeAuthorizationServer.redirect(redirect, [
                URLQueryItem(name: "code", value: "stolen"), URLQueryItem(name: "state", value: state),
                URLQueryItem(name: "iss", value: "https://evil.example.com"),
            ]))
        case .omitIssuer:
            visit(FakeAuthorizationServer.redirect(redirect, [
                URLQueryItem(name: "code", value: "stolen"), URLQueryItem(name: "state", value: state),
            ]))
        case .failToOpen:
            return false
        case .neverReturn:
            break
        case .probeThenApprove:
            let target = server.approve(url)
            let icon = URL(string: "/favicon.ico", relativeTo: URL(string: redirect))
            Task {
                if let icon { _ = try? await URLSession.shared.data(from: icon.absoluteURL) }
                self.visit(target)
            }
        }
        return true
    }

    private func visit(_ url: URL?) {
        guard let url else { return }
        Task { _ = try? await URLSession.shared.data(from: url) }
    }
}
