import CryptoKit
import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// An in-memory OAuth provider, MCP sign-in host and token broker. Enforces PKCE, redirect, client and rotation rules.
public final class FakeAuthorizationServer: HTTPTransport, @unchecked Sendable {
    public struct Settings: Sendable {
        public var offersRegistration = true
        public var registrationStatus = 201
        public var sendsIssuer = true
        public var accessTokenLifetime: Int? = 3600
        public var issuesRefreshToken = true
        public var refreshDelay: Duration = .zero
        public var revokeStatus = 200
        public var isOffline = false
        public var brokerStatus: Int?
        public init() {}
    }

    private struct PendingCode {
        let challenge: String
        let redirectURI: String
        let clientID: String
        let resource: String?
    }

    public static let issuer = "https://auth.example.com"
    public static let serverURL = URL(string: "https://mcp.example.com/mcp")!
    public static let brokerURL = URL(string: "https://broker.example.com")!

    private let lock = NSLock()
    private var settings: Settings
    private var codes: [String: PendingCode] = [:]
    private var redirectsByClient: [String: [String]] = [:]
    private var liveRefreshTokens: Set<String> = []
    private var counter = 0
    private var log: [URLRequest] = []

    public init(settings: Settings = Settings()) {
        self.settings = settings
    }

    public func update(_ change: (inout Settings) -> Void) {
        lock.withLock { change(&settings) }
    }

    public var isOffline: Bool { lock.withLock { settings.isOffline } }

    public var requests: [URLRequest] { lock.withLock { log } }

    public func requests(to path: String) -> [URLRequest] {
        requests.filter { $0.url?.path == path }
    }

    public func refreshCount() -> Int {
        requests.filter { $0.formFields["grant_type"] == "refresh_token" }.count
    }

    /// Ends every session, the way a person does from the provider's own settings page.
    public func revokeEverything() {
        lock.withLock { liveRefreshTokens.removeAll() }
    }

    // MARK: Browser side

    /// What the consent page does when the person clicks "Allow". Returns the redirect back to the app.
    public func approve(_ authorizeURL: URL) -> URL? {
        let query = Self.query(of: authorizeURL)
        guard query["response_type"] == "code", query["code_challenge_method"] == "S256",
              let challenge = query["code_challenge"], !challenge.isEmpty,
              let clientID = query["client_id"], let redirectURI = query["redirect_uri"], let state = query["state"] else {
            return nil
        }
        return lock.withLock {
            if let registered = redirectsByClient[clientID], !registered.contains(redirectURI) { return nil }
            counter += 1
            let code = "code-\(counter)"
            codes[code] = PendingCode(
                challenge: challenge, redirectURI: redirectURI, clientID: clientID, resource: query["resource"]
            )
            var items = [URLQueryItem(name: "code", value: code), URLQueryItem(name: "state", value: state)]
            if settings.sendsIssuer { items.append(URLQueryItem(name: "iss", value: Self.issuer)) }
            return Self.redirect(redirectURI, items)
        }
    }

    static func redirect(_ base: String, _ items: [URLQueryItem]) -> URL? {
        var parts = URLComponents(string: base)
        parts?.queryItems = items
        return parts?.url
    }

    static func query(of url: URL) -> [String: String] {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        return Dictionary(items.map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
    }

    // MARK: Network side

    public func send(_ request: URLRequest) async throws -> HTTPReply {
        let (current, delay) = lock.withLock { () -> (Settings, Duration) in
            log.append(request)
            return (settings, settings.refreshDelay)
        }
        if current.isOffline { throw URLError(.notConnectedToInternet) }
        if request.formFields["grant_type"] == "refresh_token", delay > .zero { try await Task.sleep(for: delay) }
        let path = request.url?.path ?? ""
        switch path {
        case "/.well-known/oauth-protected-resource/mcp":
            return .json(#"{"resource":"\#(Self.serverURL)","authorization_servers":["\#(Self.issuer)"]}"#)
        case "/.well-known/oauth-authorization-server":
            let registration = current.offersRegistration ? #""registration_endpoint":"\#(Self.issuer)/register","# : ""
            return .json("""
            {"issuer":"\(Self.issuer)","authorization_endpoint":"\(Self.issuer)/authorize",\(registration)
            "token_endpoint":"\(Self.issuer)/token","revocation_endpoint":"\(Self.issuer)/revoke",
            "code_challenge_methods_supported":["S256"],
            "authorization_response_iss_parameter_supported":\(current.sendsIssuer)}
            """)
        case "/register":
            return register(request, status: current.registrationStatus)
        case "/token":
            return lock.withLock { issueTokens(request) }
        case "/revoke":
            return .json("", status: current.revokeStatus)
        case _ where request.url?.host == Self.brokerURL.host && path.hasPrefix("/v1/token/"):
            if let status = current.brokerStatus { return .json("{}", status: status) }
            return lock.withLock { issueTokens(request) }
        case _ where request.url?.host == Self.brokerURL.host && path.hasPrefix("/v1/revoke/"):
            return .json("", status: current.revokeStatus)
        default:
            return .json("{}", status: 404)
        }
    }

    private func register(_ request: URLRequest, status: Int) -> HTTPReply {
        struct Body: Decodable { let redirect_uris: [String] }
        guard (200...299).contains(status),
              let body = try? JSONDecoder().decode(Body.self, from: request.httpBody ?? Data()) else {
            return .json("{}", status: status)
        }
        return lock.withLock {
            counter += 1
            let clientID = "registered-\(counter)"
            redirectsByClient[clientID] = body.redirect_uris
            return .json(#"{"client_id":"\#(clientID)"}"#, status: status)
        }
    }

    private func issueTokens(_ request: URLRequest) -> HTTPReply {
        let form = request.formFields
        let refused = HTTPReply.json(#"{"error":"invalid_grant"}"#, status: 400)
        switch form["grant_type"] {
        case "authorization_code":
            guard let pending = codes.removeValue(forKey: form["code"] ?? "") else { return refused }
            let digest = SHA256.hash(data: Data((form["code_verifier"] ?? "").utf8))
            guard PKCE.base64URLEncode(Data(digest)) == pending.challenge,
                  form["redirect_uri"] == pending.redirectURI,
                  form["client_id"] == pending.clientID,
                  form["resource"] == pending.resource else { return refused }
        case "refresh_token":
            guard liveRefreshTokens.remove(form["refresh_token"] ?? "") != nil else { return refused }
        default:
            return .json(#"{"error":"unsupported_grant_type"}"#, status: 400)
        }
        counter += 1
        var fields = [#""access_token":"access-\#(counter)""#, #""token_type":"bearer""#]
        if settings.issuesRefreshToken {
            liveRefreshTokens.insert("refresh-\(counter)")
            fields.append(#""refresh_token":"refresh-\#(counter)""#)
        }
        if let lifetime = settings.accessTokenLifetime { fields.append(#""expires_in":\#(lifetime)"#) }
        return .json("{\(fields.joined(separator: ","))}")
    }
}
