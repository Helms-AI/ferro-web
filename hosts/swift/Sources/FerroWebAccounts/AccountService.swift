import Foundation
import FerroWebConnectorsKit

/// A sign-in service that an app uses for its own accounts. This library ships none: the host app names it.
public struct AccountService: Equatable, Sendable {
    public let name: String
    public let issuer: URL
    public let authorizeURL: URL
    public let tokenURL: URL
    public let revocationURL: URL
    /// `GET` describes the signed-in person. `DELETE` removes their account.
    public let accountURL: URL
    public let clientID: String
    public let scopes: [String]
    /// Sent once, with the sign-in, so the service can record which version a person signed up with.
    public let appVersion: String?

    public init(
        name: String, issuer: URL, authorizeURL: URL, tokenURL: URL, revocationURL: URL, accountURL: URL,
        clientID: String, scopes: [String], appVersion: String?
    ) {
        self.name = name
        self.issuer = issuer
        self.authorizeURL = authorizeURL
        self.tokenURL = tokenURL
        self.revocationURL = revocationURL
        self.accountURL = accountURL
        self.clientID = clientID
        self.scopes = scopes
        self.appVersion = appVersion
    }

    /// A service with the usual addresses below its issuer.
    public init(name: String, issuer: URL, clientID: String, scopes: [String], appVersion: String?) {
        let token = issuer.appending(path: "oauth/token")
        self.init(
            name: name, issuer: issuer, authorizeURL: issuer.appending(path: "authorize"), tokenURL: token,
            revocationURL: token, accountURL: issuer.appending(path: "v1/account"),
            clientID: clientID, scopes: scopes, appVersion: appVersion
        )
    }

    static let providerID = "account"

    var provider: ProviderSpec {
        ProviderSpec(
            id: Self.providerID, displayName: name, category: "account", issuer: issuer.absoluteString,
            signIn: .publicClient(PublicClientSignIn(
                authorizeURL: authorizeURL, tokenURL: tokenURL, revocationURL: revocationURL, scopes: scopes,
                authorizeParameters: appVersion.map { [AuthorizeParameter(name: "app_version", value: $0)] } ?? [],
                redirect: .loopbackAnyPort
            )),
            sourceLayer: .signedOfficialCatalog
        )
    }
}

public struct AccountProfile: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let email: String?
    /// Where the person signed in, such as `github`.
    public let provider: String

    public init(id: String, name: String, email: String?, provider: String) {
        self.id = id
        self.name = name
        self.email = email
        self.provider = provider
    }
}

public enum AccountState: Equatable, Sendable {
    case signedOut
    case signedIn(AccountProfile)

    public var profile: AccountProfile? {
        if case .signedIn(let profile) = self { return profile }
        return nil
    }
}

public enum AccountFailure: String, Error, LocalizedError, Equatable, Sendable {
    case notReachable = "not_reachable"
    case notSignedIn = "not_signed_in"

    public var errorDescription: String? {
        switch self {
        case .notReachable: return "The account service cannot be reached right now. Try again later."
        case .notSignedIn: return "You are not signed in."
        }
    }
}
