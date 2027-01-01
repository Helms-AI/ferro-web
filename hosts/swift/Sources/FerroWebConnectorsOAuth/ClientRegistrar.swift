import Foundation
import FerroWebConnectorsKit

public struct ClientRegistrationRequest: Sendable {
    public let providerID: String
    public let issuer: String
    /// `nil` for providers whose endpoints come from the catalog instead of discovery.
    public let metadata: AuthServerMetadata?
    public let clientName: String
    /// The redirect this sign-in uses.
    public let redirectURI: String
    /// Every redirect this app may use later, so one registration covers them all.
    public let acceptedRedirectURIs: [String]
    /// False for entries a person or project added. They may not use the client ID of a shared app.
    public let mayUseSharedApp: Bool

    public init(
        providerID: String, issuer: String, metadata: AuthServerMetadata?, clientName: String,
        redirectURI: String, acceptedRedirectURIs: [String], mayUseSharedApp: Bool
    ) {
        self.providerID = providerID
        self.issuer = issuer
        self.metadata = metadata
        self.clientName = clientName
        self.redirectURI = redirectURI
        self.acceptedRedirectURIs = acceptedRedirectURIs
        self.mayUseSharedApp = mayUseSharedApp
    }
}

/// One way for the app to get a client ID. Returns `nil` when that way does not apply to this service.
public protocol ClientRegistrar: Sendable {
    func identity(for request: ClientRegistrationRequest) async throws -> ClientIdentity?
}

/// Uses an app that was registered with the provider ahead of time.
public struct CatalogClientRegistrar: ClientRegistrar {
    private let apps: any OAuthAppDirectory

    public init(apps: any OAuthAppDirectory) {
        self.apps = apps
    }

    public func identity(for request: ClientRegistrationRequest) async throws -> ClientIdentity? {
        guard request.mayUseSharedApp, let app = try await apps.app(forProvider: request.providerID) else { return nil }
        return ClientIdentity(clientID: app.clientID, tokenAuth: app.brokerURL.map(TokenEndpointAuth.brokered) ?? .none)
    }
}

/// Uses the URL of a published client metadata document as the client ID.
public struct ClientMetadataDocumentRegistrar: ClientRegistrar {
    private let apps: any OAuthAppDirectory

    public init(apps: any OAuthAppDirectory) {
        self.apps = apps
    }

    public func identity(for request: ClientRegistrationRequest) async throws -> ClientIdentity? {
        guard request.metadata?.clientIDMetadataDocumentSupported == true,
              let url = try await apps.clientMetadataDocumentURL() else { return nil }
        return ClientIdentity(clientID: url.absoluteString, tokenAuth: .none)
    }
}

/// Registers the app with the authorization server (RFC 7591) and reuses the answer.
public struct DynamicClientRegistrar: ClientRegistrar {
    private let store: any ClientRegistrationStore
    private let transport: any HTTPTransport

    public init(store: any ClientRegistrationStore, transport: any HTTPTransport) {
        self.store = store
        self.transport = transport
    }

    public func identity(for request: ClientRegistrationRequest) async throws -> ClientIdentity? {
        guard let endpoint = request.metadata?.registrationEndpoint else { return nil }
        if let saved = store.registration(forIssuer: request.issuer), saved.isUsable(redirectURI: request.redirectURI) {
            return ClientIdentity(clientID: saved.clientID, tokenAuth: saved.clientAuth)
        }
        let record = try await register(request, at: endpoint)
        do {
            try store.saveRegistration(record)
        } catch {
            throw SignInFailure.couldNotSave
        }
        return ClientIdentity(clientID: record.clientID, tokenAuth: record.clientAuth)
    }

    private func register(_ request: ClientRegistrationRequest, at endpoint: URL) async throws -> ClientRegistrationRecord {
        var redirectURIs = request.acceptedRedirectURIs
        if !redirectURIs.contains(request.redirectURI) { redirectURIs.append(request.redirectURI) }

        var post = URLRequest(url: endpoint, timeoutInterval: 20)
        post.httpMethod = "POST"
        post.setValue("application/json", forHTTPHeaderField: "Content-Type")
        post.setValue("application/json", forHTTPHeaderField: "Accept")
        post.httpBody = try OAuthDiscovery.encodeDCRRequest(clientName: request.clientName, redirectURIs: redirectURIs)

        let reply: HTTPReply
        do {
            reply = try await transport.send(post)
        } catch let error as URLError where error.code != .cancelled {
            throw SignInFailure.discoveryFailed
        }
        guard reply.isSuccess, let answer = try? OAuthDiscovery.parseDCRResponse(data: reply.body) else {
            throw SignInFailure.registrationRefused
        }
        return ClientRegistrationRecord(
            issuer: request.issuer,
            clientID: answer.clientID,
            clientAuth: answer.tokenEndpointAuth,
            redirectURIs: redirectURIs,
            expiresAt: answer.clientSecretExpiresAt
        )
    }
}

/// Tries each registrar in order and uses the first that applies.
public struct RegistrarChain: Sendable {
    private let registrars: [any ClientRegistrar]

    public init(registrars: [any ClientRegistrar]) {
        self.registrars = registrars
    }

    /// Registered app, then client metadata document, then self-registration.
    public static func standard(
        apps: any OAuthAppDirectory,
        store: any ClientRegistrationStore,
        transport: any HTTPTransport
    ) -> RegistrarChain {
        RegistrarChain(registrars: [
            CatalogClientRegistrar(apps: apps),
            ClientMetadataDocumentRegistrar(apps: apps),
            DynamicClientRegistrar(store: store, transport: transport),
        ])
    }

    public func identity(for request: ClientRegistrationRequest) async throws -> ClientIdentity {
        var setupUnavailable = false
        for registrar in registrars {
            do {
                if let identity = try await registrar.identity(for: request) { return identity }
            } catch SignInFailure.setupUnavailable {
                // A service that registers the app itself does not need the setup, so keep trying.
                setupUnavailable = true
            }
        }
        throw setupUnavailable ? SignInFailure.setupUnavailable : SignInFailure.registrationRefused
    }
}
