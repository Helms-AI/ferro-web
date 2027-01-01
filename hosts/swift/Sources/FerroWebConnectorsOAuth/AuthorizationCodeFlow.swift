import Foundation
import FerroWebConnectorsKit

/// The one browser sign-in sequence: identify the app, open the browser, check the reply, exchange the code.
struct AuthorizationCodeFlow: Sendable {
    let registrars: RegistrarChain
    let registrations: any ClientRegistrationStore
    let tokenClients: any TokenEndpointClientProviding
    let browser: any BrowserOpening
    let makeReceiver: @Sendable () -> any AuthorizationRedirectReceiver
    let clientName: String
    let timeoutSeconds: TimeInterval
    let now: @Sendable () -> Date

    func run(_ plan: AuthorizationPlan, progress: SignInProgressHandler) async throws -> StoredGrant {
        let receiver = makeReceiver()
        defer { receiver.close() }
        let pkce: PKCEPair
        let state: String
        let redirectURI: String
        do {
            pkce = try PKCE.generate()
            state = try PKCE.generateState()
            redirectURI = try receiver.open(ports: plan.ports, allowAnyPort: plan.allowAnyPort)
        } catch {
            throw SignInFailure.browserDidNotOpen
        }

        progress(.registering)
        let client = try await identity(for: plan, redirectURI: redirectURI)
        try Task.checkCancellation()

        let authorizeURL: URL
        do {
            authorizeURL = try OAuthCallbackValidator.buildAuthorizationURL(
                authorizationEndpoint: plan.authorizationEndpoint, clientID: client.clientID, redirectURI: redirectURI,
                codeChallenge: pkce.challenge, state: state, resource: plan.resource,
                scope: plan.scopes.joined(separator: " "), extraParameters: plan.authorizeParameters
            )
        } catch {
            throw SignInFailure.discoveryFailed
        }
        progress(.waitingForBrowser(authorizeURL))
        guard await browser.open(authorizeURL) else { throw SignInFailure.browserDidNotOpen }

        let outcome = await receiver.receive(
            expectedState: state, expectedIssuer: plan.issuer,
            requireIssuer: plan.metadata?.authorizationResponseIssParameterSupported ?? false,
            timeoutSeconds: timeoutSeconds
        )
        try Task.checkCancellation()
        let callback: ValidatedOAuthCallback
        switch outcome {
        case .success(let accepted): callback = accepted
        case .failure(let error): throw Self.failure(for: error)
        }

        progress(.exchangingCode)
        let lease = try await exchange(callback.code, verifier: pkce.verifier, redirectURI: redirectURI, client: client, plan: plan)
        return StoredGrant(
            accessToken: lease.accessToken,
            refreshToken: lease.refreshToken,
            expiresAt: lease.expiry(from: now()),
            scope: lease.scope ?? plan.scopes.joined(separator: " "),
            issuer: plan.issuer,
            clientID: client.clientID,
            clientAuth: client.tokenAuth,
            resource: plan.resource,
            tokenEndpoint: plan.tokenEndpoint,
            revocationEndpoint: plan.revocationEndpoint
        )
    }

    private func identity(for plan: AuthorizationPlan, redirectURI: String) async throws -> ClientIdentity {
        let client = try await registrars.identity(for: ClientRegistrationRequest(
            providerID: plan.providerID, issuer: plan.issuer, metadata: plan.metadata, clientName: clientName,
            redirectURI: redirectURI, acceptedRedirectURIs: plan.ports.map(LoopbackCallbackServer.redirectURI(port:)),
            mayUseSharedApp: plan.mayUseSharedApp
        ))
        if plan.needsBroker {
            guard case .brokered = client.tokenAuth else { throw SignInFailure.setupUnavailable }
        }
        return client
    }

    private func exchange(
        _ code: String, verifier: String, redirectURI: String, client: ClientIdentity, plan: AuthorizationPlan
    ) async throws -> TokenLeaseResponse {
        do {
            return try await tokenClients.client(for: client.tokenAuth, providerID: plan.providerID).exchange(
                AuthorizationCodeExchange(
                    tokenEndpoint: plan.tokenEndpoint, client: client, code: ZeroizingBuffer(utf8String: code),
                    redirectURI: redirectURI, codeVerifier: ZeroizingBuffer(utf8String: verifier), resource: plan.resource
                )
            )
        } catch let failure as TokenEndpointFailure {
            if failure == .invalidClient {
                // The server forgot this registration. Dropping it lets the next attempt register again.
                registrations.removeRegistration(forIssuer: plan.issuer)
            }
            throw Self.failure(for: failure, client: client)
        }
    }

    private static func failure(for failure: TokenEndpointFailure, client: ClientIdentity) -> SignInFailure {
        var isBrokered = false
        if case .brokered = client.tokenAuth { isBrokered = true }
        switch failure {
        case .unreachable: return isBrokered ? .brokerUnavailable : .tokenExchangeFailed(status: 0)
        case .rejected(let status, _) where isBrokered && status >= 500: return .brokerUnavailable
        case .rejected(let status, _): return .tokenExchangeFailed(status: status)
        case .invalidGrant: return .tokenExchangeFailed(status: 400)
        case .invalidClient: return .tokenExchangeFailed(status: 401)
        case .malformedReply: return .tokenExchangeFailed(status: 200)
        }
    }

    private static func failure(for error: OAuthError) -> SignInFailure {
        switch error {
        case .stateMismatch, .duplicateQueryParameter, .invalidCallback, .loopbackAlreadyConsumed: return .stateMismatch
        case .issuerMismatch: return .issuerMismatch
        case .loopbackTimeout: return .timedOut
        case .providerError(let reason): return .denied(SecretRedactor.redact(reason))
        case .loopbackBindFailed: return .browserDidNotOpen
        default: return .discoveryFailed
        }
    }
}
