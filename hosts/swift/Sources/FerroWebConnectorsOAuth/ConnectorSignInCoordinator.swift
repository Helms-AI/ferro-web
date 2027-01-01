import Foundation
import FerroWebConnectorsKit

/// What the coordinator works with. The defaults are the live Keychain, network and browser.
public struct SignInEnvironment: Sendable {
    public let providers: any ProviderDirectory
    public let metadata: ConnectorMetadataStore
    public let grants: any GrantVault
    public let registrations: any ClientRegistrationStore
    public let apps: any OAuthAppDirectory
    public let transport: any HTTPTransport
    public let browser: any BrowserOpening
    public let makeReceiver: @Sendable () -> any AuthorizationRedirectReceiver
    /// The app name a person sees on the consent page.
    public let clientName: String
    public let timeoutSeconds: TimeInterval
    public let now: @Sendable () -> Date

    public init(
        providers: any ProviderDirectory,
        metadata: ConnectorMetadataStore = ConnectorMetadataStore(),
        grants: any GrantVault = KeychainGrantVault(),
        registrations: any ClientRegistrationStore = KeychainClientRegistrationStore(),
        apps: any OAuthAppDirectory = NoOAuthApps(),
        transport: any HTTPTransport = URLSessionHTTPTransport(),
        browser: any BrowserOpening = SystemBrowser(),
        makeReceiver: @escaping @Sendable () -> any AuthorizationRedirectReceiver = { LoopbackCallbackServer() },
        clientName: String = "Ferro",
        timeoutSeconds: TimeInterval = 300,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.providers = providers
        self.metadata = metadata
        self.grants = grants
        self.registrations = registrations
        self.apps = apps
        self.transport = transport
        self.browser = browser
        self.makeReceiver = makeReceiver
        self.clientName = clientName
        self.timeoutSeconds = timeoutSeconds
        self.now = now
    }
}

/// The single entry point for signing in to services.
public actor ConnectorSignInCoordinator {
    private struct ActiveSignIn {
        let id: UUID
        let task: Task<StoredGrant, Error>
    }

    public static let defaultLabel = "default"

    private let environment: SignInEnvironment
    private let planner: AuthorizationPlanner
    private let flow: AuthorizationCodeFlow
    private let tokenClients: any TokenEndpointClientProviding
    private let refreshes: RefreshCoordinator
    private var active: [String: ActiveSignIn] = [:]

    public init(environment: SignInEnvironment) {
        self.environment = environment
        planner = AuthorizationPlanner(apps: environment.apps, transport: environment.transport)
        let tokenClients = LiveTokenEndpointClients(transport: environment.transport)
        self.tokenClients = tokenClients
        refreshes = RefreshCoordinator(lockFileURL: environment.metadata.refreshLockURL)
        flow = AuthorizationCodeFlow(
            registrars: .standard(
                apps: environment.apps, store: environment.registrations, transport: environment.transport
            ),
            registrations: environment.registrations,
            tokenClients: tokenClients,
            browser: environment.browser,
            makeReceiver: environment.makeReceiver,
            clientName: environment.clientName,
            timeoutSeconds: environment.timeoutSeconds,
            now: environment.now
        )
    }

    /// Opens the browser, waits for the person and saves the sign-in. Throws a `SignInFailure`.
    ///
    /// Signing in again with the same label replaces the saved sign-in of that account.
    /// A second call for the same service cancels the first.
    public func signIn(
        providerID: String,
        label: String = ConnectorSignInCoordinator.defaultLabel,
        progress: @escaping SignInProgressHandler = { _ in }
    ) async throws -> AccountRecord {
        guard let provider = try? environment.providers.provider(id: providerID) else { throw SignInFailure.notOffered }
        guard !provider.blockedByPolicy else { throw SignInFailure.policyDenied }

        active[providerID]?.task.cancel()
        let attempt = ActiveSignIn(id: UUID(), task: Task { [planner, flow] in
            let plan = try await planner.plan(for: provider, progress: progress)
            try Task.checkCancellation()
            return try await flow.run(plan, progress: progress)
        })
        active[providerID] = attempt
        defer { if active[providerID]?.id == attempt.id { active[providerID] = nil } }

        let grant: StoredGrant
        do {
            grant = try await withTaskCancellationHandler {
                try await attempt.task.value
            } onCancel: {
                attempt.task.cancel()
            }
        } catch {
            if attempt.task.isCancelled { throw SignInFailure.cancelled }
            throw error as? SignInFailure ?? SignInFailure.discoveryFailed
        }
        guard !attempt.task.isCancelled else { throw SignInFailure.cancelled }

        let account = try save(grant, provider: provider, label: label)
        progress(.connected)
        return account
    }

    /// Stops a sign-in that is waiting for the browser. Without a provider, stops all of them.
    public func cancel(providerID: String? = nil) {
        for (id, attempt) in active where providerID == nil || id == providerID {
            attempt.task.cancel()
        }
    }

    private func save(_ grant: StoredGrant, provider: ProviderSpec, label: String) throws -> AccountRecord {
        let metadata = environment.metadata
        do {
            let connection = try metadata.connectAccount(
                providerID: provider.id, label: label, authSource: provider.signIn?.kind.rawValue ?? "oauth"
            )
            do {
                try environment.grants.storeGrant(grant, for: AccountHandleID(value: connection.account.accountHandleID))
            } catch {
                if connection.isNew { try? metadata.removeAccount(handleID: connection.account.accountHandleID) }
                throw error
            }
            _ = try? metadata.emitEvent(
                kind: "connected", providerID: provider.id, accountHandleID: connection.account.accountHandleID, detail: label
            )
            return connection.account
        } catch {
            throw SignInFailure.couldNotSave
        }
    }

    // MARK: Access tokens

    /// A token is renewed this long before it expires, so it does not run out during a request.
    private static let renewalMargin: TimeInterval = 60

    public func accessToken(for account: AccountHandleID) async throws -> ZeroizingBuffer {
        try await currentGrant(for: account).accessToken
    }

    public func renewedAccessToken(for account: AccountHandleID, replacing rejected: ZeroizingBuffer) async throws -> ZeroizingBuffer {
        let grant = try savedGrant(for: account)
        guard grant.accessToken.exposeUTF8() == rejected.exposeUTF8() else { return grant.accessToken }
        return try await renew(grant, account: account).accessToken
    }

    public func reportSignInExpired(for account: AccountHandleID) {
        markNeedsSignIn(account)
    }

    /// Every connected account, without tokens.
    public func accounts() -> [AccountRecord] {
        environment.metadata.loadAccounts()
    }

    /// Lends the account's access token for at most `maximumLifetime` seconds. Throws an `AccessTokenFailure`.
    public func lease(
        for account: AccountHandleID, scopes: [String], maximumLifetime: TimeInterval = 300
    ) async throws -> AccessTokenLease {
        let grant = try await currentGrant(for: account)
        if let granted = grant.scope, !StoredGrant.scopeSet(granted).isSuperset(of: scopes) {
            throw AccessTokenFailure.scopeNotGranted
        }
        guard let providerID = record(for: account)?.providerID else { throw AccessTokenFailure.notConnected }
        return AccessTokenLease(
            providerID: providerID, account: account, accessToken: grant.accessToken, scopes: scopes,
            tokenExpiresAt: grant.expiresAt, maximumLifetime: maximumLifetime, now: environment.now()
        )
    }

    /// The saved grant, renewed first when its access token is about to expire.
    private func currentGrant(for account: AccountHandleID) async throws -> StoredGrant {
        let grant = try savedGrant(for: account)
        let now = environment.now()
        guard let expiresAt = grant.expiresAt, expiresAt <= now.addingTimeInterval(Self.renewalMargin) else { return grant }
        if grant.refreshToken == nil, expiresAt > now { return grant }
        return try await renew(grant, account: account)
    }

    private func savedGrant(for account: AccountHandleID) throws -> StoredGrant {
        guard let record = record(for: account) else { throw AccessTokenFailure.notConnected }
        guard record.status != .needsReauth else { throw AccessTokenFailure.needsSignIn }
        do {
            // A locked Keychain also answers "no item", so a missing grant does not change the account's status.
            guard let grant = try environment.grants.loadGrant(for: account) else { throw AccessTokenFailure.needsSignIn }
            return grant
        } catch is GrantVaultError {
            markNeedsSignIn(account)
            throw AccessTokenFailure.needsSignIn
        }
    }

    private func renew(_ stale: StoredGrant, account: AccountHandleID) async throws -> StoredGrant {
        guard stale.refreshToken != nil, let providerID = record(for: account)?.providerID else {
            markNeedsSignIn(account)
            throw AccessTokenFailure.needsSignIn
        }
        // The account is connected, so an open breaker is left over from before the person signed in again.
        await refreshes.resetCircuit(for: account)
        do {
            _ = try await refreshes.refresh(accountHandle: account) {
                try await self.exchangeRefreshToken(replacing: stale, account: account, providerID: providerID)
            }
        } catch ConnectorKitError.refreshFailed(let reason) where reason.contains("invalid_grant") {
            markNeedsSignIn(account)
            throw AccessTokenFailure.needsSignIn
        } catch ConnectorKitError.circuitOpen {
            throw AccessTokenFailure.needsSignIn
        } catch {
            guard record(for: account) != nil else { throw AccessTokenFailure.notConnected }
            throw AccessTokenFailure.temporarilyUnavailable
        }
        return try savedGrant(for: account)
    }

    /// Runs while `refresh.lock` is held.
    private func exchangeRefreshToken(
        replacing stale: StoredGrant, account: AccountHandleID, providerID: String
    ) async throws -> ZeroizingBuffer {
        let grant = try savedGrant(for: account)
        // Another process can have renewed the grant while this one waited for the lock.
        guard grant.accessToken.exposeUTF8() == stale.accessToken.exposeUTF8() else { return grant.accessToken }
        guard let refreshToken = grant.refreshToken else { throw AccessTokenFailure.needsSignIn }
        let lease: TokenLeaseResponse
        do {
            lease = try await tokenClients.client(for: grant.clientAuth, providerID: providerID).refresh(RefreshTokenExchange(
                tokenEndpoint: grant.tokenEndpoint, client: grant.client, refreshToken: refreshToken, resource: grant.resource
            ))
        } catch TokenEndpointFailure.invalidGrant, TokenEndpointFailure.invalidClient {
            throw ConnectorKitError.refreshFailed("invalid_grant")
        }
        // The person can have disconnected during the request. Saving now would bring the account back.
        guard record(for: account) != nil else { throw AccessTokenFailure.notConnected }
        let renewed = grant.renewed(with: lease, now: environment.now())
        try environment.grants.storeGrant(renewed, for: account)
        return renewed.accessToken
    }

    private func record(for account: AccountHandleID) -> AccountRecord? {
        environment.metadata.loadAccounts().first { $0.accountHandleID == account.value }
    }

    private func markNeedsSignIn(_ account: AccountHandleID) {
        guard let record = record(for: account), record.status != .needsReauth else { return }
        try? environment.metadata.updateStatus(handleID: account.value, status: .needsReauth)
        _ = try? environment.metadata.emitEvent(
            kind: "needs_sign_in", providerID: record.providerID, accountHandleID: account.value, detail: record.label
        )
    }

    // MARK: Disconnect

    /// Removes the sign-in from this Mac whatever happens, and asks the service to end the session.
    public func disconnect(_ account: AccountHandleID) async -> DisconnectOutcome {
        guard let record = record(for: account) else {
            environment.grants.deleteGrant(for: account)
            return .wasNotConnected
        }
        let grant = (try? environment.grants.loadGrant(for: account)) ?? nil
        // Local removal comes first, so a slow or dead service cannot leave the sign-in usable here.
        environment.grants.deleteGrant(for: account)
        var recordRemoved = true
        do {
            try environment.metadata.removeAccount(handleID: account.value)
            _ = try? environment.metadata.emitEvent(
                kind: "disconnected", providerID: record.providerID, accountHandleID: account.value, detail: record.label
            )
        } catch {
            recordRemoved = false
        }
        var revoked = false
        if let grant { revoked = await revoke(grant, providerID: record.providerID) }
        guard recordRemoved else { return .accountRecordNotRemoved }
        return revoked ? .revoked : .removedOnThisMacOnly
    }

    private func revoke(_ grant: StoredGrant, providerID: String) async -> Bool {
        let endpoint: URL
        if let declared = grant.revocationEndpoint {
            endpoint = declared
        } else if case .brokered(let broker) = grant.clientAuth {
            endpoint = broker
        } else {
            return false
        }
        do {
            try await tokenClients.client(for: grant.clientAuth, providerID: providerID).revoke(TokenRevocation(
                revocationEndpoint: endpoint, client: grant.client,
                token: grant.refreshToken ?? grant.accessToken,
                kind: grant.refreshToken == nil ? .accessToken : .refreshToken
            ))
            return true
        } catch {
            return false
        }
    }
}

extension ConnectorSignInCoordinator: AccessTokenProviding {}

extension StoredGrant {
    var client: ClientIdentity { ClientIdentity(clientID: clientID, tokenAuth: clientAuth) }
}
