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
    private var active: [String: ActiveSignIn] = [:]

    public init(environment: SignInEnvironment) {
        self.environment = environment
        planner = AuthorizationPlanner(apps: environment.apps, transport: environment.transport)
        flow = AuthorizationCodeFlow(
            registrars: .standard(
                apps: environment.apps, store: environment.registrations, transport: environment.transport
            ),
            registrations: environment.registrations,
            tokenClients: LiveTokenEndpointClients(transport: environment.transport),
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
}
