import Foundation
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

/// Signs one person in to the app itself. Tokens stay in Keychain, and the profile in a private file in `folder`.
///
/// A person who signed in stays signed in through an outage. Only a clear answer from the service signs them out.
public actor AccountClient {
    private let service: AccountService
    private let transport: any HTTPTransport
    private let metadata: ConnectorMetadataStore
    private let coordinator: ConnectorSignInCoordinator
    private let profileURL: URL

    public init(
        service: AccountService, folder: URL, secrets: any SecretVault,
        transport: any HTTPTransport = URLSessionHTTPTransport(), browser: any BrowserOpening = SystemBrowser()
    ) {
        self.service = service
        self.transport = transport
        profileURL = folder.appendingPathComponent("profile.json")
        metadata = ConnectorMetadataStore(configDirectory: folder)
        coordinator = ConnectorSignInCoordinator(environment: SignInEnvironment(
            providers: FixedProviderDirectory([service.provider]),
            metadata: metadata,
            grants: KeychainGrantVault(secrets: secrets),
            registrations: KeychainClientRegistrationStore(secrets: secrets),
            apps: SingleApp(clientID: service.clientID),
            transport: transport,
            browser: browser,
            clientName: service.name
        ))
    }

    /// The last known state. Reads only this Mac.
    public func savedState() -> AccountState {
        guard let record, record.status != .needsReauth, let data = try? Data(contentsOf: profileURL),
              let profile = try? JSONDecoder().decode(AccountProfile.self, from: data) else { return .signedOut }
        return .signedIn(profile)
    }

    /// Asks the service whether the account still exists, and updates the profile.
    public func checkedState() async -> AccountState {
        guard savedState() != .signedOut else { return .signedOut }
        do {
            try save(try await fetchProfile())
        } catch AccountFailure.notSignedIn {
            await signOut()
        } catch {
            // An outage or a full disk. The saved state still holds.
        }
        return savedState()
    }

    /// Opens the browser and waits for the person. Throws a `SignInFailure` or an `AccountFailure`.
    public func signIn(progress: @escaping SignInProgressHandler = { _ in }) async throws -> AccountProfile {
        _ = try await coordinator.signIn(providerID: AccountService.providerID, progress: progress)
        do {
            let profile = try await fetchProfile()
            try save(profile)
            return profile
        } catch {
            await signOut()
            throw error as? AccountFailure ?? SignInFailure.couldNotSave
        }
    }

    public func cancelSignIn() async {
        await coordinator.cancel()
    }

    /// Forgets the person on this Mac whatever happens, and asks the service to end the session.
    public func signOut() async {
        try? FileManager.default.removeItem(at: profileURL)
        if let handle { _ = await coordinator.disconnect(handle) }
    }

    /// Deletes the account at the service, then signs out. Changes nothing when the service cannot be reached.
    public func deleteAccount() async throws {
        _ = try await request("DELETE")
        await signOut()
    }

    private var record: AccountRecord? {
        metadata.loadAccounts().first { $0.providerID == AccountService.providerID }
    }

    private var handle: AccountHandleID? {
        record.flatMap { try? AccountHandleID(value: $0.accountHandleID) }
    }

    private func fetchProfile() async throws -> AccountProfile {
        guard let profile = try? JSONDecoder().decode(AccountProfile.self, from: try await request("GET").body) else {
            throw AccountFailure.notReachable
        }
        return profile
    }

    private func save(_ profile: AccountProfile) throws {
        try JSONEncoder().encode(profile).write(to: profileURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: profileURL.path)
    }

    /// Renews a rejected token once. A second rejection means that the account or session is gone.
    private func request(_ method: String) async throws -> HTTPReply {
        guard let handle else { throw AccountFailure.notSignedIn }
        do {
            let token = try await coordinator.accessToken(for: handle)
            var reply = try await send(method, token: token)
            if reply.statusCode == 401 {
                reply = try await send(method, token: try await coordinator.renewedAccessToken(for: handle, replacing: token))
            }
            if reply.statusCode == 401 { throw AccountFailure.notSignedIn }
            guard reply.isSuccess else { throw AccountFailure.notReachable }
            return reply
        } catch AccessTokenFailure.needsSignIn, AccessTokenFailure.notConnected {
            throw AccountFailure.notSignedIn
        } catch let failure as AccountFailure {
            throw failure
        } catch {
            throw AccountFailure.notReachable
        }
    }

    private func send(_ method: String, token: ZeroizingBuffer) async throws -> HTTPReply {
        var request = URLRequest(url: service.accountURL, timeoutInterval: 15)
        request.httpMethod = method
        request.setValue("Bearer \(token.exposeUTF8() ?? "")", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        return try await transport.send(request)
    }
}

private struct SingleApp: OAuthAppDirectory {
    let clientID: String

    func app(forProvider providerID: String) async throws -> OAuthApp? {
        providerID == AccountService.providerID ? OAuthApp(clientID: clientID) : nil
    }

    func clientMetadataDocumentURL() async throws -> URL? { nil }
}
