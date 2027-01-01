import Foundation

/// Waits for the browser to come back from the sign-in page. Serves one sign-in.
public protocol AuthorizationRedirectReceiver: Sendable {
    /// Starts listening and returns the redirect address. Tries `ports` in order, then any free port if allowed.
    func open(ports: [UInt16], allowAnyPort: Bool) throws -> String
    func receive(
        expectedState: String, expectedIssuer: String?, requireIssuer: Bool, timeoutSeconds: TimeInterval
    ) async -> Result<ValidatedOAuthCallback, OAuthError>
    func close()
}

extension LoopbackCallbackServer: AuthorizationRedirectReceiver {
    public func open(ports: [UInt16], allowAnyPort: Bool) throws -> String {
        Self.redirectURI(port: try start(callbackPorts: ports, allowAnyPort: allowAnyPort))
    }

    public func receive(
        expectedState: String, expectedIssuer: String?, requireIssuer: Bool, timeoutSeconds: TimeInterval
    ) async -> Result<ValidatedOAuthCallback, OAuthError> {
        await waitForCallback(
            expectedState: expectedState, expectedIssuer: expectedIssuer,
            requireIssuer: requireIssuer, timeoutSeconds: timeoutSeconds
        )
    }

    public func close() {
        stop()
    }
}
