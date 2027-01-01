import Foundation

public enum ConnectorAgentContract {
    /// Raise this when a message changes in a way that older apps or agents cannot read.
    public static let version = 1
    public static let contractID = "@ferro/web-connectors-agent@1"
    public static let machServiceName = "ai.ferro.oauth.agent"
}

/// The XPC interface of the connector agent: one call that carries a versioned `AgentRequest` and returns an `AgentReply`.
///
/// The agent must identify the calling app from the XPC connection. `LeaseRequest.appID` is only what the app claims.
@objc public protocol ConnectorAgentProtocol {
    func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void)
}
