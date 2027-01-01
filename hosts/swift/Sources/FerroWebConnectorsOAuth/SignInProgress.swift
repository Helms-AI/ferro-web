import Foundation

public enum SignInProgress: Equatable, Sendable {
    case discovering
    case registering
    /// The page is open. The host can offer the address again if the browser window was lost.
    case waitingForBrowser(URL)
    case exchangingCode
    case connected
}

public typealias SignInProgressHandler = @Sendable (SignInProgress) -> Void
