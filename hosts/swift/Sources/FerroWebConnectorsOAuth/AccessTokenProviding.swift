import Foundation
import FerroWebConnectorsKit

/// Gives service clients a working access token, and renews it when needed.
public protocol AccessTokenProviding: Sendable {
    /// Throws an `AccessTokenFailure`.
    func accessToken(for account: AccountHandleID) async throws -> ZeroizingBuffer
    /// Call when the service rejected a token that had not expired.
    func renewedAccessToken(for account: AccountHandleID, replacing rejected: ZeroizingBuffer) async throws -> ZeroizingBuffer
    /// Call when the service also rejected the renewed token.
    func reportSignInExpired(for account: AccountHandleID) async
}

public enum AccessTokenFailure: String, Error, LocalizedError, Equatable, Codable, Sendable {
    case notConnected = "not_connected"
    case needsSignIn = "needs_sign_in"
    /// The service or network is down. The sign-in is kept.
    case temporarilyUnavailable = "temporarily_unavailable"
    /// The person signed in, but did not allow this much access.
    case scopeNotGranted = "scope_not_granted"

    public var errorDescription: String? {
        switch self {
        case .notConnected: return "This account is not connected."
        case .needsSignIn: return "The sign-in has expired. Connect the service again."
        case .temporarilyUnavailable: return "The service cannot be reached right now. Try again later."
        case .scopeNotGranted: return "This sign-in does not allow that access. Connect the service again to allow it."
        }
    }
}

public enum DisconnectOutcome: String, Equatable, Codable, Sendable {
    /// The service ended the session and this Mac forgot it.
    case revoked
    /// This Mac forgot the sign-in, but the service was not told or did not confirm.
    case removedOnThisMacOnly = "removed_on_this_mac_only"
    case wasNotConnected = "was_not_connected"
    /// The tokens are gone, but `accounts.json` could not be changed.
    case accountRecordNotRemoved = "account_record_not_removed"
}
