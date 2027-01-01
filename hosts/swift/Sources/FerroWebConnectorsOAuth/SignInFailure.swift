import Foundation
import FerroWebConnectorsKit

/// Why a sign-in did not finish. Every case has a message for a person and a stable code for tools.
public enum SignInFailure: Error, LocalizedError, Equatable, Sendable {
    case policyDenied
    case browserDidNotOpen
    case cancelled
    case timedOut
    case denied(String)
    case stateMismatch
    case issuerMismatch
    case discoveryFailed
    case registrationRefused
    case tokenExchangeFailed(status: Int)
    case brokerUnavailable
    case planRequired
    case notOffered
    case setupUnavailable
    case couldNotSave

    public var code: String {
        switch self {
        case .policyDenied: return "policy_denied"
        case .browserDidNotOpen: return "browser_did_not_open"
        case .cancelled: return "cancelled"
        case .timedOut: return "timed_out"
        case .denied: return "denied"
        case .stateMismatch: return "state_mismatch"
        case .issuerMismatch: return "issuer_mismatch"
        case .discoveryFailed: return "discovery_failed"
        case .registrationRefused: return "registration_refused"
        case .tokenExchangeFailed: return "token_exchange_failed"
        case .brokerUnavailable: return "broker_unavailable"
        case .planRequired: return "plan_required"
        case .notOffered: return "not_offered"
        case .setupUnavailable: return "setup_unavailable"
        case .couldNotSave: return "could_not_save"
        }
    }

    public var errorDescription: String? {
        switch self {
        case .policyDenied: return "Your organization has locked this service."
        case .browserDidNotOpen: return "Your browser did not open. Try again."
        case .cancelled: return "Sign-in was cancelled."
        case .timedOut: return "Sign-in took too long. Try again."
        case .denied(let reason):
            let text = SecretRedactor.redact(reason).trimmingCharacters(in: CharacterSet(charactersIn: ". \n"))
            return "The service refused the sign-in: \(text)."
        case .stateMismatch: return "The browser reply did not match this sign-in. Try again."
        case .issuerMismatch: return "The reply came from a different sign-in service, so it was rejected."
        case .discoveryFailed: return "The service's sign-in details could not be found. Check your connection and try again."
        case .registrationRefused: return "The service did not accept this app. An administrator may need to allow it."
        case .tokenExchangeFailed(let status): return "The service did not complete the sign-in (HTTP \(status)). Try again."
        case .brokerUnavailable: return "Sign-in service unavailable. Try again later."
        case .planRequired: return "Your plan for this service does not include this access."
        case .notOffered: return "One-click sign-in is not available for this service."
        case .setupUnavailable: return "Sign-in setup unavailable. Connect to the internet and try again."
        case .couldNotSave: return "The sign-in could not be saved to Keychain. Unlock it and try again."
        }
    }
}
