import Foundation
import FerroWebConnectorsKit

/// A person's approval for one app to use one connected account.
public struct AppGrant: Equatable, Sendable {
    public let appID: String
    public let providerID: String
    public let account: AccountHandleID
    public let scopes: [String]
    public let approvedAt: Date

    public init(appID: String, providerID: String, account: AccountHandleID, scopes: [String], approvedAt: Date) {
        self.appID = appID
        self.providerID = providerID
        self.account = account
        self.scopes = scopes
        self.approvedAt = approvedAt
    }

    public func covers(_ request: LeaseRequest, account: AccountHandleID) -> Bool {
        appID == request.appID && providerID == request.providerID && self.account == account
            && Set(scopes).isSuperset(of: request.scopes)
    }

    /// Throws `.approvalRequired` unless one of the grants covers the request.
    public static func requireApproval(for request: LeaseRequest, account: AccountHandleID, in grants: [AppGrant]) throws {
        guard grants.contains(where: { $0.covers(request, account: account) }) else {
            throw ConnectorAccessFailure.approvalRequired
        }
    }
}

/// `grants.json` stores approvals as `GrantRecord`.
extension AppGrant {
    public init(record: GrantRecord) throws {
        guard let approvedAt = ISO8601DateFormatter().date(from: record.grantedAt) else {
            throw ConnectorAccessFailure.malformedMessage
        }
        self.init(
            appID: record.appID, providerID: record.providerID, account: try AccountHandleID(value: record.accountHandleID),
            scopes: record.scopes, approvedAt: approvedAt
        )
    }

    public var record: GrantRecord {
        GrantRecord(
            appID: appID, accountHandleID: account.value, providerID: providerID, scopes: scopes,
            grantedAt: ISO8601DateFormatter().string(from: approvedAt)
        )
    }
}
