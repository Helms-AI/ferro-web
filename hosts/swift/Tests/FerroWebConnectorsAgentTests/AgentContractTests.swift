import XCTest
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth
@testable import FerroWebConnectorsAgent

/// The agent ships separately from the apps, so these exact bytes are a promise. Change them only with a new version.
final class AgentContractTests: XCTestCase {
    private let account = AccountRecord(
        accountHandleID: "acct_mobbin_default_1", providerID: "mobbin", label: "default", isDefault: true,
        status: .connected, authSource: "mcp_authorization", updatedAt: "2026-12-31T00:00:00Z"
    )

    func testTheContractIsVersion1() {
        XCTAssertEqual(ConnectorAgentContract.version, 1)
        XCTAssertEqual(ConnectorAgentContract.contractID, "@ferro/web-connectors-agent@1")
        XCTAssertEqual(
            NSStringFromSelector(#selector(ConnectorAgentProtocol.handle(_:reply:))), "handle:reply:"
        )
    }

    func testRequestsKeepTheirShape() throws {
        let handle = try AccountHandleID(value: "acct_mobbin_default_1")
        let cases: [(AgentCommand, String)] = [
            (.hello, #"{"command":"hello","contract_version":1}"#),
            (.list, #"{"command":"list","contract_version":1}"#),
            (.connect(providerID: "mobbin"), #"{"command":"connect","contract_version":1,"provider_id":"mobbin"}"#),
            (.disconnect(account: handle), #"{"account_handle_id":"acct_mobbin_default_1","command":"disconnect","contract_version":1}"#),
            (.lease(LeaseRequest(providerID: "mobbin", scopes: ["openid"], appID: "com.example.app")),
             #"{"app_id":"com.example.app","command":"lease","contract_version":1,"provider_id":"mobbin","scopes":["openid"]}"#),
        ]
        for (command, text) in cases {
            let request = AgentRequest(command: command)
            XCTAssertEqual(String(decoding: try AgentMessageCoder.encode(request), as: UTF8.self), text)
            XCTAssertEqual(try AgentMessageCoder.decode(AgentRequest.self, from: Data(text.utf8)), request)
        }
    }

    func testRepliesKeepTheirShape() throws {
        let record = #"{"account_handle_id":"acct_mobbin_default_1","auth_source":"mcp_authorization","is_default":true,"label":"default","provider_id":"mobbin","status":"connected","updated_at":"2026-12-31T00:00:00Z"}"#
        let lease = AccessTokenLease(
            providerID: "mobbin", account: try AccountHandleID(value: "acct_mobbin_default_1"),
            accessToken: ZeroizingBuffer(utf8String: "at"), scopes: ["openid"], tokenExpiresAt: Date(timeIntervalSince1970: 100),
            maximumLifetime: 50, now: Date(timeIntervalSince1970: 0)
        )
        let cases: [(AgentAnswer, String)] = [
            (.ready, #"{"answer":"ready","contract_version":1}"#),
            (.account(account), #"{"account":\#(record),"answer":"account","contract_version":1}"#),
            (.accounts([account]), #"{"accounts":[\#(record)],"answer":"accounts","contract_version":1}"#),
            (.disconnected(.revoked), #"{"answer":"disconnected","contract_version":1,"outcome":"revoked"}"#),
            (.lease(lease), #"{"answer":"lease","contract_version":1,"lease":{"access_token":"at","account_handle_id":"acct_mobbin_default_1","expires_at":50,"provider_id":"mobbin","scopes":["openid"],"token_expires_at":100}}"#),
            (.failure(.approvalRequired), #"{"answer":"failure","contract_version":1,"failure":{"code":"approval_required","message":"Approve this app before it can use the account."}}"#),
        ]
        for (answer, text) in cases {
            XCTAssertEqual(String(decoding: try AgentMessageCoder.encode(AgentReply(answer: answer)), as: UTF8.self), text)
            let back = try AgentMessageCoder.decode(AgentReply.self, from: Data(text.utf8))
            XCTAssertEqual(String(decoding: try AgentMessageCoder.encode(back), as: UTF8.self), text)
        }
    }

    func testFailuresSurviveTheTrip() throws {
        let failures: [ConnectorAccessFailure] = [
            .agentUnavailable, .agentStoppedResponding, .unsupportedAgentVersion, .approvalRequired, .malformedMessage,
            .access(.needsSignIn), .access(.notConnected), .access(.scopeNotGranted),
            .signIn(code: "plan_required", message: "Your plan for this service does not include this access."),
        ]
        for failure in failures {
            let data = try AgentMessageCoder.encode(AgentReply(answer: .failure(failure)))
            guard case .failure(let back) = try AgentMessageCoder.decode(AgentReply.self, from: data).answer else {
                return XCTFail("\(failure)")
            }
            XCTAssertEqual(back, failure)
        }
    }

    func testAnAppNeedsItsOwnApproval() throws {
        let handle = try AccountHandleID(value: "acct_mobbin_default_1")
        let grant = AppGrant(
            appID: "com.example.app", providerID: "mobbin", account: handle, scopes: ["openid"],
            approvedAt: Date(timeIntervalSince1970: 0)
        )
        func check(_ app: String, _ scopes: [String], _ grants: [AppGrant]) -> ConnectorAccessFailure? {
            do {
                try AppGrant.requireApproval(
                    for: LeaseRequest(providerID: "mobbin", scopes: scopes, appID: app), account: handle, in: grants
                )
                return nil
            } catch { return error as? ConnectorAccessFailure }
        }
        XCTAssertNil(check("com.example.app", ["openid"], [grant]))
        XCTAssertNil(check("com.example.app", [], [grant]))
        XCTAssertEqual(check("com.example.app", ["openid", "write"], [grant]), .approvalRequired)
        XCTAssertEqual(check("com.other.app", ["openid"], [grant]), .approvalRequired)
        XCTAssertEqual(check("com.example.app", ["openid"], []), .approvalRequired)
        XCTAssertEqual(try AppGrant(record: grant.record), grant)
    }
}
