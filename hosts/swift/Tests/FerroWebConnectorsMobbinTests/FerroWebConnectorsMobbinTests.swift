import XCTest
@testable import FerroWebConnectorsMobbin
@testable import FerroWebConnectorsKit

private struct FakeMobbinTransport: MobbinTransporting {
    func searchScreens(query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinScreen] {
        [MobbinScreen(id: "scr_1", appName: "Linear", title: "\(query.query) (\(mode.rawValue))", platform: query.platform)]
    }

    func listFlows(query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinFlow] {
        [MobbinFlow(id: "flw_1", appName: "Linear", title: query.query, screenCount: 4)]
    }

    func listCollections(accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinCollection] {
        [MobbinCollection(id: "col_1", name: "Onboarding", itemCount: 12)]
    }
}

final class FerroWebConnectorsMobbinTests: XCTestCase {
    func testMobbinClientSupportsMCPAndOAuthModes() async throws {
        let handle = try AccountHandleID.make(providerID: "mobbin", label: "work", sequence: 1)
        let mcpClient = MobbinClient(accountHandle: handle, transportMode: .mcpBridge, transport: FakeMobbinTransport())
        let screens = try await mcpClient.searchScreens(MobbinSearchQuery(query: "pricing", platform: .web))
        XCTAssertEqual(screens.count, 1)
        XCTAssertTrue(screens[0].title.contains("mcp_bridge"))

        let oauthClient = MobbinClient(accountHandle: handle, transportMode: .oauthLease, transport: FakeMobbinTransport())
        let flows = try await oauthClient.listFlows(MobbinSearchQuery(query: "signup", platform: .ios))
        XCTAssertEqual(flows[0].screenCount, 4)

        let collections = try await oauthClient.listCollections()
        XCTAssertEqual(collections[0].name, "Onboarding")

        do {
            _ = try await mcpClient.searchScreens(MobbinSearchQuery(query: "   "))
            XCTFail("Expected emptyQuery error")
        } catch let err as MobbinClientError {
            XCTAssertEqual(err, .emptyQuery)
        }
    }
}
