import XCTest
@testable import FerroWebConnectorsUI
@testable import FerroWebConnectorsKit
@testable import FerroWebConnectorsMobbin

private struct StubMobbinTransport: MobbinTransporting {
    func searchScreens(query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinScreen] { [] }
    func listFlows(query: MobbinSearchQuery, accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinFlow] { [] }
    func listCollections(accountHandle: AccountHandleID, mode: MobbinTransportMode) async throws -> [MobbinCollection] { [] }
}

final class FerroWebConnectorsUITests: XCTestCase {
    func testAddServiceDraftProvidesInlineValidationReason() {
        var draft = AddServiceDraft()
        XCTAssertNotNil(draft.validationReason)
        draft.serviceID = "linear"
        XCTAssertNotNil(draft.validationReason)
        draft.endpointURL = "https://mcp.linear.app"
        XCTAssertNil(draft.validationReason)
    }

    @MainActor
    func testViewsInstantiateCleanly() throws {
        let handle = try AccountHandleID.make(providerID: "mobbin", label: "work", sequence: 1)
        let manager = ConnectorsManagerView(
            providers: [ProviderSpec(id: "mobbin", displayName: "Mobbin", category: "design_reference")],
            accounts: [],
            onConnect: { _ in },
            onDisconnect: { _ in },
            onSetDefaultAccount: { _ in },
            onAddCustomService: { _, _ in }
        )
        XCTAssertNotNil(manager.body)

        let browser = MobbinReferenceBrowserView(
            client: MobbinClient(accountHandle: handle, transportMode: .mcpBridge, transport: StubMobbinTransport())
        )
        XCTAssertNotNil(browser.body)
    }
}
