import XCTest
@testable import FerroWebConnectorsKit

final class RefreshLockTests: XCTestCase {
    /// Waiting for the lock must not hold a thread, or enough waiting accounts stop the one that owns the lock.
    func testManyAccountsCanRefreshAtTheSameTime() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ferro-web-lock-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let coordinator = RefreshCoordinator(lockFileURL: directory.appendingPathComponent("refresh.lock"))
        let count = ProcessInfo.processInfo.activeProcessorCount * 3
        let finished = expectation(description: "all refreshed")
        finished.expectedFulfillmentCount = count
        for index in 0..<count {
            let handle = try AccountHandleID.make(providerID: "p", label: "n", sequence: UInt64(index))
            Task {
                let token = try? await coordinator.refresh(accountHandle: handle) {
                    try await Task.sleep(for: .milliseconds(1))
                    return ZeroizingBuffer(utf8String: "t")
                }
                if token != nil { finished.fulfill() }
            }
        }
        await fulfillment(of: [finished], timeout: 20)
    }
}
