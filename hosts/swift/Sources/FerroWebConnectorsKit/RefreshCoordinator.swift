import Foundation
import Darwin

@_silgen_name("flock")
private func posixFlock(_ fd: Int32, _ operation: Int32) -> Int32

/// Actor-isolated single-flight refresh coordinator with POSIX `flock` (`refresh.lock`)
/// and immediate `invalid_grant` circuit breaker for rotating refresh tokens.
public actor RefreshCoordinator {
    public let lockFileURL: URL
    private var inFlight: [String: Task<ZeroizingBuffer, Error>] = [:]
    private var openCircuits: Set<String> = []
    private var generationByHandle: [String: UInt64] = [:]
    private var totalRotations: Int = 0

    public init(lockFileURL: URL = FerroWebConnectorsInfo.defaultConfigDirectory().appendingPathComponent("refresh.lock")) {
        self.lockFileURL = lockFileURL
    }

    public func isCircuitOpen(for handle: AccountHandleID) -> Bool {
        openCircuits.contains(handle.value)
    }

    public func rotationCount() -> Int {
        totalRotations
    }

    public func currentGeneration(for handle: AccountHandleID) -> UInt64 {
        generationByHandle[handle.value] ?? 0
    }

    public func resetCircuit(for handle: AccountHandleID) {
        openCircuits.remove(handle.value)
    }

    /// Ensures concurrent callers for the same `accountHandle` share one rotating refresh operation.
    /// If the operation throws `ConnectorKitError.refreshFailed("invalid_grant")`, trips the circuit open.
    public func refresh(
        accountHandle: AccountHandleID,
        perform: @Sendable @escaping () async throws -> ZeroizingBuffer
    ) async throws -> ZeroizingBuffer {
        if openCircuits.contains(accountHandle.value) {
            throw ConnectorKitError.circuitOpen("Token refresh paused after invalid_grant; sign in again.")
        }
        if let existing = inFlight[accountHandle.value] {
            let shared = try await existing.value
            return shared.withUnsafeBytes { ZeroizingBuffer(bytes: Array($0)) }
        }

        let lockURL = lockFileURL
        let task = Task<ZeroizingBuffer, Error> {
            let fd = try await Self.acquireFileLock(at: lockURL)
            defer { Self.releaseFileLock(fd) }
            return try await perform()
        }
        inFlight[accountHandle.value] = task
        defer { inFlight.removeValue(forKey: accountHandle.value) }

        do {
            let fresh = try await task.value
            totalRotations += 1
            generationByHandle[accountHandle.value] = (generationByHandle[accountHandle.value] ?? 0) + 1
            return fresh.withUnsafeBytes { ZeroizingBuffer(bytes: Array($0)) }
        } catch let err as ConnectorKitError {
            if case .refreshFailed(let msg) = err, msg.contains("invalid_grant") {
                openCircuits.insert(accountHandle.value)
            }
            throw err
        } catch {
            let safe = SecretRedactor.redact(error.localizedDescription)
            if safe.contains("invalid_grant") {
                openCircuits.insert(accountHandle.value)
            }
            throw ConnectorKitError.refreshFailed(safe)
        }
    }

    private static let lockPatience: TimeInterval = 60

    /// Polls instead of blocking, so a waiting refresh never holds the thread that the lock's owner needs to finish.
    private static func acquireFileLock(at url: URL) async throws -> Int32 {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(url.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else {
            throw ConnectorKitError.lockFailed("Could not open refresh.lock (\(errno)).")
        }
        let deadline = Date().addingTimeInterval(lockPatience)
        while posixFlock(fd, LOCK_EX | LOCK_NB) != 0 {
            let code = errno
            guard code == EWOULDBLOCK || code == EINTR, Date() < deadline else {
                Darwin.close(fd)
                throw ConnectorKitError.lockFailed("Could not acquire flock on refresh.lock (\(code)).")
            }
            do {
                try await Task.sleep(for: .milliseconds(10))
            } catch {
                Darwin.close(fd)
                throw error
            }
        }
        return fd
    }

    private static func releaseFileLock(_ fd: Int32) {
        _ = posixFlock(fd, LOCK_UN)
        _ = Darwin.close(fd)
    }
}
