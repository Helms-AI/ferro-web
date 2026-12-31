import XCTest
import CryptoKit
@testable import FerroWebConnectorsKit

final class FerroWebConnectorsKitTests: XCTestCase {
    func testZeroizingBufferScrubsBytesAndRedactsDescription() {
        let buf = ZeroizingBuffer(utf8String: "sk-live-secret-token-42")
        XCTAssertEqual(buf.description, "<redacted>")
        XCTAssertFalse(buf.isZeroed)
        XCTAssertEqual(buf.exposeUTF8(), "sk-live-secret-token-42")

        buf.zeroize()
        XCTAssertTrue(buf.isWiped)
        XCTAssertTrue(buf.isZeroed)
        XCTAssertNil(buf.exposeUTF8())
        XCTAssertEqual(buf.description, "<wiped>")
    }

    func testSecretRedactorMasksKnownPatterns() {
        let raw = "Authorization: Bearer tok_12345 https://alice:pw99@api.example.com/v1 sk-ant-999 ghp_abc123 figd_xyz access_token=a1 refresh_token=r2"
        let clean = SecretRedactor.redact(raw)
        XCTAssertFalse(clean.contains("tok_12345"))
        XCTAssertFalse(clean.contains("pw99"))
        XCTAssertFalse(clean.contains("sk-ant-999"))
        XCTAssertFalse(clean.contains("ghp_abc123"))
        XCTAssertFalse(clean.contains("figd_xyz"))
        XCTAssertFalse(clean.contains("access_token=a1"))
        XCTAssertFalse(clean.contains("refresh_token=r2"))
        XCTAssertFalse(SecretRedactor.looksLikeSecret(clean))
    }

    func testFourLayerRegistryAndEd25519Verification() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("ferro-web-reg-\(UUID().uuidString)", isDirectory: true)
        let customDir = tmp.appendingPathComponent("custom.d", isDirectory: true)
        let projDir = tmp.appendingPathComponent("project/.ferro", isDirectory: true)
        try FileManager.default.createDirectory(at: customDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: projDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let key = Curve25519.Signing.PrivateKey()
        let providers = [
            ProviderSpec(id: "dropbox", displayName: "Dropbox", category: "cloud_storage"),
            ProviderSpec(id: "figma", displayName: "Figma Official", category: "design_system"),
        ]
        let canonical = try FourLayerRegistry.canonicalProvidersPayload(providers: providers)
        let sig = try key.signature(for: canonical).base64EncodedString()
        let officialDoc = CatalogDocument(
            signature: CatalogSignature(status: "signed", keyID: "official-1", value: sig),
            providers: providers
        )
        let officialURL = tmp.appendingPathComponent("official.json")
        try JSONEncoder().encode(officialDoc).write(to: officialURL)

        let mdmURL = tmp.appendingPathComponent("mdm.json")
        try JSONEncoder().encode(CatalogDocument(providers: [
            ProviderSpec(id: "dropbox", displayName: "Dropbox", blockedByPolicy: true),
        ])).write(to: mdmURL)

        let userURL = customDir.appendingPathComponent("01-user.json")
        try JSONEncoder().encode(CatalogDocument(providers: [
            ProviderSpec(id: "dropbox", displayName: "Dropbox Override", blockedByPolicy: false),
            ProviderSpec(id: "figma", displayName: "Figma User"),
        ])).write(to: userURL)

        let projectURL = projDir.appendingPathComponent("connectors.json")
        try JSONEncoder().encode(CatalogDocument(providers: [
            ProviderSpec(id: "linear", displayName: "Linear Project"),
        ])).write(to: projectURL)

        let registry = FourLayerRegistry(
            mdmPolicyURL: mdmURL,
            officialCatalogURL: officialURL,
            configDirectory: tmp,
            projectRootURL: tmp.appendingPathComponent("project", isDirectory: true),
            trustedPublicKeys: ["official-1": key.publicKey]
        )
        let merged = try registry.loadMergedProviders()
        XCTAssertEqual(merged.first(where: { $0.id == "dropbox" })?.blockedByPolicy, true)
        XCTAssertEqual(merged.first(where: { $0.id == "figma" })?.displayName, "Figma User")
        XCTAssertEqual(merged.first(where: { $0.id == "linear" })?.sourceLayer, .projectOverride)

        // Wrong key must fail closed
        let untrusted = FourLayerRegistry(
            mdmPolicyURL: mdmURL,
            officialCatalogURL: officialURL,
            configDirectory: tmp,
            trustedPublicKeys: ["official-1": Curve25519.Signing.PrivateKey().publicKey]
        )
        XCTAssertThrowsError(try untrusted.loadMergedProviders())
    }

    func testMetadataStore0600MultiAccountAndSecretRejection() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("ferro-web-meta-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let store = ConnectorMetadataStore(configDirectory: tmp)

        XCTAssertThrowsError(try store.addAccount(providerID: "github", label: "work", authSource: "ghp_secret_leak"))
        let work = try store.addAccount(providerID: "github", label: "work", authSource: "oauth_pkce", makeDefault: true)
        let personal = try store.addAccount(providerID: "github", label: "personal", authSource: "oauth_pkce", makeDefault: false)
        XCTAssertNotEqual(work.accountHandleID, personal.accountHandleID)

        let attrs = try FileManager.default.attributesOfItem(atPath: store.accountsURL.path)
        let posix = (attrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(posix, 0o600)

        try store.setDefaultAccount(handleID: personal.accountHandleID)
        let loaded = store.loadAccounts()
        XCTAssertEqual(loaded.first(where: { $0.isDefault })?.label, "personal")

        try store.emitEvent(kind: "connected", providerID: "github", accountHandleID: personal.accountHandleID, detail: "Bearer secret_999")
        let evs = store.loadRecentEvents()
        XCTAssertEqual(evs.count, 1)
        XCTAssertFalse(evs[0].detail.contains("secret_999"))
    }

    func testRefreshCoordinatorSingleFlightDedupAndInvalidGrantBreaker() async throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("ferro-web-ref-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let coordinator = RefreshCoordinator(lockFileURL: tmp.appendingPathComponent("refresh.lock"))
        let handle = try AccountHandleID.make(providerID: "figma", label: "work", sequence: 1)

        // Concurrent rotating refresh calls coalesce into exactly 1 refresh execution
        let results = try await withThrowingTaskGroup(of: String?.self) { group -> [String?] in
            for _ in 0..<5 {
                group.addTask {
                    let buf = try await coordinator.refresh(accountHandle: handle) {
                        try await Task.sleep(for: .milliseconds(40))
                        return ZeroizingBuffer(utf8String: "fresh_rotated_token")
                    }
                    defer { buf.zeroize() }
                    return buf.exposeUTF8()
                }
            }
            var out: [String?] = []
            for try await val in group { out.append(val) }
            return out
        }
        let rotCount = await coordinator.rotationCount()
        XCTAssertEqual(rotCount, 1)
        XCTAssertEqual(results.compactMap { $0 }.count, 5)

        // invalid_grant trips circuit breaker open immediately
        do {
            _ = try await coordinator.refresh(accountHandle: handle) {
                throw ConnectorKitError.refreshFailed("invalid_grant")
            }
            XCTFail("Expected invalid_grant failure")
        } catch {}

        let isOpen = await coordinator.isCircuitOpen(for: handle)
        XCTAssertTrue(isOpen)
        do {
            _ = try await coordinator.refresh(accountHandle: handle) {
                return ZeroizingBuffer(utf8String: "should_not_run")
            }
            XCTFail("Expected circuitOpen error")
        } catch let err as ConnectorKitError {
            if case .circuitOpen = err {} else { XCTFail("Unexpected error: \(err)") }
        }
    }

    func testFileWatcherReceivesEventUpdate() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("ferro-web-watch-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let store = ConnectorMetadataStore(configDirectory: tmp)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)

        let watcher = ConnectorFileWatcher(directory: tmp)
        let exp = expectation(description: "watcher fired")
        final class OnceFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var fired = false
            func trip() -> Bool {
                lock.lock(); defer { lock.unlock() }
                if fired { return false }
                fired = true
                return true
            }
        }
        let flag = OnceFlag()
        watcher.start {
            if flag.trip() { exp.fulfill() }
        }
        defer { watcher.stop() }

        _ = try store.addAccount(providerID: "mobbin", label: "work", authSource: "oauth_pkce")
        wait(for: [exp], timeout: 2.0)
    }
}
