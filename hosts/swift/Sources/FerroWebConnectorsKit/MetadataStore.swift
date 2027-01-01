import Foundation

public struct AccountsDocument: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let containsSecrets: Bool
    public var accounts: [AccountRecord]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case containsSecrets = "contains_secrets"
        case accounts
    }

    public init(schemaVersion: Int = 1, containsSecrets: Bool = false, accounts: [AccountRecord]) {
        self.schemaVersion = schemaVersion
        self.containsSecrets = containsSecrets
        self.accounts = accounts
    }
}

public struct GrantsDocument: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public var grants: [GrantRecord]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case grants
    }

    public init(schemaVersion: Int = 1, grants: [GrantRecord]) {
        self.schemaVersion = schemaVersion
        self.grants = grants
    }
}

public struct AccountConnection: Equatable, Sendable {
    public let account: AccountRecord
    public let isNew: Bool

    public init(account: AccountRecord, isNew: Bool) {
        self.account = account
        self.isNew = isNew
    }
}

/// Manages metadata-only `accounts.json` (0600), `grants.json` (0600), `events.jsonl`, `audit.jsonl`, and dead-letter entries.
public final class ConnectorMetadataStore: @unchecked Sendable {
    private let lock = NSLock()
    public let configDirectory: URL
    private let formatter = ISO8601DateFormatter()

    public var accountsURL: URL { configDirectory.appendingPathComponent("accounts.json") }
    public var grantsURL: URL { configDirectory.appendingPathComponent("grants.json") }
    public var eventsURL: URL { configDirectory.appendingPathComponent("events.jsonl") }
    public var auditURL: URL { configDirectory.appendingPathComponent("audit.jsonl") }
    public var refreshLockURL: URL { configDirectory.appendingPathComponent("refresh.lock") }

    public init(configDirectory: URL = FerroWebConnectorsInfo.defaultConfigDirectory()) {
        self.configDirectory = configDirectory
    }

    private func ensureDirectory() throws {
        let fm = FileManager.default
        try fm.createDirectory(at: configDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: configDirectory.path)
    }

    private func writeProtectedFile(_ data: Data, to url: URL) throws {
        try ensureDirectory()
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func appendJSONLine<T: Encodable>(_ value: T, to url: URL) throws {
        try ensureDirectory()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        var line = try encoder.encode(value)
        line.append(0x0A)
        let fm = FileManager.default
        if fm.fileExists(atPath: url.path),
           let handle = try? FileHandle(forWritingTo: url) {
            try handle.seekToEnd()
            try handle.write(contentsOf: line)
            try handle.close()
        } else {
            try line.write(to: url, options: .atomic)
        }
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    public func loadAccounts() -> [AccountRecord] {
        lock.lock(); defer { lock.unlock() }
        guard let data = try? Data(contentsOf: accountsURL),
              let doc = try? JSONDecoder().decode(AccountsDocument.self, from: data) else {
            return []
        }
        return doc.accounts
    }

    @discardableResult
    public func addAccount(
        providerID: String,
        label: String,
        authSource: String,
        makeDefault: Bool = false
    ) throws -> AccountRecord {
        if SecretRedactor.looksLikeSecret(providerID)
            || SecretRedactor.looksLikeSecret(label)
            || SecretRedactor.looksLikeSecret(authSource) {
            throw ConnectorKitError.secretRejectedFromMetadata("Raw secret material cannot be stored in accounts.json.")
        }
        lock.lock(); defer { lock.unlock() }
        var accounts = (try? Data(contentsOf: accountsURL))
            .flatMap { (try? JSONDecoder().decode(AccountsDocument.self, from: $0))?.accounts } ?? []
        let taken = Set(accounts.map(\.accountHandleID))
        var seq = UInt64(accounts.count + 1)
        var handle = try AccountHandleID.make(providerID: providerID, label: label, sequence: seq)
        while taken.contains(handle.value) {
            seq += 1
            handle = try AccountHandleID.make(providerID: providerID, label: label, sequence: seq)
        }
        let hasDefault = accounts.contains { $0.providerID == providerID && $0.isDefault }
        let shouldDefault = makeDefault || !hasDefault
        if shouldDefault {
            for idx in accounts.indices where accounts[idx].providerID == providerID {
                accounts[idx].isDefault = false
            }
        }
        let record = AccountRecord(
            accountHandleID: handle.value,
            providerID: providerID,
            label: label,
            isDefault: shouldDefault,
            status: .connected,
            authSource: authSource,
            updatedAt: formatter.string(from: Date())
        )
        accounts.append(record)
        let doc = AccountsDocument(accounts: accounts)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(doc)
        try writeProtectedFile(data, to: accountsURL)
        return record
    }

    /// Marks the account with this label as connected, and adds it first when there is none.
    public func connectAccount(providerID: String, label: String, authSource: String) throws -> AccountConnection {
        if let existing = loadAccounts().first(where: { $0.providerID == providerID && $0.label == label }) {
            try updateStatus(handleID: existing.accountHandleID, status: .connected)
            let updated = loadAccounts().first { $0.accountHandleID == existing.accountHandleID }
            return AccountConnection(account: updated ?? existing, isNew: false)
        }
        return AccountConnection(
            account: try addAccount(providerID: providerID, label: label, authSource: authSource), isNew: true
        )
    }

    public func setDefaultAccount(handleID: String) throws {
        lock.lock(); defer { lock.unlock() }
        var accounts = (try? Data(contentsOf: accountsURL))
            .flatMap { (try? JSONDecoder().decode(AccountsDocument.self, from: $0))?.accounts } ?? []
        guard let target = accounts.first(where: { $0.accountHandleID == handleID }) else { return }
        for idx in accounts.indices where accounts[idx].providerID == target.providerID {
            accounts[idx].isDefault = (accounts[idx].accountHandleID == handleID)
            accounts[idx].updatedAt = formatter.string(from: Date())
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try writeProtectedFile(try encoder.encode(AccountsDocument(accounts: accounts)), to: accountsURL)
    }

    public func updateStatus(handleID: String, status: AccountStatus) throws {
        lock.lock(); defer { lock.unlock() }
        var accounts = (try? Data(contentsOf: accountsURL))
            .flatMap { (try? JSONDecoder().decode(AccountsDocument.self, from: $0))?.accounts } ?? []
        guard let idx = accounts.firstIndex(where: { $0.accountHandleID == handleID }) else { return }
        accounts[idx].status = status
        accounts[idx].updatedAt = formatter.string(from: Date())
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try writeProtectedFile(try encoder.encode(AccountsDocument(accounts: accounts)), to: accountsURL)
    }

    public func removeAccount(handleID: String) throws {
        lock.lock(); defer { lock.unlock() }
        var accounts = (try? Data(contentsOf: accountsURL))
            .flatMap { (try? JSONDecoder().decode(AccountsDocument.self, from: $0))?.accounts } ?? []
        let removed = accounts.first { $0.accountHandleID == handleID }
        accounts.removeAll { $0.accountHandleID == handleID }
        if let removed, removed.isDefault, let next = accounts.firstIndex(where: { $0.providerID == removed.providerID }) {
            accounts[next].isDefault = true
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try writeProtectedFile(try encoder.encode(AccountsDocument(accounts: accounts)), to: accountsURL)
    }

    public func recordGrant(_ grant: GrantRecord) throws {
        lock.lock(); defer { lock.unlock() }
        var grants = (try? Data(contentsOf: grantsURL))
            .flatMap { (try? JSONDecoder().decode(GrantsDocument.self, from: $0))?.grants } ?? []
        grants.append(grant)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try writeProtectedFile(try encoder.encode(GrantsDocument(grants: grants)), to: grantsURL)
    }

    @discardableResult
    public func emitEvent(kind: String, providerID: String, accountHandleID: String, detail: String) throws -> ConnectorEvent {
        lock.lock(); defer { lock.unlock() }
        let ev = ConnectorEvent(
            id: UUID().uuidString,
            kind: SecretRedactor.redact(kind),
            providerID: SecretRedactor.redact(providerID),
            accountHandleID: SecretRedactor.redact(accountHandleID),
            detail: SecretRedactor.redact(detail),
            timestamp: formatter.string(from: Date())
        )
        try appendJSONLine(ev, to: eventsURL)
        return ev
    }

    public func appendAudit(category: String, detail: String) throws {
        lock.lock(); defer { lock.unlock() }
        let payload: [String: String] = [
            "id": UUID().uuidString,
            "timestamp": formatter.string(from: Date()),
            "category": SecretRedactor.redact(category),
            "detail": SecretRedactor.redact(detail),
        ]
        try appendJSONLine(payload, to: auditURL)
    }

    public func loadRecentEvents(limit: Int = 100) -> [ConnectorEvent] {
        lock.lock(); defer { lock.unlock() }
        guard let text = try? String(contentsOf: eventsURL, encoding: .utf8) else { return [] }
        let decoder = JSONDecoder()
        return text.split(whereSeparator: \.isNewline)
            .suffix(max(0, limit))
            .compactMap { line in
                line.data(using: .utf8).flatMap { try? decoder.decode(ConnectorEvent.self, from: $0) }
            }
    }
}

public actor DeadLetterSink {
    private var entries: [DeadLetterEntry] = []
    private let formatter = ISO8601DateFormatter()

    public init() {}

    public func enqueue(id: String, accountHandleID: String, reason: String) {
        entries.append(DeadLetterEntry(
            id: id,
            accountHandleID: SecretRedactor.redact(accountHandleID),
            reason: SecretRedactor.redact(reason),
            timestamp: formatter.string(from: Date())
        ))
    }

    public func pendingCount() -> Int { entries.count }

    public func pendingEntries() -> [DeadLetterEntry] { entries }

    public func drainAll() -> [DeadLetterEntry] {
        let copy = entries
        entries.removeAll()
        return copy
    }
}
