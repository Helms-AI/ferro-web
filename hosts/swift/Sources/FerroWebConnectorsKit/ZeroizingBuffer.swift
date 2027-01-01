import Foundation
import Darwin

/// Memory-safe secret buffer that scrubs its backing bytes with `memset_s` on explicit zeroization and deinit.
public final class ZeroizingBuffer: CustomStringConvertible, CustomDebugStringConvertible, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [UInt8]
    private var wiped = false

    public init(bytes: [UInt8]) {
        self.storage = bytes
    }

    public convenience init(utf8String: String) {
        self.init(bytes: Array(utf8String.utf8))
    }

    public convenience init(data: Data) {
        self.init(bytes: Array(data))
    }

    deinit {
        zeroize()
    }

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return storage.count
    }

    public var isEmpty: Bool {
        lock.lock(); defer { lock.unlock() }
        return storage.isEmpty
    }

    public var isWiped: Bool {
        lock.lock(); defer { lock.unlock() }
        return wiped
    }

    public var isZeroed: Bool {
        lock.lock(); defer { lock.unlock() }
        return storage.allSatisfy { $0 == 0 }
    }

    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        lock.lock(); defer { lock.unlock() }
        return try storage.withUnsafeBytes(body)
    }

    /// Reads the secret as UTF-8 only while active; returns empty string once zeroized.
    public func exposeUTF8() -> String? {
        lock.lock(); defer { lock.unlock() }
        guard !wiped else { return nil }
        return String(decoding: storage, as: UTF8.self)
    }

    /// Non-elidable memory scrub via `memset_s`.
    public func zeroize() {
        lock.lock(); defer { lock.unlock() }
        guard !storage.isEmpty else {
            wiped = true
            return
        }
        storage.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress, raw.count > 0 else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
        wiped = true
    }

    public var description: String {
        isWiped ? "<wiped>" : "<redacted>"
    }

    public var debugDescription: String {
        description
    }
}

extension ZeroizingBuffer: CustomReflectable {
    /// Hides the backing bytes from `dump` and other reflection-based printing.
    public var customMirror: Mirror {
        Mirror(self, children: EmptyCollection<Mirror.Child>())
    }
}
