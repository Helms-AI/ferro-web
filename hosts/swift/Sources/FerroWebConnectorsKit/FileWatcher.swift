import Foundation
import Darwin

/// Live directory/file watcher over `accounts.json` and `events.jsonl` in the connector state directory.
public final class ConnectorFileWatcher: @unchecked Sendable {
    private let queue = DispatchQueue(label: "ai.ferro.web.connectors.watcher")
    private var source: DispatchSourceFileSystemObject?
    private var directoryFD: Int32 = -1
    private let watchedDirectory: URL

    public init(directory: URL = FerroWebConnectorsInfo.defaultConfigDirectory()) {
        self.watchedDirectory = directory
    }

    deinit {
        stop()
    }

    public func start(onChange: @Sendable @escaping () -> Void) {
        stop()
        try? FileManager.default.createDirectory(at: watchedDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(watchedDirectory.path, O_EVTONLY)
        guard fd >= 0 else { return }
        directoryFD = fd
        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .attrib, .delete, .extend],
            queue: queue
        )
        src.setEventHandler {
            onChange()
        }
        src.setCancelHandler { [fd] in
            _ = Darwin.close(fd)
        }
        source = src
        src.resume()
    }

    public func stop() {
        if let src = source {
            source = nil
            directoryFD = -1
            src.cancel()
        } else if directoryFD >= 0 {
            let fd = directoryFD
            directoryFD = -1
            _ = Darwin.close(fd)
        }
    }
}
