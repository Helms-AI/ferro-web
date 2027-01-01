import AppKit
import Foundation

public protocol BrowserOpening: Sendable {
    /// Returns false when no browser could show the page.
    func open(_ url: URL) async -> Bool
}

/// Opens the person's default browser, where they are usually signed in already.
public struct SystemBrowser: BrowserOpening {
    public init() {}

    @MainActor
    public func open(_ url: URL) async -> Bool {
        NSWorkspace.shared.open(url)
    }
}
