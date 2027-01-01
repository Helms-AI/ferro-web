import Foundation

public protocol ProviderDirectory: Sendable {
    func provider(id: String) throws -> ProviderSpec?
}

extension FourLayerRegistry: ProviderDirectory {
    public func provider(id: String) throws -> ProviderSpec? {
        try loadMergedProviders().first { $0.id == id }
    }
}

public struct FixedProviderDirectory: ProviderDirectory {
    private let providers: [ProviderSpec]

    public init(_ providers: [ProviderSpec]) {
        self.providers = providers
    }

    public func provider(id: String) throws -> ProviderSpec? {
        providers.first { $0.id == id }
    }
}
