import Foundation
import CryptoKit

public enum Ed25519CatalogVerifier {
    public static func verify(
        payloadData: Data,
        signatureBase64: String,
        trustedPublicKeysByID: [String: Curve25519.Signing.PublicKey],
        keyID: String
    ) -> Bool {
        guard let publicKey = trustedPublicKeysByID[keyID],
              let signature = Data(base64Encoded: signatureBase64) else {
            return false
        }
        return publicKey.isValidSignature(signature, for: payloadData)
    }
}

public struct FourLayerRegistry: Sendable {
    public let mdmPolicyURL: URL?
    public let officialCatalogURL: URL?
    public let configDirectory: URL
    public let projectRootURL: URL?
    public let trustedPublicKeys: [String: Curve25519.Signing.PublicKey]
    public let allowUnsignedOfficialCatalog: Bool

    public init(
        mdmPolicyURL: URL? = URL(fileURLWithPath: "/Library/Managed Preferences/ai.ferro.web.connectors.json"),
        officialCatalogURL: URL? = nil,
        configDirectory: URL = FerroWebConnectorsInfo.defaultConfigDirectory(),
        projectRootURL: URL? = nil,
        trustedPublicKeys: [String: Curve25519.Signing.PublicKey] = [:],
        allowUnsignedOfficialCatalog: Bool = false
    ) {
        self.mdmPolicyURL = mdmPolicyURL
        self.officialCatalogURL = officialCatalogURL
        self.configDirectory = configDirectory
        self.projectRootURL = projectRootURL
        self.trustedPublicKeys = trustedPublicKeys
        self.allowUnsignedOfficialCatalog = allowUnsignedOfficialCatalog
    }

    public func loadMergedProviders() throws -> [ProviderSpec] {
        let mdm = try loadLayer(url: mdmPolicyURL, layer: .enterpriseMDM)
        let official = try loadOfficialCatalogLayer()
        let userCustom = try loadCustomDirectoryLayer()
        let projectURL = projectRootURL?.appendingPathComponent(".ferro/connectors.json")
        let project = try loadLayer(url: projectURL, layer: .projectOverride)
        return Self.mergeLayers(mdm: mdm, official: official, userCustom: userCustom, project: project)
    }

    private func loadOfficialCatalogLayer() throws -> [ProviderSpec] {
        guard let url = officialCatalogURL,
              FileManager.default.fileExists(atPath: url.path) else {
            return []
        }
        let data = try Data(contentsOf: url)
        let doc = try JSONDecoder().decode(CatalogDocument.self, from: data)
        if let sig = doc.signature {
            if sig.status == "unsigned_dev_baseline" {
                guard allowUnsignedOfficialCatalog else {
                    throw ConnectorKitError.catalogVerificationFailed("Unsigned official catalog rejected.")
                }
            } else {
                let canonical = try Self.canonicalProvidersPayload(providers: doc.providers)
                let ok = Ed25519CatalogVerifier.verify(
                    payloadData: canonical,
                    signatureBase64: sig.value,
                    trustedPublicKeysByID: trustedPublicKeys,
                    keyID: sig.keyID
                )
                guard ok else {
                    throw ConnectorKitError.catalogVerificationFailed("Ed25519 catalog signature verification failed.")
                }
            }
        } else if !allowUnsignedOfficialCatalog {
            throw ConnectorKitError.catalogVerificationFailed("Official catalog is missing an Ed25519 signature.")
        }
        return doc.providers.map { spec in
            var copy = spec
            copy.sourceLayer = .signedOfficialCatalog
            return copy
        }
    }

    public static func canonicalProvidersPayload(providers: [ProviderSpec]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(providers)
    }

    private func loadLayer(url: URL?, layer: RegistryLayer) throws -> [ProviderSpec] {
        guard let url, FileManager.default.fileExists(atPath: url.path) else {
            return []
        }
        let data = try Data(contentsOf: url)
        let doc = try JSONDecoder().decode(CatalogDocument.self, from: data)
        return doc.providers.map { spec in
            var copy = spec
            copy.sourceLayer = layer
            return copy
        }
    }

    private func loadCustomDirectoryLayer() throws -> [ProviderSpec] {
        let customDir = configDirectory.appendingPathComponent("custom.d", isDirectory: true)
        let fm = FileManager.default
        guard fm.fileExists(atPath: customDir.path) else { return [] }
        let entries = try fm.contentsOfDirectory(at: customDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension.lowercased() == "json" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        var result: [ProviderSpec] = []
        for file in entries {
            let loaded = try loadLayer(url: file, layer: .userCustom)
            result.append(contentsOf: loaded)
        }
        return result
    }

    /// Precedence: MDM blocks cannot be lifted by lower layers. For allowed entries, Project > User > Official > MDM.
    public static func mergeLayers(
        mdm: [ProviderSpec],
        official: [ProviderSpec],
        userCustom: [ProviderSpec],
        project: [ProviderSpec]
    ) -> [ProviderSpec] {
        var order: [String] = []
        var table: [String: ProviderSpec] = [:]

        func apply(_ list: [ProviderSpec], isMDM: Bool, defaultLayer: RegistryLayer) {
            for var spec in list {
                if spec.sourceLayer == nil { spec.sourceLayer = defaultLayer }
                if let existing = table[spec.id] {
                    if existing.blockedByPolicy && !isMDM {
                        continue
                    }
                    table[spec.id] = spec
                } else {
                    order.append(spec.id)
                    table[spec.id] = spec
                }
            }
        }

        apply(mdm, isMDM: true, defaultLayer: .enterpriseMDM)
        apply(official, isMDM: false, defaultLayer: .signedOfficialCatalog)
        apply(userCustom, isMDM: false, defaultLayer: .userCustom)
        apply(project, isMDM: false, defaultLayer: .projectOverride)

        return order.compactMap { table[$0] }
    }
}
