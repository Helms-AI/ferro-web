import CryptoKit
import Foundation
import FerroWebConnectorsKit

/// The registered OAuth apps of the host, as its signed config lists them. Holds public values only.
public struct OAuthAppConfig: Equatable, Sendable {
    public struct App: Equatable, Sendable {
        public let providerID: String
        public let clientID: String
        public let usesBroker: Bool
        public let redirectPorts: [UInt16]
    }

    public static let schemaVersion = 1

    public let issuedAt: Date
    public let expiresAt: Date
    public let brokerURL: URL?
    public let clientMetadataDocumentURL: URL?
    public let apps: [App]
}

extension OAuthAppConfig.App: Decodable {
    private enum CodingKeys: String, CodingKey {
        case providerID = "provider_id"
        case clientID = "client_id"
        case usesBroker = "uses_broker"
        case redirectPorts = "redirect_ports"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        providerID = try c.decode(String.self, forKey: .providerID)
        clientID = try c.decode(String.self, forKey: .clientID)
        usesBroker = try c.decodeIfPresent(Bool.self, forKey: .usesBroker) ?? false
        redirectPorts = try c.decodeIfPresent([UInt16].self, forKey: .redirectPorts) ?? []
    }
}

extension OAuthAppConfig: Decodable {
    private enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case brokerURL = "broker_url"
        case clientMetadataDocumentURL = "client_metadata_document_url"
        case apps
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard try c.decode(Int.self, forKey: .schemaVersion) == Self.schemaVersion else {
            throw DecodingError.dataCorruptedError(forKey: .schemaVersion, in: c, debugDescription: "Unknown schema version.")
        }
        issuedAt = Date(timeIntervalSince1970: try c.decode(Double.self, forKey: .issuedAt))
        expiresAt = Date(timeIntervalSince1970: try c.decode(Double.self, forKey: .expiresAt))
        brokerURL = try c.decodeIfPresent(String.self, forKey: .brokerURL)
            .map { try OAuthDiscovery.validateURL($0, allowLoopbackHTTP: false) }
        clientMetadataDocumentURL = try c.decodeIfPresent(String.self, forKey: .clientMetadataDocumentURL)
            .map { try OAuthDiscovery.validateURL($0, allowLoopbackHTTP: false) }
        apps = try c.decode([App].self, forKey: .apps)
    }
}

/// The config as it travels: the exact signed bytes in base64, and an Ed25519 signature over those bytes.
struct SignedOAuthAppConfig: Decodable {
    let payload: Data
    let signature: CatalogSignature

    /// Returns `nil` unless a trusted key signed exactly this payload.
    static func verifiedConfig(
        in data: Data, trustedPublicKeys: [String: Curve25519.Signing.PublicKey]
    ) -> OAuthAppConfig? {
        guard let envelope = try? JSONDecoder().decode(SignedOAuthAppConfig.self, from: data),
              envelope.signature.algorithm == "ed25519",
              Ed25519CatalogVerifier.verify(
                  payloadData: envelope.payload, signatureBase64: envelope.signature.value,
                  trustedPublicKeysByID: trustedPublicKeys, keyID: envelope.signature.keyID
              ) else { return nil }
        return try? JSONDecoder().decode(OAuthAppConfig.self, from: envelope.payload)
    }
}
