import Foundation

public enum FerroWebConnectorsInfo {
    public static let version = "0.1.0"
    public static let contractID = "@ferro/web-connectors@1"
    public static let oauthContractID = "@ferro/web-connectors-oauth@1"
    public static let mcpContractID = "@ferro/web-connectors-mcp@1"
    public static let keychainService = "ai.ferro.web.connectors"
    public static let defaultConfigRelativePath = ".config/ferro/web/connectors"
    public static let defaultCacheRelativePath = ".cache/ferro/web/connectors"

    public static func defaultConfigDirectory(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL {
        if let override = environment["FERRO_WEB_CONNECTORS_DIR"], !override.isEmpty {
            return URL(fileURLWithPath: override, isDirectory: true)
        }
        return URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .appendingPathComponent(defaultConfigRelativePath, isDirectory: true)
    }
}
