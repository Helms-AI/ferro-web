import Foundation

/// The official catalog compiled into the library, so an app needs no catalog file to offer sign-in.
///
/// Keep `json` identical to `catalog/providers.json`. A test compares the two.
public enum EmbeddedProviderCatalog {
    public static func document() throws -> CatalogDocument {
        try JSONDecoder().decode(CatalogDocument.self, from: Data(json.utf8))
    }

    public static func providers() throws -> [ProviderSpec] {
        try document().providers.map { spec in
            var official = spec
            official.sourceLayer = .signedOfficialCatalog
            return official
        }
    }

    static let json = #"""
    {
      "schema_version": 1,
      "catalog_version": "0.2.0",
      "keychain_service": "ai.ferro.web.connectors",
      "signature": {
        "algorithm": "ed25519",
        "status": "unsigned_dev_baseline",
        "key_id": "",
        "value": ""
      },
      "providers": [
        {
          "id": "mobbin",
          "display_name": "Mobbin",
          "category": "design_reference",
          "auth_kind": "oauth_pkce_or_mcp",
          "portal_url": "https://mobbin.com",
          "issuer": "https://mobbin.com",
          "authorize_url": "",
          "token_url": "",
          "scopes": ["openid"],
          "mcp_match_hints": ["mobbin"],
          "callback_ports": [47821, 47822, 47823],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "mcp_authorization",
            "server_url": "https://api.mobbin.com/mcp",
            "scopes": ["openid"]
          }
        },
        {
          "id": "figma",
          "display_name": "Figma",
          "category": "design_system",
          "auth_kind": "oauth_pkce_or_mcp",
          "portal_url": "https://www.figma.com",
          "issuer": "https://www.figma.com",
          "authorize_url": "https://www.figma.com/oauth",
          "token_url": "https://api.figma.com/v1/oauth/token",
          "scopes": ["file_content:read"],
          "mcp_match_hints": ["figma"],
          "callback_ports": [47821, 47822, 47823],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "brokered_client",
            "authorize_url": "https://www.figma.com/oauth",
            "token_url": "https://api.figma.com/v1/oauth/token",
            "scopes": ["file_content:read"],
            "redirect": { "policy": "loopback_fixed_ports", "ports": [47821, 47822, 47823] }
          }
        },
        {
          "id": "claude-design",
          "display_name": "Claude Design",
          "category": "design_system",
          "auth_kind": "oauth_pkce_or_mcp",
          "portal_url": "https://claude.ai/design",
          "issuer": "https://claude.ai",
          "authorize_url": "",
          "token_url": "",
          "scopes": ["design:read"],
          "mcp_match_hints": ["claude", "anthropic"],
          "callback_ports": [],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "delegated_cli",
            "tool": "claude"
          }
        },
        {
          "id": "github",
          "display_name": "GitHub",
          "category": "code_hosting",
          "auth_kind": "oauth_pkce_or_device",
          "portal_url": "https://github.com",
          "issuer": "https://github.com",
          "authorize_url": "https://github.com/login/oauth/authorize",
          "token_url": "https://github.com/login/oauth/access_token",
          "device_authorize_url": "https://github.com/login/device/code",
          "scopes": ["read:user", "repo"],
          "mcp_match_hints": ["github"],
          "callback_ports": [],
          "supports_device_flow": true,
          "supports_workload_identity": true,
          "sign_in": {
            "kind": "brokered_client",
            "authorize_url": "https://github.com/login/oauth/authorize",
            "token_url": "https://github.com/login/oauth/access_token",
            "scopes": ["read:user", "repo"],
            "redirect": { "policy": "loopback_any_port" }
          }
        },
        {
          "id": "linear",
          "display_name": "Linear",
          "category": "issue_tracking",
          "auth_kind": "oauth_pkce_or_mcp",
          "portal_url": "https://linear.app",
          "issuer": "https://linear.app",
          "authorize_url": "https://linear.app/oauth/authorize",
          "token_url": "https://api.linear.app/oauth/token",
          "scopes": ["read"],
          "mcp_match_hints": ["linear"],
          "callback_ports": [47821, 47822, 47823],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "mcp_authorization",
            "server_url": "https://mcp.linear.app/mcp",
            "scopes": ["read"]
          }
        },
        {
          "id": "jira",
          "display_name": "Jira",
          "category": "issue_tracking",
          "auth_kind": "oauth_pkce_or_mcp",
          "portal_url": "https://www.atlassian.com/software/jira",
          "issuer": "https://auth.atlassian.com",
          "authorize_url": "https://auth.atlassian.com/authorize",
          "token_url": "https://auth.atlassian.com/oauth/token",
          "scopes": ["offline_access", "read:me", "read:account", "read:jira:agent-interface", "search:jira:agent-interface"],
          "mcp_match_hints": ["jira", "atlassian"],
          "callback_ports": [47821, 47822, 47823],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "mcp_authorization",
            "server_url": "https://mcp.atlassian.com/v2/mcp",
            "scopes": ["offline_access", "read:me", "read:account", "read:jira:agent-interface", "search:jira:agent-interface"]
          }
        },
        {
          "id": "notion",
          "display_name": "Notion",
          "category": "knowledge_base",
          "auth_kind": "oauth_pkce_or_mcp",
          "portal_url": "https://www.notion.so",
          "issuer": "https://api.notion.com",
          "authorize_url": "https://api.notion.com/v1/oauth/authorize",
          "token_url": "https://api.notion.com/v1/oauth/token",
          "scopes": [],
          "mcp_match_hints": ["notion"],
          "callback_ports": [47821, 47822, 47823],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "mcp_authorization",
            "server_url": "https://mcp.notion.com/mcp",
            "scopes": []
          }
        },
        {
          "id": "canva",
          "display_name": "Canva",
          "category": "design_system",
          "auth_kind": "oauth_pkce",
          "portal_url": "https://www.canva.com",
          "issuer": "https://www.canva.com",
          "authorize_url": "https://www.canva.com/api/oauth/authorize",
          "token_url": "https://api.canva.com/rest/v1/oauth/token",
          "scopes": ["design:meta:read", "asset:read", "profile:read"],
          "mcp_match_hints": ["canva"],
          "callback_ports": [47821, 47822, 47823],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "brokered_client",
            "authorize_url": "https://www.canva.com/api/oauth/authorize",
            "token_url": "https://api.canva.com/rest/v1/oauth/token",
            "scopes": ["design:meta:read", "asset:read", "profile:read"],
            "redirect": { "policy": "loopback_fixed_ports", "ports": [47821, 47822, 47823] }
          }
        },
        {
          "id": "google-drive",
          "display_name": "Google Drive",
          "category": "cloud_storage",
          "auth_kind": "oauth_pkce",
          "portal_url": "https://drive.google.com",
          "issuer": "https://accounts.google.com",
          "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
          "token_url": "https://oauth2.googleapis.com/token",
          "scopes": ["https://www.googleapis.com/auth/drive.file", "openid", "email"],
          "mcp_match_hints": ["gdrive", "google-drive"],
          "callback_ports": [],
          "supports_device_flow": true,
          "supports_workload_identity": true,
          "sign_in": {
            "kind": "public_client",
            "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_url": "https://oauth2.googleapis.com/token",
            "revocation_url": "https://oauth2.googleapis.com/revoke",
            "scopes": ["https://www.googleapis.com/auth/drive.file", "openid", "email"],
            "authorize_parameters": [
              { "name": "access_type", "value": "offline" }
            ],
            "redirect": { "policy": "loopback_any_port" }
          }
        },
        {
          "id": "dropbox",
          "display_name": "Dropbox",
          "category": "cloud_storage",
          "auth_kind": "oauth_pkce",
          "portal_url": "https://www.dropbox.com",
          "issuer": "https://www.dropbox.com",
          "authorize_url": "https://www.dropbox.com/oauth2/authorize",
          "token_url": "https://api.dropboxapi.com/oauth2/token",
          "scopes": ["files.metadata.read", "files.content.read", "files.content.write", "account_info.read"],
          "mcp_match_hints": ["dropbox"],
          "callback_ports": [47821, 47822, 47823],
          "supports_device_flow": false,
          "supports_workload_identity": false,
          "sign_in": {
            "kind": "public_client",
            "authorize_url": "https://www.dropbox.com/oauth2/authorize",
            "token_url": "https://api.dropboxapi.com/oauth2/token",
            "scopes": ["files.metadata.read", "files.content.read", "files.content.write", "account_info.read"],
            "authorize_parameters": [
              { "name": "token_access_type", "value": "offline" }
            ],
            "redirect": { "policy": "loopback_fixed_ports", "ports": [47821, 47822, 47823] }
          }
        },
        {
          "id": "onedrive",
          "display_name": "OneDrive",
          "category": "cloud_storage",
          "auth_kind": "oauth_pkce",
          "portal_url": "https://onedrive.live.com",
          "issuer": "https://login.microsoftonline.com/common/v2.0",
          "authorize_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
          "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
          "scopes": ["Files.ReadWrite.AppFolder", "offline_access", "User.Read"],
          "mcp_match_hints": ["onedrive", "microsoft"],
          "callback_ports": [],
          "supports_device_flow": true,
          "supports_workload_identity": true,
          "sign_in": {
            "kind": "public_client",
            "authorize_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "scopes": ["Files.ReadWrite.AppFolder", "offline_access", "User.Read"],
            "redirect": { "policy": "loopback_any_port" }
          }
        },
        {
          "id": "s3",
          "display_name": "S3-Compatible",
          "category": "cloud_storage",
          "auth_kind": "workload_or_key",
          "portal_url": "https://aws.amazon.com/s3/",
          "issuer": "",
          "authorize_url": "",
          "token_url": "",
          "scopes": ["s3:GetObject", "s3:PutObject"],
          "mcp_match_hints": ["s3", "r2", "minio"],
          "callback_ports": [],
          "supports_device_flow": false,
          "supports_workload_identity": true,
          "sign_in": {
            "kind": "access_key",
            "fields": [
              { "id": "endpoint", "label": "Endpoint URL", "is_secret": false },
              { "id": "region", "label": "Region", "is_secret": false },
              { "id": "access_key_id", "label": "Access key ID", "is_secret": false },
              { "id": "secret_access_key", "label": "Secret access key", "is_secret": true }
            ]
          }
        }
      ]
    }
    """#
}
