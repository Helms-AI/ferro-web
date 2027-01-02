# Helms-AI / ferro-web

Ferro web domain package monorepo: externalized multi-app OAuth 2.1 / MCP connectors, credential-isolating broker (`ferro-connectord`), typed service adapters (Mobbin, Figma), declarative provider catalog, and a dual-mode Swift 6 multi-product package (`hosts/swift`).

## Architecture & Naming (`package-naming-taxonomy`)

| Sub-package | Namespace | Contract ID | Role |
| :--- | :--- | :--- | :--- |
| `pkg/connectors/` | `web.connectors` | `@ferro/web-connectors@1` | Core traits (zero vtables), `ZeroizingBuffer`, 4-layer registry, metadata store, `refresh.lock`, `DeadLetterSink`, broker contract, TCK, CLI/MCP surface |
| `pkg/connectors.oauth/` | `web.connectors.oauth` | `@ferro/web-connectors-oauth@1` | RFC 9728, RFC 8414 / OIDC Discovery, RFC 7591 DCR, RFC 7636 PKCE `S256` + constant-time `state` & RFC 9207 `iss`, RFC 8252 loopback, RFC 8628 Device Flow, OIDC Workload Identity |
| `pkg/connectors.mcp/` | `web.connectors.mcp` | `@ferro/web-connectors-mcp@1` | MCP bridge auth & resource discovery via `mcp_match_hints` |
| `pkg/connectors.mobbin/` | `web.connectors.mobbin` | `@ferro/web-connectors-mobbin@1` | Typed Mobbin screens, flows, sections, and collections adapter |
| `pkg/connectors.figma/` | `web.connectors.figma` | `@ferro/web-connectors-figma@1` | Typed Figma variables, styles, and components adapter |

## Externalized Registry & State (`~/.config/ferro/web/connectors/`)

Four-layer precedence (lowest to highest override):
1. Enterprise MDM policy (`/Library/Managed Preferences/ai.ferro.web.connectors.json` or configured path)
2. Ed25519-signed official catalog (`catalog/providers.json` — 12 baseline providers)
3. User overrides (`~/.config/ferro/web/connectors/custom.d/*.json`)
4. Project overrides (`.ferro/connectors.json`)

State files (zero raw tokens in UI or metadata models):
- `accounts.json` (`0600`): opaque `account_handle_id`s, multi-account labels (`work`, `personal`), default marker
- `grants.json` (`0600`): per-app/per-account scoped grants
- `events.jsonl`: append-only connector lifecycle events watched by host UIs
- `audit.jsonl`: append-only secret-redacted audit trail
- `refresh.lock`: `flock`-guarded single-flight lock preventing rotating refresh-token races

## SwiftPM Products (`hosts/swift/Package.swift`)

Strict Swift 6 concurrency (`swift-tools-version: 6.0`):
- `FerroWebConnectorsKit` — 4-layer registry, Keychain vault (optional shared Access Group), `refresh.lock`, live watcher (`events.jsonl` + `accounts.json`), `ZeroizingBuffer`, single-flight refresh + `invalid_grant` circuit breaker
- `FerroWebConnectorsOAuth` — RFC 9728/8414/7591/7636/8252 engine & hardened loopback server (CSP-locked, single-use)
- `FerroWebConnectorsMCP` — MCP client over Streamable HTTP that signs each request, renews a rejected token once and reopens an ended session
- `FerroWebConnectorsAgent` — Versioned XPC contract (`@ferro/web-connectors-agent@1`) and client for an optional agent that shares sign-ins between apps, with a fallback to signing in inside the app
- `FerroWebAccounts` — Sign-in to the app itself, with a saved profile that works offline, sign-out and account deletion. The host app names the account service
- `FerroWebConnectorsMobbin` — Typed Mobbin client; `MCPMobbinTransport` searches through Mobbin's MCP server
- `FerroWebConnectorsUI` — `ConnectorsManagerView`, `+ Add OAuth / MCP Service` wizard with `.well-known` discovery, `AccountSwitcher`, `MobbinReferenceBrowserView`

### Sign in with one click

```swift
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

let coordinator = ConnectorSignInCoordinator(environment: SignInEnvironment(
    providers: FixedProviderDirectory(try EmbeddedProviderCatalog.providers()),
    clientName: "My App"
))
let account = try await coordinator.signIn(providerID: "mobbin")
let token = try await coordinator.accessToken(for: AccountHandleID(value: account.accountHandleID))
```

Mobbin, Linear, Notion and Jira let an app register itself, so they need no setup. The other OAuth services need an app that you registered with them. Supply those apps through `SignInEnvironment.apps`, as [docs/oauth-app-config.md](docs/oauth-app-config.md) describes. This library ships no client ID, client secret or broker address.

## CLI / MCP Surface (`ferro-web-connectors`)

Commands emit deterministic `schema_version: 1` JSON when `--json` is passed:
`list`, `add`, `connect`, `disconnect`, `token`, `call`, `mcp`, `tck`, `status`, `help`.

## Verification

```sh
node .rules/sync.mjs --check
ferro check --json .
ferro test .
swift test --package-path hosts/swift
```

## Security Boundaries

- **Zero raw secrets in UI/store models:** only opaque `account_handle_id` values cross UI/JSON boundaries.
- **No leaked tokens:** `ZeroizingBuffer` scrubs memory on drop; `SecretRedactor` redacts bearer/basic/key tokens from logs, errors, and audit records.
- **Strict Blood parity:** `Workspace { members: ["pkg/**"] }` and dotted `pkg/connectors.*` packages with 0 `.blood` files anywhere in the repo.
- **Note on pre-alpha crypto:** pure-Ferro OAuth PKCE uses `std.crypto.sha256` and `std.crypto.ct_eq`; Ed25519 catalog verification in pure Ferro exposes a strict verifier contract (`Ed25519Verifier`) paired with `CryptoKit` Curve25519 verification in `FerroWebConnectorsKit`.
