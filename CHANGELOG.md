# Changelog

All notable changes to `Helms-AI/ferro-web` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `FerroWebAccounts` with `AccountClient`: signs a person in to the app itself, through an account service that the host app names. Tokens stay in Keychain. An outage keeps the person signed in, and only a clear answer from the service signs them out. A person can sign out or delete the account.

## [0.4.0] - 2027-01-02

- This library is checked, tested and released with `ferro-kit` and the shared pipeline, like every other Ferro repository.

## [0.3.0] - 2026-12-31

### Added
- `HTTPTransport`: one replaceable network seam for the sign-in engine. The live transport keeps no cookies and never forwards a code, token or secret to a redirect target.
- `StoredGrant` and `GrantVault`: one Keychain item per account holds both tokens, their expiry and the endpoints needed to renew or revoke them.
- `TokenEndpointClient`: code exchange, refresh and RFC 7009 revocation, either directly with the provider or through a token broker that holds the client secret. Refusals are classified, so an expired sign-in is told apart from an outage.
- `RegistrarChain`: finds a client ID without asking the person, by trying a registered app, then a client metadata document, then self-registration. Registrations are kept in Keychain and reused.
- `OAuthAppDirectory`: the host app supplies registered OAuth apps. This library ships no client ID and no broker URL.
- `SignInFailure`: one named case, stable code and plain message for each way a sign-in can fail.
- Catalog key `sign_in`: every one of the 12 services now declares its sign-in method, endpoints, scopes and redirect policy. An unknown or incomplete method is treated as "not offered".
- `EmbeddedProviderCatalog`: the catalog compiled into the Swift library, checked against `catalog/providers.json` by a test.
- `ConnectorSignInCoordinator`: one call signs a person in to any MCP, public-client or brokered service and saves the result. It checks `state` and issuer, can be cancelled, and reconnecting keeps the same account.
- `accessToken(for:)`: returns a working token and renews it in time. Callers in several processes share one refresh, an outage keeps the sign-in, and a revoked sign-in asks the person to connect again.
- `disconnect(_:)`: always removes the sign-in from this Mac, and asks the service to end the session.
- `FerroWebConnectorsMCP` with `MCPHTTPClient`: lists and calls the tools of an MCP server as a signed-in account. Reads JSON and event-stream replies, renews a rejected token once, and reopens an ended session once.
- `MCPMobbinTransport`: screens, flows and collections through Mobbin's own MCP server. A missing plan, an expired sign-in and a missing connection each have their own plain message.
- `MobbinScreen.pageURL`: the link to credit and open a screen on Mobbin.
- `FerroWebConnectorsAgent`: the versioned XPC contract `@ferro/web-connectors-agent@1` and its client, for an agent that shares sign-ins between apps. Without an agent, `FallbackConnectorAccess` signs in inside the app.
- `AccessTokenLease`: lends an app a token for a short time, never past the expiry of the token.
- `OAuthAppConfigSource` and `ConfiguredOAuthApps`: read registered client IDs, redirect ports and the broker address from an Ed25519-signed config at an address the host app supplies. The last verified config is kept for offline use.

### Fixed
- Token requests now escape `+` in form bodies, so a code that contains one is no longer corrupted.
- `SecretRedactor` masks tokens inside JSON bodies, and `dump` no longer prints the bytes of a `ZeroizingBuffer`.
- The loopback server no longer spends its single use on a browser's idle connection or site-icon request, and fixed redirect ports no longer fall back to a random port.
- A new account can no longer receive the handle of an existing one after another account was removed.
- Many accounts can refresh at the same time without stopping the app. Waiting for `refresh.lock` no longer holds a thread.
- Removing the default account now makes another account of that service the default.

## [0.2.0] - 2026-12-31

- Wave 6 unified web framework (`framework.*`: sync, UI, runtime, SSR/SSG/Islands/Live/SPA, auth, http, dev, build).
- Upgrade CI to `ferro-workflows@v1.4.0`, Ferro `v0.5.0`, and automated `main` → `develop` back-merge.

## [0.1.0] - 2026-12-31

### Added
- Monorepo layout under `Workspace { members: ["pkg/**"] }` following Blood parity and the `web.connectors.*` dotted package taxonomy.
- `pkg/connectors/` (`web.connectors`, `@ferro/web-connectors@1`):
  - Zero-vtable traits: `AuthStrategy`, `SecretVault`, `CatalogSource`, `HttpTransport`, `ConnectorRuntime`.
  - `ZeroizingBuffer` (explicit scrub-on-drop semantics) and opaque `AccountHandleId` values (zero raw tokens in UI or metadata models).
  - 4-layer externalized registry (`~/.config/ferro/web/connectors/`): Enterprise MDM policy, Ed25519-signed official catalog, user `custom.d/*.json`, and project `.ferro/connectors.json`.
  - Metadata-only `accounts.json` (`0600`, multi-account `work`/`personal` + default), `grants.json`, `events.jsonl`, `audit.jsonl`, `DeadLetterSink`, and single-flight `refresh.lock` (`flock`) coordinator for rotating refresh tokens.
  - Socket-activated credential-isolating broker contract (`ferro-connectord`, idle auto-exit, OS peer verification contract, credential-less proxied execution, secret redaction) with in-process fallback.
  - Executable TCK (`run_connector_tck`) covering rotating-refresh race dedup, `invalid_grant` circuit breaker, CSRF state mismatch, and secret redaction.
  - Standalone CLI/MCP surface (`ferro-web-connectors`: `list`, `add`, `connect`, `disconnect`, `token`, `call`, `mcp`).
- `pkg/connectors.oauth/` (`web.connectors.oauth`, `@ferro/web-connectors-oauth@1`):
  - RFC 9728 Protected Resource Metadata discovery, RFC 8414 / OIDC Discovery 1.0 Authorization Server Metadata, RFC 7591 Dynamic Client Registration, RFC 7636 PKCE `S256` + constant-time CSRF `state` & RFC 9207 `iss` validation, RFC 8252 hardened loopback (`127.0.0.1:0` + `callback_ports` fallback, single-use, CSP-locked HTML), RFC 8628 Device Flow, and OIDC Workload Identity contract.
- `pkg/connectors.mcp/` (`web.connectors.mcp`, `@ferro/web-connectors-mcp@1`):
  - MCP bridge auth and resource discovery matching `mcp_match_hints`.
- `pkg/connectors.mobbin/` (`web.connectors.mobbin`) & `pkg/connectors.figma/` (`web.connectors.figma`):
  - Typed adapters layered above `web.connectors` for Mobbin screens/flows/collections and Figma variables/styles/components.
- `catalog/providers.json`:
  - Baseline declarative catalog with 12 providers: Mobbin, Figma, Claude Design, GitHub, Linear, Jira, Notion, Canva, Google Drive, Dropbox, OneDrive, and S3.
- `hosts/swift/Package.swift` (Swift 6 strict concurrency, dual-mode multi-product SwiftPM package):
  - `FerroWebConnectorsKit`
  - `FerroWebConnectorsOAuth`
  - `FerroWebConnectorsMobbin`
  - `FerroWebConnectorsUI` (`ConnectorsManagerView`, `+ Add OAuth / MCP Service` wizard with `.well-known` auto-discovery, `AccountSwitcher`, and `MobbinReferenceBrowserView`).
