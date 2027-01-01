---
description: "Core repository invariants, naming taxonomy, build/test commands, and security boundaries for Helms-AI/ferro-web"
mode: always
priority: 10
---

# Repo Scope: `Helms-AI/ferro-web`

- **Owns:** Pure-Ferro web domain packages under `pkg/` (`web.connectors`, `web.connectors.oauth`, `web.connectors.mcp`, `web.connectors.mobbin`, `web.connectors.figma`), declarative `catalog/providers.json`, and the dual-mode Swift 6 package at `hosts/swift/Package.swift` (`FerroWebConnectorsKit`, `FerroWebConnectorsOAuth`, `FerroWebConnectorsMCP`, `FerroWebConnectorsAgent`, `FerroWebConnectorsMobbin`, `FerroWebConnectorsUI`).
- **Pure-Ferro `pkg/` & 0 `.blood` files:** Keep every file inside `pkg/` strictly `.ferro` (zero `.blood`, `.md`, `.json`, `.py`, `.sh`, `.js`, `.ts`). Place docs at root/`docs/` and catalog at `catalog/providers.json`.
- **Blood parity & taxonomy:** Match Blood's `Workspace { members: ["pkg/**"] }` and `Package { name, src, caps, deps, test_deps }` manifests; use `namespace web.connectors...;` and 1:1 surface mapping (`@ferro/web-connectors@1`, `~/.config/ferro/web/connectors/`, `ai.ferro.web.connectors`).
- **Zero raw secrets in UI/metadata:** Never store or emit raw tokens in `accounts.json`, `grants.json`, UI models, logs, errors, or MCP responses. Use opaque `account_handle_id` values, `ZeroizingBuffer` scrub-on-drop, `refresh.lock` (`flock`) single-flight rotation, and secret redaction.
- **Stop boundary:** Modify only `Helms-AI/ferro-web` — never edit `ferro`, `ferro-designer`, `ferro-ui`, or `blood`.
- **Verification commands:** `node .rules/sync.mjs --check`, `ferro check --json .`, `ferro test .`, and `swift test --package-path hosts/swift`.
