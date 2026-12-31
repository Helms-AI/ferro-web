---
description: "Enforces 1-component-per-file Atomic Design, the 5-layer acyclic UI DAG, share-first composition, full ThemeTokens parameterization, and ferro-architect audit-atomic enforcement."
mode: always
priority: 55
locked: true
rationale: "Prevents cyclical peer dependencies, bundled grab-bag files, duplicated theme logic, and unparameterized UI primitives across Ferro UI libraries and apps."
---

# Ferro Atomic UI Architecture & Acyclic Layering

- **Strictly 1 component per `.ferro` file:** Every atom, molecule, organism, template, and page MUST live in its own `.ferro` file under `atoms/<domain>/`, `molecules/<domain>/`, `organisms/<domain>/`, `templates/`, or `pages/`. Bundled grab-bag files (`controls/*.ferro`, `containers/layout_milestone_*.ferro`, `catalog.ferro`, `gauges.ferro`) are forbidden.
- **Strict 5-layer acyclic UI DAG (zero cycles):**
  - **Repository DAG (downward dependencies only):** `Helms-AI/ferro-theme` (Layer 0, `@ferro/theme@2`) → strict peer libraries `Helms-AI/ferro-ui` (Layer 1A) and `Helms-AI/ferro-charts` (Layer 1B) → `Helms-AI/ferro-designer` (Layer 2) → Applications (Layer 3). Peer Layer 1 libraries MUST NEVER import each other; compose them via Dependency Inversion (`CustomControl` + `ExtensionRegistry` named slots).
  - **Internal atomic tier DAG (strictly upward-only):** `core/` → `atoms/` → `molecules/` → `organisms/` → `templates/` → `pages/`. Lower tiers MUST NEVER reference symbols from higher tiers or introduce dependency cycles.
- **Share-first cross-application composition:** Applications MUST consume shared tokens from `ferro-theme`, UI controls from `ferro-ui`, and visualizations from `ferro-charts`. Never copy-paste `Rgb`, WCAG luminance/contrast math, or palette tables, and never duplicate local atoms or molecules; upstream reusable components to the owning UI library via Session-Per-Repo Handoff.
- **Full Theme Engine parameterization:** Every atom carries `ControlBase` (with `AtomThemeOverride`) and resolves all visual tokens through `ThemeTokens` — zero hardcoded hex color literals in emitters, zero ignored `_t: ThemeTokens` parameters, and 100% WCAG 2.1 AA/AAA pass via `run_theme_tck`.
- **Pure-Ferro CLI enforcement:** Every UI library and UI-bearing app MUST pass `ferro-architect audit-atomic --json .` locally and in CI (`atomic-guard: true`). Use `ferro-architect scaffold-component` when adding new components.
