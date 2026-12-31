---
description: "Atomic Design, @ferro/theme@2 WCAG AA/AAA theme TCK, pluggable UI seams, ferro-architect audit-atomic, and Anti-AI-Slop invariants for Ferro UI libraries and apps."
mode: always
priority: 60
locked: false
---

# Ferro UI: Atomic Design, Pluggable Seams & Anti-AI-Slop

- **Atomic Design & extension seams:** Structure UI strictly into `core/` → `atoms/` → `molecules/` → `organisms/` → `templates/` → `pages/` (1 component per `.ferro` file per `stacks/atomic-ui-architecture.md`), exposing `UiNode.Custom`, `CustomControl`, `NodeDecorator`, `AtomThemeOverride`, `ThemePatch`, and named `ExtensionRegistry` slots so peer libraries (`ferro-ui`, `ferro-charts`) and apps extend controls without forking or creating cycles.
- **Pluggable contracts everywhere:** Keep themes (`@ferro/theme@2` via `Helms-AI/ferro-theme`), renderers (`@ferro/renderer@1`), icons (`@ferro/icons@1`), i18n (`@ferro/i18n@1`), state (`@ferro/state-store@1`), generative UI (`@ferro/genui@1`), and OS controls (`@ferro/sys-controls@1`) decoupled behind zero-vtable traits with executable TCKs.
- **WCAG AA/AAA, Atomic & Anti-AI-Slop gates:** Every theme MUST pass `run_theme_tck` (`>= 4.5:1` AA; `>= 7.0:1` AAA for high-contrast), every UI codebase MUST pass `ferro-architect audit-atomic --json .`, and every view/GenUI surface MUST pass `UiAuditVisitor` (`A001`–`A009`: `<= 2` badges/row, `<= 1` primary CTA/surface, persistent labels, `<= 40`-char placeholders, safe-area clearance, preserved technical casing).
