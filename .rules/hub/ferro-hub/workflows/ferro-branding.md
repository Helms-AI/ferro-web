---
description: "Ferro visual identity, forged-iron + ferrous heme-crimson palette, Nano Banana icon set, and WCAG AA/AAA theme rules."
mode: on-demand
priority: 68
---

# Ferro Visual Identity, Palette & Iconography

Apply this guide whenever designing, theming, or branding a Ferro UI surface or desktop application.

- **Theme palette:** Ground Ferro UI and desktop apps in forged-iron dark (`#0D0F12` canvas / `#161A20` surface) accented with ferrous heme-crimson (`#C82838` primary accent) and cool steel neutrals, inheriting `@ferro/theme@1` (`FerroTheme` default, `FerroLightTheme` light).
- **Iconography & app marks:** Use the canonical Nano Banana forged-iron + crimson Ferro mark (`assets/icons/Ferro.icns` plus crisp PNG sizes) and `@ferro/icons@1` vector primitives—never blank frames, raw filenames, or off-palette glyphs.
- **Verification:** Every theme or `ThemePatch` MUST pass `run_theme_tck` (`>= 4.5:1` WCAG AA contrast; `>= 7:1` for `HighContrast`) and `UiAuditVisitor` (`A001`–`A009`).
