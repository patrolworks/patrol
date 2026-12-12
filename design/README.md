# Patrol Shared Visual Identity (`archify` v3.3)

**Version:** `1`
**Visual origin:** [`tt-a1i/archify`](https://github.com/tt-a1i/archify) (`v3.3`, Apache-2.0) and `JetBrains Mono` (SIL Open Font License 1.1).

## Managed files

| File                     | Role                                                                                                                                                                                                                                       |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `archify-tokens.css`     | `clean` (default), `editorial`, `product` and `swiss` palettes in light/dark mode, diagram semantics and a self-hosted `JetBrains Mono` `@font-face`.                                                                                      |
| `archify-components.css` | The file an app imports: nothing but `@import`s, in cascade order (base → shell → panels → data → states → responsive).                                                                                                                    |
| `archify-base.css`       | Reset, page and type scale, and the form controls.                                                                                                                                                                                         |
| `archify-shell.css`      | Shared App Shell: `sidebar`, `topbar`, `main`.                                                                                                                                                                                             |
| `archify-panels.css`     | The hierarchy of `main`: `.panel`, `.verdict`, `.callout`, `.steps`, `.assessment`, chips, badges and the KPI grid.                                                                                                                        |
| `archify-data.css`       | `.data-table`, and the code/artifact `.snippet` and `.legend`.                                                                                                                                                                             |
| `archify-states.css`     | Auth gate and empty state, and the `data-style` presets.                                                                                                                                                                                   |
| `archify-responsive.css` | The width breakpoints, `prefers-reduced-motion` and print.                                                                                                                                                                                 |
| `theme-init.js`          | Static script (`/theme-init.js`, CSP `script-src 'self'` compatible) run before the first paint to apply `patrol-theme`, `patrol-style` and `lang` without FOUC.                                                                           |
| `i18n.ts`                | The locale core: `Localization` (`en`, `pt-BR`), `resolveLocale`, `translate` with `Intl.PluralRules`, and `formatters` for date, number, USD and relative time. No React and no dependency; each screen has its own dictionaries over it. |
| `fonts/`                 | `latin` and `latin-ext` WOFF2 subsets of `JetBrains Mono`, plus the `JetBrainsMono-OFL.txt` license.                                                                                                                                       |

## Rules

- `design/` belongs to `patrol`: no module registers a `design` destination in `modules.json`, so `scripts/sync-module.ts`
  copies nothing from here. An app that wants the identity imports it by path, as the shell does with `archify-tokens.css`
  and `archify-components.css`.
- Keep the **600-line** ceiling per `.css` file and a strict CSP without inline `style` or `script` in static HTML.
- A screen's visible text comes from its dictionaries: `en` by default, `pt-BR` as the option. A language name is
  written in its own language (`English`, `Português (Brasil)`), never translated.
