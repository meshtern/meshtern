# Frontend directory structure

[DESIGN.md](../../../DESIGN.md) defines the shared visual contract. Each app under [apps](../../../apps) owns its components, translations, build configuration and tests.

## Web console

[apps/web/index.html](../../../apps/web/index.html) loads [src/app/main.tsx](../../../apps/web/src/app/main.tsx). The Web app maps `@/*` to `src/*` in `tsconfig.json`. Vite and Playwright use that configuration. Use relative imports within a directory.

| Path under `apps/web/` | Contents |
| --- | --- |
| `src/app/` | `main.tsx` mounts React and composes pages. `style.css` defines the Tailwind theme. |
| [src/pages/](../../../apps/web/src/pages) | `dashboard.tsx`, `satellites.tsx`, `devices.tsx`, `people.tsx`, `policies.tsx`, `rbac.tsx`, `resources.tsx` and `settings.tsx`. |
| [src/components/ui/](../../../apps/web/src/components/ui) | The 14 primitive and utility modules shared by console features. |
| [src/components/shared/](../../../apps/web/src/components/shared) | `auth.tsx`, `changes.tsx`, `device-actions.tsx`, `illustration.tsx`, `rule-editor.tsx` and `ui.tsx` compose application controls. |
| [src/lib/api.ts](../../../apps/web/src/lib/api.ts) | Management HTTP client and response types. |
| `public/` | `team.png` and `tern.svg`. |
| [tests/](../../../apps/web/tests) | Playwright specs and the disposable center fixture in `center.ts`. |

From the repository root, run `npm ci --prefix apps/web` and `npm run build --prefix apps/web`. Keep the five fixed files in `apps/web/dist/` in sync with [the Rust asset routes](../../../crates/meshtern/src/api/mod.rs). They are `index.html`, `console.js`, `console.css`, `team.png` and `tern.svg`. After building the Rust server with `console`, run `npm test --prefix apps/web` for external assets and `MESHTERN_EMBEDDED=1 npm test --prefix apps/web` for the embedded console.

## Windows desktop

[apps/desktop/nsh.json](../../../apps/desktop/nsh.json) selects [src/app/App.tsx](../../../apps/desktop/src/app/App.tsx) as the NSH 0.10.0 entry. The [desktop design](../../../docs/design/desktop.md) describes the window, tray and interactions. The app keeps theme tokens in `theme.json`.

| Path under `apps/desktop/` | Contents |
| --- | --- |
| `src/app/` | `App.tsx` creates the model and mounts `Employee.tsx`, which owns the window and tray. NSH checks the adjacent `tsconfig.json` and generates types here under `.nsh/`. The app-root TypeScript configuration extends this file for editors. |
| [src/pages/](../../../apps/desktop/src/pages) | `SignIn.tsx`, `Home.tsx` and `Details.tsx` compose employee screens. |
| [src/ui/](../../../apps/desktop/src/ui) | `Controls.tsx`, `Icon.tsx` and `tern.svg`. |
| [src/lib/](../../../apps/desktop/src/lib) | `model.ts` manages employee state, `service.ts` calls the local service and `language.ts` manages language and appearance preferences. |
| [tests/](../../../apps/desktop/tests) | `App.test.tsx` opens `Client.tsx` relative to the test file. |

In `apps/desktop/`, run `nsh check`, `nsh build`, `nsh test tests/App.test.tsx` and `nsh test --target windows tests/App.test.tsx`.

## Translations

Both apps use `src/i18n/index.ts` for translation and status mapping. Add matching keys and named placeholders to `zh-CN.ts` and `en-US.ts`. Use `t("nodeDetails", { name })` for parameterized Web copy. Run `python3 tools/preflight.py` to check both dictionaries and detect legacy two-string calls.
