# Frontend directory structure

[DESIGN.md](../../../DESIGN.md) defines the visual contract. Each app owns its controls, translations, build entry and tests.

## Web console

[apps/web/index.html](../../../apps/web/index.html) loads [src/app/main.tsx](../../../apps/web/src/app/main.tsx). Use `@/*` for imports rooted at `src/*` and relative imports for adjacent modules. TypeScript, Vite and Playwright share the alias configuration.

| Path under `apps/web/` | Contents |
| --- | --- |
| `src/app/` | `main.tsx` mounts React and composes the authenticated shell. `style.css` defines Tailwind tokens, responsive layout and interaction states. |
| [src/pages/](../../../apps/web/src/pages) | `dashboard.tsx`, `satellites.tsx`, `devices.tsx` (devices and networks), `resources.tsx`, `policies.tsx` and `rbac.tsx`. `groups.tsx` owns Groups, `people.tsx` owns Admission, and `settings.tsx` includes the audit log and Settings Center. |
| [src/components/ui/](../../../apps/web/src/components/ui) | Local shadcn/ui primitives, Radix wrappers, native dialog and sheet, and class composition in `cn.ts`. |
| [src/components/shared/](../../../apps/web/src/components/shared) | Workspace and action controls in `ui.tsx`, authentication, device actions, policy review and editing, `charts.tsx` for telemetry, `list-table.tsx` for searchable lists and shared illustrations. |
| [src/lib/api.ts](../../../apps/web/src/lib/api.ts) | Typed management requests, inventory, settings, telemetry and operation contracts. |
| [src/i18n/](../../../apps/web/src/i18n) | Translator, status and error mappings, `zh-CN.ts` and `en-US.ts`. |
| [tests/](../../../apps/web/tests) | Playwright specs and the disposable Rust center in `center.ts`. |

Run `npm ci --prefix apps/web` for a clean installation and `npm run build --prefix apps/web` before the Rust console build. Keep [Vite output](../../../apps/web/vite.config.ts) aligned with the [Rust asset routes](../../../crates/meshtern/src/api/mod.rs). The five files in `apps/web/dist/` are `index.html`, `console.js`, `console.css`, `team.png` and `tern.svg`. The images come from `public/`.

## Windows desktop

[apps/desktop/nsh.json](../../../apps/desktop/nsh.json) selects [src/app/App.tsx](../../../apps/desktop/src/app/App.tsx) as the NSH 0.12.0 entry. `Employee.tsx` owns the window and tray. Keep the [native desktop design](../../../docs/design/desktop.md) and `theme.json` separate from Web CSS.

- [src/pages/](../../../apps/desktop/src/pages) composes `SignIn.tsx`, `Home.tsx` and `Details.tsx` from [src/ui/](../../../apps/desktop/src/ui) controls and icons.
- [src/lib/](../../../apps/desktop/src/lib) holds `model.ts` for signals, `service.ts` for local IPC and `language.ts` for preferences. [src/i18n/](../../../apps/desktop/src/i18n) owns the desktop message dictionaries.
- [tests/App.test.tsx](../../../apps/desktop/tests/App.test.tsx) opens its adjacent `Client.tsx` harness. NSH generates types under `src/app/.nsh/`.

## OpenWrt and Android

[apps/openwrt/luci-app-meshtern/](../../../apps/openwrt/luci-app-meshtern) contains `settings.js` and `status.js` under `htdocs/luci-static/resources/view/meshtern/`. The `root/` tree supplies the LuCI menu, rpcd helper and ACL. Keep translations in `po/` and service configuration and procd scripts in the [agent package](../../../apps/openwrt/meshtern). Follow the [OpenWrt build notes](../../../apps/openwrt/README.md).

[apps/android/](../../../apps/android) contains the [Kotlin app](../../../apps/android/app/src/main/java/com/meshtern/android). `MainActivity.kt` hosts Compose, `SignIn.kt` and `Home.kt` render screens, and `MeshViewModel.kt` owns UI state. `MeshTernVpnService.kt` manages the VPN lifecycle. `NativeBridge.kt` connects to [Rust JNI](../../../crates/meshtern-android/src). Keep Android strings in `res/values/` and `res/values-zh-rCN/`. See the [Android build notes](../../../apps/android/README.md).
