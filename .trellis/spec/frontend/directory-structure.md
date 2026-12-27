# Frontend directory structure

[DESIGN.md](../../../DESIGN.md) defines the visual conventions for the browser console and the Windows client. Each app owns its UI components and translations.

## Web console

- [web/src/main.tsx](../../../web/src/main.tsx) mounts React and composes the console pages. Feature modules such as `satellites.tsx`, `rbac.tsx` and `policies.tsx` live beside it.
- `web/src/api.ts` owns the management HTTP client and response types. `changes.tsx` handles change review and operation progress.
- `web/src/components/ui/` contains reusable primitives. `ui.tsx` composes shared application controls and `style.css` defines the Tailwind theme.
- `npm run build --prefix web` type-checks and builds `web/dist/`. The Rust server reads these files with `--web` or embeds them with the `console` feature. Playwright tests under `web/tests/` use `center.ts` to start a temporary server.

## Windows desktop

- [desktop/nsh.json](../../../desktop/nsh.json) declares the NSH application, version and capabilities. `desktop/App.tsx` creates the model and mounts `Employee.tsx`, which owns the window and tray.
- `desktop/src/model.ts` manages employee state. `service.ts` calls the local service. `SignIn.tsx`, `Home.tsx` and `Details.tsx` compose native controls from `src/ui/` using `desktop/theme.json`.
- Run `nsh check`, `nsh build` and `nsh test App.test.tsx` in `desktop/`.

## Translations

Each app has `src/i18n/index.ts` for translation and status mapping. Add the same key and named placeholders to `zh-CN.ts` and `en-US.ts`. Use `t("nodeDetails", { name })` for parameterized Web copy. Run `python3 tools/preflight.py` to check both dictionaries and detect legacy two-string calls.
