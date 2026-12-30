# Frontend quality guidelines

## Browser policy

The [Rust console](../../../crates/meshtern/src/api/mod.rs) sends the following Content Security Policy for external and embedded assets.

```text
default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'; img-src 'self' data:
```

Keep scripts, styles and fonts local. The image exception supports the offline SVG captcha in an `<img>`. Avoid injected style tags, raw SVG markup from the API and `unsafe-inline`. Check the [Select build transform](../../../apps/web/vite.config.ts) and [native dialog](../../../apps/web/src/components/ui/dialog.tsx) when updating dependencies.

The acceptance target is **zero CSP violations**. [tests/center.ts](../../../apps/web/tests/center.ts) registers `securitypolicyviolation` before page scripts, records violations as console errors and checks for page and console errors at teardown. [beta3.spec.ts](../../../apps/web/tests/beta3.spec.ts) also checks the captcha path and CSP header. Investigate the blocked directive and resource without relaxing the policy.

## Interaction and accessibility

Apply the Vercel `web-interface-guidelines` conventions used in [style.css](../../../apps/web/src/app/style.css) and [DESIGN.md](../../../DESIGN.md).

- Balance headings with `text-wrap: balance`, use `text-wrap: pretty` for copy and alerts, and align counts, times, addresses and chart values with `tabular-nums`. Check long names, CJK text, zoom and narrow viewports.
- Keep visible keyboard focus, accessible labels, a working skip link and Escape dismissal. Check arrow-key navigation in tabs, menus and charts. Honor `prefers-reduced-motion` and use `motion-safe:` for transitions.
- Set meaningful `autoComplete` values such as `username`, `current-password`, `new-password` and `one-time-code`. [Input](../../../apps/web/src/components/ui/input.tsx) and `Textarea` default to `spellCheck={false}` for technical values. Enable spelling help for prose such as descriptions.
- Exercise loading, empty, denied, stale, saving and failed states in both themes and locales. Check that dismissal, range switches and sign-out cancel obsolete work.

## Verification

Run from the repository root with Node.js 22.12 or newer and the Playwright browser installed. [preflight.py](../../../tools/preflight.py) checks the Web and desktop dictionaries for duplicate, missing and extra keys, named placeholder parity and legacy two-string calls. It also validates local documentation links.

```sh
python3.13 tools/preflight.py
npm run build --prefix apps/web
bash tools/cargo.sh build --locked --features console
unset MESHTERN_EMBEDDED
npm test --prefix apps/web
MESHTERN_EMBEDDED=1 npm test --prefix apps/web
git diff --check
```

The first Playwright run passes `--web` with the built directory to a disposable center. The second omits `--web` to exercise assets embedded at Rust compile time. Rebuild in this order after an asset change. Use `MESHTERN_BIN` to specify another executable and `MESHTERN_BROWSER` to select an installed browser channel. Record both pass counts and any CSP errors separately.

For Windows [desktop](../../../apps/desktop/nsh.json) work, run the following in `apps/desktop/` with NSH 0.12.0. The Windows run exercises the native target.

```sh
nsh check
nsh build
nsh test tests/App.test.tsx
nsh test --target windows tests/App.test.tsx
nsh package --target windows
```

Use the [OpenWrt](../../../apps/openwrt/README.md) and [Android](../../../apps/android/README.md) build and validation steps for those apps. Browser tests cannot establish that a native tunnel or router service works.
