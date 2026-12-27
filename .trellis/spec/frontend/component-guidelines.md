# Component guidelines

## Compose the Web console

[apps/web/](../../../apps/web/package.json) uses React 19, Tailwind CSS v4 via `@tailwindcss/vite` and local shadcn/ui primitives in [apps/web/src/components/ui/](../../../apps/web/src/components/ui). Import existing controls in pages. Put workflows shared by multiple pages in [components/shared/](../../../apps/web/src/components/shared).

- [Button](../../../apps/web/src/components/ui/button.tsx) uses `cva` variants and defaults to `type="button"`. Set `type="submit"` explicitly for submission. Give icon-only buttons a localized accessible name. Use `cn` to merge conditional classes with `clsx` and `tailwind-merge`.
- Keep Radix Select, Tabs, Checkbox and Switch behind their local wrappers. Supply a label, a stable value and the wrapper's change callback. Preserve disabled and keyboard behavior. `Select` uses `{ id, name, badge? }` options and maps its clear option back to an empty string.
- Use [ListTable](../../../apps/web/src/components/shared/list-table.tsx) for search, combined filters and pagination. Use `ActionForm`, `Action` and `ActionSwitch` for pending and failure states. Reserve one primary action per page.
- [Dialog](../../../apps/web/src/components/ui/dialog.tsx) portals a native `<dialog>` into `document.body`. It connects the heading with `aria-labelledby`, calls `showModal()`, routes Escape through `onCancel` and closes on cleanup. [Sheet](../../../apps/web/src/components/ui/sheet.tsx) reuses it for the 420 px right-hand drawer. Inside a modal, the [Select portal](../../../apps/web/src/components/ui/select.tsx) targets the closest dialog so the menu stays interactive.

```tsx
<Button variant="ghost" size="icon" aria-label={t("close")} onClick={close}>
  <X />
</Button>
```

## Vercel Monochrome Obsidian

Follow [DESIGN.md](../../../DESIGN.md) and [style.css](../../../apps/web/src/app/style.css). Use semantic utilities backed by `--surface-shell`, `--surface-canvas`, `--surface-card`, `--brand-primary` and the foreground and border tokens. The light and dark palettes invert the primary action. Keep teal in `tern.svg`, status colors for actual state and `--chart-p2p` and `--chart-relay` for measured series.

Use 400, 500 and 600 for regular, medium and semibold CJK text. Keep `font-synthesis: none`. Avoid faux-bold 550/650 weights, hard-coded page colors and decorative charts. Apply `tabular-nums` to changing metrics, addresses and timestamps.

## CSP and native boundaries

Keep styling in the compiled stylesheet. [vite.config.ts](../../../apps/web/vite.config.ts) removes injected Select viewport styles and disables its scroll-lock stylesheet. Check the dropdown inside a sheet after Radix updates. Render the [offline SVG captcha](../../../apps/web/src/components/shared/auth.tsx) as a data URL in an `<img>`. Never inject the SVG as markup or loosen CSP for a component.

[apps/desktop/](../../../apps/desktop/src/app/App.tsx) mounts native NSH controls and uses its own [desktop rules](../../../docs/design/desktop.md). Reuse `src/ui/Controls.tsx`, `Icon.tsx` and native signals there. Keep React hooks, DOM portals and Tailwind classes in the Web app.
