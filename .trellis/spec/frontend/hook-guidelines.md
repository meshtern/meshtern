# Hook guidelines

## Read existing context

Call hooks at the top level of React components. [useBoard()](../../../apps/web/src/components/shared/ui.tsx) reads `Workspace` inside the authenticated console. It supplies inventory, the tenant-scoped request client, permission checks and actions. [useText()](../../../apps/web/src/i18n/index.ts) reads the current translator from `Language` and also works before sign-in.

```tsx
const { data, request, refresh, can } = useBoard();
const t = useText();
```

Derive selections and counts from `data` during rendering. Use event handlers for user-initiated mutations. Use an effect to synchronize with a request, timer, observer or browser event.

## Fetch only the current view

- [App](../../../apps/web/src/app/main.tsx) memoizes the client for the current session. Its `refresh` callback aborts the previous request, passes `signal` to `request<Inventory>` and discards aborted results and errors. It refreshes every 15 seconds and on window focus while signed in.
- In a page effect, create an `AbortController` for that invocation, pass `{ signal: controller.signal }` to the typed client and return `() => controller.abort()`. Check `signal.aborted` before showing a failure. Include the client, current inputs and translator used by the effect in the dependency list.
- [Dashboard](../../../apps/web/src/pages/dashboard.tsx) requests `/operations` on changes to `request`, `data.policy_rev` or `t`, then keeps the first five entries. [SignIn](../../../apps/web/src/components/shared/auth.tsx) cancels the previous captcha request when visibility or refresh changes.

## Telemetry and polling

[TelemetryChart](../../../apps/web/src/components/shared/charts.tsx) owns a `TimeRange` starting at `24h`. The fleet controls switch between `24h`, `7d` and `30d` and clear the cursor. The satellite sheet uses `satelliteId` to select latency and load from the same response.

Request `/telemetry?range=<range>` when `request`, `range`, `data.telemetry?.fleet.ts_ms` or `t` changes. The inventory tick drives the refresh. Only display a response whose `range` matches the current selection. Preserve missing measurements as gaps and display `—` for a null value. Zero is a valid sample.

## Release every side effect

Disconnect the chart's `ResizeObserver` on unmount. Remove the shell's keyboard, media-query and focus listeners and clear its inventory interval. [Operation](../../../apps/web/src/components/shared/changes.tsx) schedules a 1,200 ms timeout while a result awaits application. Clear the timeout and abort its request on cleanup. Stop polling once the state is `applied`.

Exercise rapid range changes, keyboard inspection, closing a sheet in flight and signing out during refresh. No old request should replace a newer view, trigger a stale alert or leave polling active.
