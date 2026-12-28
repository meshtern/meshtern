# State management

## Give each value one owner

| Owner | State and lifetime |
| --- | --- |
| [App](../../../apps/web/src/app/main.tsx) | Session check, current `Inventory`, translated failure message and the active inventory request. On load, check `/session` before showing sign-in, except on the OIDC callback. `enter` loads inventory for the returned tenant. |
| `Console` and [Workspace](../../../apps/web/src/components/shared/ui.tsx) | Active page, sidebar, dialogs, deployment and enrollment actions, change review and operation progress. `useBoard()` exposes the current data, permission helpers, scoped request client and actions. |
| Page or dialog | Draft inputs, selected ID, table filters, pagination and chart range. Derive the selected row from the latest inventory. [ListTable](../../../apps/web/src/components/shared/list-table.tsx) resets pagination when search or filters change. |
| Browser preferences | Store theme, language and per-account onboarding dismissal in `localStorage`. The browser sends the `HttpOnly` session cookie with same-origin requests. Keep MFA challenge tokens in memory. |

`applyTheme` initializes the document theme before mounting and updates the browser theme color. The initial language follows an explicit preference or the browser. Without an explicit preference, the organization's default language takes effect after sign-in. Keep `document.documentElement.lang` synchronized. [SignIn](../../../apps/web/src/components/shared/auth.tsx) uses `sessionStorage` only for OIDC tenant and state correlation and removes them on callback.

## Keep inventory authoritative

`refresh()` cancels its predecessor and replaces the snapshot from `/inventory` after a successful, current response. The shell refreshes on focus and every 15 seconds. Authentication, authorization or missing-tenant failures (401, 403, 404) clear both session and inventory. Other failures surface a message while preserving the last view. Sign-out aborts pending work and clears local identity.

Keep optimistic feedback local. For example, [satellite controls](../../../apps/web/src/pages/satellites.tsx) edit a draft before saving. Await the write and refresh inventory to reconcile the result. Do not mutate shared records or mark delivery complete based on a button click.

## Review and track changes

1. `preview(changes, title, mode)` posts to `/policy/preview`. Refresh if `base_policy_rev` differs from inventory. Keep one idempotency key per review. Only the rule editor requests `apply` for enabled rules. Automatic submission requires a current revision, deployment rights and an empty `lost` list. The `inspect` mode and previews without deployment rights are read-only.
2. [ReviewDialog](../../../apps/web/src/components/shared/changes.tsx) compares revisions again, disables outdated confirmation and requires a fresh preview. Send the accepted revision in the body and `If-Match`, plus the review key in `Idempotency-Key`.
3. `track(operation)` closes the panel, clears the review, opens progress and starts a refresh. `Operation` follows executor receipts until `applied`. Reopen a delivery from history by requesting its operation ID.

## Guard form submissions

Use [ActionForm](../../../apps/web/src/components/shared/ui.tsx) to prevent the native submit, collect `FormData`, set `aria-busy`, disable the fieldset and submit control, translate a failure and release the busy state in `finally`. Pass additional constraints through `disabled` for a missing captcha or stale review. `Action` and `ActionSwitch` provide equivalent pending behavior for single actions.

[Desktop state](../../../apps/desktop/src/lib/model.ts) uses NSH signals and computed values. Its [preference module](../../../apps/desktop/src/lib/language.ts) uses NSH `Storage` and supports a system theme.
