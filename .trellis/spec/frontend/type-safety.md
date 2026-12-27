# Type safety

[apps/web/tsconfig.json](../../../apps/web/tsconfig.json) enables strict TypeScript, isolated modules, verbatim module syntax, unused-local and unused-parameter checks and switch fallthrough checks. It covers `src`, `tests` and top-level TypeScript files. Run `npm run check --prefix apps/web` for `tsc --noEmit`. The build runs the same check before Vite.

## Type the shared boundary

[apps/web/src/lib/api.ts](../../../apps/web/src/lib/api.ts) defines `Inventory`, `Device`, `Satellite`, `Settings`, `Telemetry`, `Preview`, `Progress` and the other wire shapes. Keep their field names, optionality and nullability aligned with the Rust response. Use `import type` for types and infer local values from the shared declarations.

```ts
const next = await request<Inventory>("/inventory", { signal });
```

- `client(auth?)` returns the generic `request<T = void>(path, options)` function. `Request` is `ReturnType<typeof client>`. A session with an actor supplies the encoded tenant prefix. The client centralizes bearer headers, JSON, abort signals, idempotency keys, revision headers and downloads.
- A non-success response throws `Failure` with the HTTP status and code. Narrow caught values with `instanceof Failure` or pass them to `errorText`. A 204 has no payload. An `x-operation-id` response triggers a progress lookup. Use `request<Progress>` for that flow.
- The generic describes the expected response and does not validate JSON at runtime. Handle external input at its boundary. Keep the request body `unknown` at the transport layer and use concrete domain types in callers. Do not use `any`, `as any` or double assertions through `unknown` to silence a mismatch.
- Narrow [LoginResult](../../../apps/web/src/components/shared/auth.tsx) with `"mfa_required" in result` before accessing the challenge token. Switch on `Change["action"]` for policy edits. Preserve `TimeRange` as `"24h" | "7d" | "30d"` and nullable latency and load as `number | null`. Missing telemetry and a measured zero have different meanings.

## Components and translation keys

Derive props from existing controls. [ButtonProps](../../../apps/web/src/components/ui/button.tsx) combines `ComponentProps<"button">` and `VariantProps<typeof buttonVariants>`. [ListTable<T>](../../../apps/web/src/components/shared/list-table.tsx) keeps rows, filters and rendering callbacks on the same item type.

[zh-CN.ts](../../../apps/web/src/i18n/zh-CN.ts) exports `type MessageKey = keyof typeof zh`. [en-US.ts](../../../apps/web/src/i18n/en-US.ts) implements `Record<MessageKey, string>`. Maintain exact key and placeholder parity in both dictionaries. Use `t("nodeDetails", { name })` for labels with parameters. Keep API error and status mappings typed in [i18n/index.ts](../../../apps/web/src/i18n/index.ts).

The [desktop dictionaries](../../../apps/desktop/src/i18n) use their own `MessageKey` set. Run `python3.13 tools/preflight.py` to catch duplicate entries and placeholder mismatches that a string type alone cannot detect.
