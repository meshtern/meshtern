# Logging guidelines

Use the tenant audit table for durable management events, stderr for local service messages and `diagnose` for a shareable summary. Each has a different audience.

## Tenant audit trail

[store::audit](../../../crates/meshtern/src/infra/store.rs) takes `(db: &Connection, tenant: &str, actor: &str, action: &str, object: &str) -> Result<()>`. It binds values into [audit](../../../crates/meshtern/src/infra/schema.sql) with an increasing `id` and a Unix timestamp `at_ms`. Use the authenticated tenant and actor, a stable action and the identifier of the affected object.

```rust
audit(db, t, &actor.id, "settings.updated", t)
```

- [Settings updates](../../../crates/meshtern/src/domain/settings.rs) record this event inside the same `Store::change` as the mutation. Propagate audit errors so a failed change leaves no success row.
- [Backup export](../../../crates/meshtern/src/api/settings.rs) records `settings.backup_exported` via `Store::write` after verifying and reading the snapshot. Store the tenant ID as the object. Never record the database contents.
- [Tenant extraction](../../../crates/meshtern/src/api/mod.rs) records `delegation.used` with the delegation identifier and path. It deduplicates repeated GET events for the same tenant, actor and path.
- [GET /api/v1/tenants/{tenant}/audit](../../../crates/meshtern/src/api/admin.rs) requires global `audit:read`. Pages return at most 200 rows ordered by descending ID. Pass the last ID as the exclusive `before` cursor.

## Process output

[main.rs](../../../crates/meshtern/src/main.rs) prints the startup line `MeshTern {protocol} {address} / gRPC {address}` to stderr. The [engine](../../../crates/meshtern/src/engine/mod.rs) prints `MeshTern agent {name} UDP/TCP/WSS {address}` there. Keep stdout available for CLI JSON. `init` returns file paths for the CA and operator token. [serve.rs](../../../crates/meshtern/tests/serve.rs) relies on the listener line to discover ephemeral ports.

Keep operational errors local. [Fault](./error-handling.md) translates unexpected SQLite failures to a stable response code. Do not append request bodies, headers, query strings, environment dumps or stack traces to log messages.

## Redacted diagnostics

[edge.rs](../../../crates/meshtern/src/edge.rs) dispatches `diagnose [resource]` through IPC. [engine/ipc.rs](../../../crates/meshtern/src/engine/ipc.rs) builds an explicit allowlist of connection and DNS flags, transport counts, live links, sessions, packet counters and a status such as `no_target`, `not_authorized`, `path_ready` or `resource_reachable`. Keep the destination socket internal. The debug observer requires both `lab` and debug assertions.

Never serialize a full profile, a signed view, routes, resource names or peer addresses into diagnostics. Keep passwords, authorization headers, setup and enrollment keys, session and MFA tokens, TOTP seeds and codes, captcha answers, OIDC secrets and private keys out of **all** log channels, audit objects and screenshots. Verify audit attribution in [beta3_backend.rs](../../../crates/meshtern/tests/beta3_backend.rs) and check both targeted and untargeted diagnostic output before adding fields.
