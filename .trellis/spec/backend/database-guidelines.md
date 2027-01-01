# Database guidelines

The `center` feature uses [rusqlite with bundled SQLite and backup support](../../../crates/meshtern/Cargo.toml). [Store](../../../crates/meshtern/src/infra/store.rs) owns `meshtern.sqlite` under the deployment home. Creation enables WAL, foreign keys and `synchronous=FULL`. Opening an existing database uses read-write mode, re-enables foreign keys and full synchronization, and checks the authority before migrating.

## Select the transaction boundary

`Store::read`, `Store::write` and `Store::change` take synchronous `FnOnce(&Connection) -> Result<T>` closures. They serialize access and check the in-memory epoch and fence against SQLite and the `authority` file. Keep network calls and async waits outside the closure.

| Method | Use | Commit behavior |
| --- | --- | --- |
| `Store::read` | Inventory, policy lookups and audit pages | Holds the connection lock without starting a write transaction. |
| `Store::write` | Session bookkeeping, consuming an MFA challenge or recording a completed backup export | Uses `BEGIN IMMEDIATE`. Commits atomically without rotating the fence or notifying subscribers. |
| `Store::change` | Authoritative changes such as settings, membership and access policy | Uses the same transaction. Actual changes rotate the fence and notify `changed` after commit. A no-op preserves both. |

An error returned by the closure rolls back its writes. If commit fails after a fence rotation, the store restores the previous file only when the old database state and its own attempted fence still match. A mismatch fails closed with `AUTHORITY_UNAVAILABLE`.

[Center::update_settings](../../../crates/meshtern/src/domain/settings.rs) is the model for dependent updates. It requires global `settings:write`, saves the change and audit row, reloads settings inside `change`, then publishes the new cache only after success.

## Queries and schema v9

- Bind values with `params!` or positional arrays. Scope lookups and joins by tenant as well as object ID. Reuse `prepare_cached` for repeated queries and `json_column` for typed JSON fields stored as text.
- Keep the fresh schema in [schema.sql](../../../crates/meshtern/src/infra/schema.sql) and upgrade existing files in `Store::open`. Read `PRAGMA user_version` inside the immediate transaction. `CREATE TABLE IF NOT EXISTS` alone cannot add a column to an existing table.
- Version 1 gains `delivery.lease_not_after`. Versions 1 and 2 move revoked or deleted memberships into five-minute address reservations and preserve legacy UDP/TCP/WSS transport support. Databases older than v5 also receive built-in roles for non-deleted tenants.
- The v6 migration adds missing `enrollment_key.satellite_plan` and `device.subnet_router` columns. It preserves existing transport choices while changing the default for new devices to UDP/TCP. The schema creates `mfa_challenge`, `settings` and the `tenant_settings` trigger. Backfill settings for existing non-deleted tenants in the same transaction.
- v7 adds timezone, enrollment key lifetime and login rate settings. v8 adds device bandwidth limits, audit details, indexes and retention.
- [v9](../../../crates/meshtern/src/infra/policy_v9.sql) resolves each rule's target inside its tenant before removing device resources. Preserve aliases, mapped addresses, network scope and one-way access. An unresolved reference must roll back the entire migration, including `user_version`. Exercise both paths in [policy_v9.rs](../../../crates/meshtern/tests/policy_v9.rs).
- v14 keeps the enrolled hostname in `device.name`. Read `coalesce(display_name, name)` for presentation only. Use the hostname for MagicDNS and provisioning. A rename must preserve the binding, device and membership IDs, grant generations and addresses. Cover both scope checks and unchanged DNS in [rbac.rs](../../../crates/meshtern/tests/rbac.rs).

## Online backup and recovery

`Store::backup` pins a read-only WAL snapshot while a short writer guard verifies the epoch and fence. It releases that guard before `snapshot.backup(rusqlite::MAIN_DB, destination, None)` uses the `rusqlite::backup` API. The destination must be new and receives mode `0600` on Unix. Copying a live database file can omit committed WAL pages.

[POST /api/v1/tenants/{tenant}/settings/backup](../../../crates/meshtern/src/api/settings.rs) requires global `settings:admin` and uses `spawn_blocking`. It checks the exported snapshot for other tenants, returning `409 BACKUP_REQUIRES_SINGLE_TENANT` if any exist. A successful download is a `no-store` attachment named `meshtern-backup.db`.

Recover offline with `recover` and `recover-admin`. Recovery advances the epoch, replaces the fence and invalidates old access. Verify rollback and stale backups in [authority.rs](../../../crates/meshtern/tests/authority.rs), repeated opens in [rbac.rs](../../../crates/meshtern/tests/rbac.rs), and v5 upgrades, settings and export authorization in [beta3_backend.rs](../../../crates/meshtern/tests/beta3_backend.rs).
