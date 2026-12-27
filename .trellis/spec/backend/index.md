# Backend development guidelines

Start with the [workspace manifest](../../../Cargo.toml) and identify which binary or library consumes the change. The center, lightweight agent and Android library share code but have different dependency limits.

| Guide | Use it to decide | Status |
| --- | --- | --- |
| [Directory structure](./directory-structure.md) | Where to put an HTTP route, policy decision, device action or platform binding | Active |
| [Database guidelines](./database-guidelines.md) | How to scope a query, select a transaction, migrate or back up SQLite | Active |
| [Error handling](./error-handling.md) | Which fault and transport status a caller should receive | Active |
| [Logging guidelines](./logging-guidelines.md) | What belongs in the tenant audit trail, stderr and diagnostics | Active |
| [Quality guidelines](./quality-guidelines.md) | Which builds and invariants cover each feature combination | Active |

## Before editing

- Locate the entry point and follow the call through authorization, persistence and any affected control stream.
- Check the nearest [integration test](../../../crates/meshtern/tests) and the [cross-layer guide](../guides/cross-layer-thinking-guide.md) for shared contracts.

## Before handoff

Run the [quality checks](./quality-guidelines.md). Verify both the successful request and the relevant denial or rollback. Report any skipped platform or load tests separately.
