# Backend directory structure

The workspace builds `crates/meshtern`. [lib.rs](../../../crates/meshtern/src/lib.rs) defines the public modules and includes the generated gRPC bindings from [control.proto](../../../proto/control.proto). `src/main.rs` owns CLI dispatch.

## Module boundaries

Paths below are relative to `crates/meshtern/src/`. Keep the public imports in the module entry files when moving implementations into private children.

| Entry | Responsibilities and private children |
| --- | --- |
| [api.rs](../../../crates/meshtern/src/api.rs) | HTTP listener, console assets, tenant extraction and route registration. `api/sessions.rs` handles setup, authentication and public rate limits. `admin.rs`, `devices.rs`, `operations.rs` and `inventory.rs` handle their route groups. |
| [policy.rs](../../../crates/meshtern/src/policy.rs) | Loads tenant policy, validates resources and isolates conflicting grants. `policy/rules.rs` defines selectors and rule checks, `compiler.rs` builds grants, and `view.rs` defines the device views. |
| [control.rs](../../../crates/meshtern/src/control.rs) | Owns `Center`, the gRPC service and the policy cache. `control/stream.rs` drives device subscriptions, `snapshot.rs` signs and verifies views and records delivery, and `discovery.rs` tracks UDP endpoints. |
| [engine/mod.rs](../../../crates/meshtern/src/engine/mod.rs) | Runs the tunnel agent with the `engine` feature. `engine/node.rs` reconciles installed views and routes. `node/links.rs` manages peer links and probes, and `node/packets.rs` handles packet selection, forwarding and delivery. |

Account and role decisions live in `auth.rs` and `rbac.rs`. Satellite capabilities and deployment plans live in `satellites.rs`. Use `store.rs` and `schema.sql` for SQLite persistence and `changes.rs` for policy preview, submission and operation tracking.

## Verification

Integration tests live under `crates/meshtern/tests/` with shared fixtures in `tests/common/`. Build `web/dist/` before compiling with `console`. Run Rust checks through `bash tools/cargo.sh` from the workspace root.
