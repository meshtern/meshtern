# Backend directory structure

The Cargo workspace builds [crates/meshtern](../../../crates/meshtern). Keep source code under `apps/`, `crates/`, `deploy/`, `docs/`, `proto/`, `tests/` and `tools/`. Run [preflight](../../../tools/preflight.py) from the repository root to check these boundaries.

## Rust modules

Paths in the table are relative to [crates/meshtern/src](../../../crates/meshtern/src). [lib.rs](../../../crates/meshtern/src/lib.rs) exposes `api`, `control`, the feature-gated `engine` and the generated `wire` bindings. It re-exports public modules from the private `domain` and `infra` layers so callers keep imports such as `meshtern::policy` and `meshtern::store`. Keep `mapping` and `limits` internal. The binary uses `main.rs` for CLI dispatch and `windows.rs` for the Windows service.

| Entry | Files and ownership |
| --- | --- |
| [api/mod.rs](../../../crates/meshtern/src/api/mod.rs) | HTTP listener, console assets, tenant extraction and route registration. `admin.rs`, `devices.rs`, `inventory.rs`, `operations.rs` and `sessions.rs` own their route groups. |
| [control/mod.rs](../../../crates/meshtern/src/control/mod.rs) | `Center`, the gRPC service and policy cache. `discovery.rs` tracks UDP endpoints, `snapshot.rs` handles signed views and delivery, and `stream.rs` drives subscriptions. |
| [domain/mod.rs](../../../crates/meshtern/src/domain/mod.rs) | Account and role decisions in `auth.rs`, `oidc.rs` and `rbac.rs`. Enrollment, addressing and leases in `enroll.rs`, `network.rs`, `mapping.rs` and `lease.rs`. Policy operations in `changes.rs` and satellite capabilities and deployment plans in `satellites.rs`. |
| [domain/policy/mod.rs](../../../crates/meshtern/src/domain/policy/mod.rs) | Tenant policy loading and conflict checks. `rules.rs` defines selectors and rules, `compiler.rs` builds grants and `view.rs` defines device views. |
| [engine/mod.rs](../../../crates/meshtern/src/engine/mod.rs) | Tunnel runtime. `desktop.rs` and `ipc.rs` serve local clients. `dns.rs`, `flows.rs`, `gateway.rs`, `packet.rs`, `relay.rs`, `routes.rs`, `streams.rs`, `transport.rs` and `windows.rs` handle networking and platform integration. `lab.rs` provides debug-only instrumentation with the `lab` feature. |
| [engine/node/mod.rs](../../../crates/meshtern/src/engine/node/mod.rs) | Installed views and routes. `links.rs` manages peers and probes. `packets.rs` handles selection, forwarding and delivery. |
| [infra/mod.rs](../../../crates/meshtern/src/infra/mod.rs) | `client.rs`, `error.rs`, `identity.rs` and `limits.rs` provide client, error, identity and rate-limit facilities. Keep `store.rs` beside [schema.sql](../../../crates/meshtern/src/infra/schema.sql) for SQLite initialization. |

[build.rs](../../../crates/meshtern/build.rs) compiles [proto/control.proto](../../../proto/control.proto). Build `apps/web/dist/` with `npm run build --prefix apps/web` before enabling `console`. The HTTP module embeds the five assets relative to the crate manifest. The `--web apps/web/dist` option serves the same files from disk.

## Tests and evidence

Run Rust checks through `bash tools/cargo.sh` from the repository root. [Rust integration tests](../../../crates/meshtern/tests) share fixtures in `crates/meshtern/tests/common/`. [System tests](../../../tests/lab) use the network harness in [docs/archive/p0/lab.py](../../../docs/archive/p0/lab.py). The archived PoC is outside the workspace. Its build stages the sources in the P0 cache. Keep its original ZIPs and the [JSONL evidence](../../../docs/archive/evidence) with the [validation records](../../../docs/p1-p4-validation.md#reproduction).
