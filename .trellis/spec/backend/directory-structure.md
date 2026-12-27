# Backend directory structure

The [Cargo workspace](../../../Cargo.toml) contains [crates/meshtern/](../../../crates/meshtern) and [crates/meshtern-android/](../../../crates/meshtern-android). Keep shared behavior in Rust and platform lifecycle code in the consuming app.

## Entry points

- [main.rs](../../../crates/meshtern/src/main.rs) dispatches the full `meshtern` CLI, including initialization, serving and recovery. `windows.rs` integrates the Windows service.
- [agent.rs](../../../crates/meshtern/src/agent.rs) builds `meshtern-agent`. Both binaries dispatch device commands through [edge.rs](../../../crates/meshtern/src/edge.rs). Add a shared enrollment, status or `diagnose` option there.
- [lib.rs](../../../crates/meshtern/src/lib.rs) re-exports public modules from the private `domain` and `infra` trees. Preserve imports such as `meshtern::policy` and `meshtern::client`. Keep `mapping` and `limits` internal.
- [build.rs](../../../crates/meshtern/build.rs) generates `wire` from [proto/control.proto](../../../proto/control.proto). Only `center` builds the gRPC server bindings.

## Module ownership

Paths are relative to [crates/meshtern/src/](../../../crates/meshtern/src).

| Path | Responsibility |
| --- | --- |
| [api/mod.rs](../../../crates/meshtern/src/api/mod.rs) | Listener, asset routes, tenant extraction and route registration. `admin.rs`, `devices.rs`, `inventory.rs`, `operations.rs` and `sessions.rs` adapt HTTP requests. `api/settings.rs` handles settings, CA and backup downloads. |
| [domain/mod.rs](../../../crates/meshtern/src/domain/mod.rs) | `auth.rs`, `oidc.rs` and `rbac.rs` own identity and authorization. `domain/settings.rs` validates and applies runtime settings. `enroll.rs`, `network.rs`, `mapping.rs` and `lease.rs` handle enrollment, addressing and leases. `satellites.rs` owns capabilities and deployment plans. |
| [domain/policy/](../../../crates/meshtern/src/domain/policy) | `mod.rs` loads policy and checks conflicts, `rules.rs` defines selectors, `compiler.rs` builds grants and `view.rs` holds device views. Without `center`, `policy` resolves directly to `view.rs`. `domain/changes.rs` manages policy changes and progress. |
| [control/](../../../crates/meshtern/src/control) | `Center`, gRPC and policy cache. `discovery.rs` tracks UDP endpoints, `snapshot.rs` signs views, `stream.rs` handles subscriptions and probes, and `control/telemetry.rs` retains in-memory samples scoped to visible devices and networks. |
| [infra/](../../../crates/meshtern/src/infra) | `client.rs` and `identity.rs` serve device profiles and credentials. `infra/captcha.rs` generates offline SVG challenges. `limits.rs` controls request budgets, `error.rs` defines faults, and `store.rs` owns SQLite alongside `schema.sql`. |
| [engine/](../../../crates/meshtern/src/engine) | `engine/employee.rs` shares employee login and network enrollment. `desktop.rs` and `ipc.rs` support local clients. `engine/mobile.rs` exposes the Unix tunnel lifecycle. `node/` installs views, manages links and forwards packets. DNS, flows, gateways, routes, relays and transports stay in their respective modules. |

## Platform boundaries

[crates/meshtern-android/src/](../../../crates/meshtern-android/src) exports `Bridge` from `bridge.rs` and JNI entry points from `native.rs`. [apps/android/](../../../apps/android) owns the Android `VpnService` and TUN handoff. [apps/openwrt/](../../../apps/openwrt) packages the engine-only binary, procd service and LuCI app. Neither target needs the control center.

[apps/web/](../../../apps/web) builds the five assets served by `api/mod.rs`. Build `apps/web/dist/` before enabling `console`. The `--web apps/web/dist` option loads the same files from disk.

## Tests and evidence

[Rust integration tests](../../../crates/meshtern/tests) share fixtures in `tests/common/` inside the crate. [System tests](../../../tests/lab) use the [network harness](../../../docs/archive/p0/lab.py). The archived PoC stays outside the workspace. Keep its original ZIPs and [JSONL evidence](../../../docs/archive/evidence) with the [validation records](../../../docs/p1-p4-validation.md#reproduction).
