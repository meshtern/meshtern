# Backend quality guidelines

## Reproduce the build

Run from the repository root on Linux or WSL2. [tools/cargo.sh](../../../tools/cargo.sh) verifies and runs the pinned `huacnlee/cargo` release, sets up `protoc` and disables automatic Cargo fork updates. Keep `Cargo.lock` synchronized and run locked checks. Build Web assets before enabling `console`.

```sh
python3.13 tools/preflight.py
npm run build --prefix apps/web
bash tools/cargo.sh fmt --all -- --check
bash tools/cargo.sh clippy --workspace --locked --features console,lab --tests --no-deps -- -D warnings
bash tools/cargo.sh clippy --locked --no-default-features --features engine --bin meshtern-agent -- -D warnings
bash tools/cargo.sh test --workspace --locked --features console
bash tools/cargo.sh build --locked --features console
git diff --check
```

## Keep features isolated

| Target | Required boundary |
| --- | --- |
| [meshtern](../../../crates/meshtern/Cargo.toml) | Defaults to `center` and `engine`. The full CLI requires `center`. Keep SQLite, Axum routes, management authentication and policy compilation behind that feature. `console` enables `center` and embeds `apps/web/dist/`. |
| [meshtern-agent](../../../crates/meshtern/src/agent.rs) | Build with `--no-default-features --features engine --bin meshtern-agent`. The `release-lite` profile optimizes for size. Keep the shared edge CLI independent of server code. |
| [meshtern-android](../../../crates/meshtern-android/Cargo.toml) | Builds a `cdylib` and `rlib` against `meshtern` with defaults disabled and `engine` enabled. Share the device client and views. Keep JNI and platform resources in the bridge. |
| `lab` | Enables the center and engine for tests. Guard instrumented engine observations with both `feature = "lab"` and `debug_assertions`. |

Workspace feature unification can conceal an accidental center dependency. Inspect the two standalone normal dependency trees with `bash tools/cargo.sh tree --locked -p meshtern-android -e normal` and `bash tools/cargo.sh tree --locked -p meshtern --no-default-features --features engine -e normal`. Neither should pull in `rusqlite` or the Axum server.

## Regression invariants

Use real temporary deployments from [tests/common/](../../../crates/meshtern/tests/common) for behavior that crosses SQLite, HTTP or gRPC. Select the closest existing test for a specific regression.

- [authority.rs](../../../crates/meshtern/tests/authority.rs) and [enrollment.rs](../../../crates/meshtern/tests/enrollment.rs) cover rollback, recovery, single-use enrollment, address exclusivity and cooling.
- [beta3_backend.rs](../../../crates/meshtern/tests/beta3_backend.rs) and [rbac.rs](../../../crates/meshtern/tests/rbac.rs) cover migration, challenge consumption, immediate settings changes, export permissions and scoped access.
- [control.rs](../../../crates/meshtern/tests/control.rs) checks current sessions and network visibility in telemetry. [policy.rs](../../../crates/meshtern/tests/policy.rs) and [satellites.rs](../../../crates/meshtern/tests/satellites.rs) cover policy enforcement and live route dependencies. A Linux Device Subnet Router retains its regular device identity.
- [scale.rs](../../../crates/meshtern/tests/scale.rs) contains the explicitly ignored wall-clock mTLS load test. Report it separately from the default suite. Use [system tests](../../../tests/lab) for tunnel and operating-system behavior.

For console changes run [both Playwright modes](../frontend/quality-guidelines.md). For a release, match the package version, `--version`, `/api/v1/health` and the container image in a generated satellite deployment plan.
