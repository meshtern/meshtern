# MeshTern Web Console

The Community console is a bilingual React application served by the MeshTern HTTPS listener. It uses same-origin API calls. Session credentials remain in memory. Preferences store the selected language locally. The OIDC callback uses session storage for the organization and state while the browser visits the identity provider.

## Build

Run from the repository root in Linux or WSL2 with Node.js 22.12+ and the Rust build prerequisites. The build script pins huacnlee/cargo and the Community EasyTier adapter.

```sh
npm ci --prefix web
npm run build --prefix web
bash tools/cargo.sh build --locked --release --features console
target/release/meshtern --home ./center init --hosts localhost,127.0.0.1
target/release/meshtern --home ./center serve
```

Initialize a new home only once. Trust the public CA from that home on the intended clients. Open `https://localhost:8443/`. In **Platform**, use the private `operator.token` to create an organization and record its ID. Sign out and log in as that organization's first administrator. A platform operator needs a separate, scoped, unexpired grant to open a support session.

For a smaller control-only binary, add `--no-default-features` to the build. For UI development, build the assets, then run `meshtern --home ./center serve --web web/dist`. Restart after rebuilding assets. Only the fixed console assets and the login callback are served.

## Configure a network

1. Create a network and an address pool. Set admission rules for a group, including permitted networks, approval mode, device limits and any sign-in requirements.
2. Assign members to that group. Eligible accounts can enroll automatically. Review exceptional requests in **Devices**.
3. Publish a destination in **Resources**. In **Access policies**, select the source group, service, schedule and any restricted path. Review the changes before submitting.
4. Check delivery progress by device. A submitted change can still be awaiting an executor. If another change invalidated a preview, refresh it and review the new result.
5. Use the organization settings to grant and revoke temporary support access. The console polls the active grant every 2.5 seconds. The server checks it on each tenant request.

## Browser tests

```sh
npm run build --prefix web
bash tools/cargo.sh build --locked --features console
(cd web && npx playwright install chromium)
MESHTERN_EMBEDDED=1 npm test --prefix web
```

Tests launch a disposable center with a temporary CA on loopback and enroll real CLI devices. They cover the desktop and compact layouts, keyboard navigation, role boundaries, support revocation, concurrent edits, the tenant limit and enrollment decisions. Windows uses Edge by default. Set `MESHTERN_BIN` to the absolute executable path or `MESHTERN_BROWSER` to a Playwright browser channel to override the defaults. Omit `MESHTERN_EMBEDDED` to test the files in `dist`. Screenshots in `out` contain only the test tenant.
