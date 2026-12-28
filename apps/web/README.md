# MeshTern Web Console

The Community console is a bilingual React application served by the MeshTern HTTPS listener. Same-origin API calls use the `HttpOnly`, `SameSite=Strict` session cookie. Refreshing the page restores an active session. Signing out revokes the session and clears the cookie. The browser stores language, theme and onboarding preferences locally. The OIDC callback uses session storage for the organization and state while the browser visits the identity provider.

## Build

Run from the repository root in Linux or WSL2 with Node.js 22.12+ and the [Rust build prerequisites](../../README.md#start-a-local-center). The build script pins huacnlee/cargo. The Cargo manifest pins the engine repository by commit.

```sh
npm ci --prefix apps/web
npm run build --prefix apps/web
bash tools/cargo.sh build --locked --release --features console
target/release/meshtern --home ./center init --hosts localhost,127.0.0.1
target/release/meshtern --home ./center serve
```

Initialize a new home only once. Trust its public CA and open `https://localhost:3001/`. Paste the contents of `operator.token`, enter the organization name, administrator account and password, then choose **Create and sign in**. Later visits show the organization name. Enter your account and password, then the authenticator code if prompted. Image verification runs on the center and can be refreshed by clicking the image. Configured SSO is also available.

For a smaller control-only binary, add `--no-default-features` to the build. For UI development, build the assets, then run `meshtern --home ./center serve --web apps/web/dist`. Restart after rebuilding assets. Only the fixed console assets and the login callback are served.

## Configure a network

1. Create a network and an address pool. In **Groups**, choose the permitted networks, approval mode, device limits and sign-in requirements.
2. Assign members to that group. Eligible accounts can enroll automatically. Use **Admission** to issue enrollment keys and approve pending requests.
3. In **Access policies**, choose an existing resource or an active device on the selected network. The console reuses the device's resource or creates one with the policy. Choose the source group and a service preset or custom ports. **Save and apply** checks the impact and applies an enabled rule immediately if it removes no access. Review and confirm changes that remove access, disable a rule or delete it.
4. Check delivery progress by device. A submitted change can still be awaiting an executor. If another change invalidated a preview, refresh it and review the new result.
5. Open **Settings → Certificates and operations** to download the public CA or an online backup and manage temporary support access. The server checks the operator’s grant on each delegated API request.

In **Devices → Details → Tunnel protocols, tags and compliance**, choose UDP or TCP, or enable both. Clearing both protocols blocks data connections on the node. The device can still receive policy updates.

To route a subnet through an active Linux device, enable **Subnet router** in its details. The subnet and DNS gateway pickers list these devices alongside gateway satellites in the selected network.

For a dedicated DNS gateway, edit **Resources → DNS upstream** and select **Subnets for DNS answers**. Choose resources in the same network with distinct backend ranges. Leave this empty when the same gateway publishes the subnets. Access policies must grant both the resolver and the relevant subnet services.

## Browser tests

```sh
npm run build --prefix apps/web
bash tools/cargo.sh build --locked --features console
(cd apps/web && npx playwright install chromium)
npm test --prefix apps/web
MESHTERN_EMBEDDED=1 npm test --prefix apps/web
```

Tests launch a disposable center with a temporary CA on loopback and enroll real CLI devices. They cover the desktop and compact layouts, keyboard navigation, role boundaries, support revocation, concurrent edits, first-run setup and enrollment decisions. Windows uses Edge by default. Set `MESHTERN_BIN` to the absolute executable path or `MESHTERN_BROWSER` to a Playwright browser channel to override the defaults. The first run serves `apps/web/dist/` from disk. The second uses the embedded console. Set `MESHTERN_VERIFICATION_DIR` to an absolute directory outside the repository for 1440×900 screenshots of sign-in, the dashboard, settings and satellites. Other snapshots use Playwright’s test output directory.
