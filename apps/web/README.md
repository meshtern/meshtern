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

**Devices** opens by default. Select **Dashboard** at the top of the sidebar to see online devices and edge nodes, access rules, the P2P direct rate, connection trends and relay throughput. Review pending enrollments, edge node status and recent deliveries below the charts.

## Configure a network

1. In **Networks**, create a network and an address pool. **Deny by default** starts with zero rules. Administrators with global network and policy write permissions can start with **My devices** or **Same network**. Both create an ordinary, editable rule.
2. In **Members → Member groups**, set permitted networks, approval mode, limits and sign-in requirements. Assign accounts in **Members**. Manage roles and API token profiles under **Roles & permissions** and issue keys under **Enrollment keys**.
3. On the **Devices** home page, open **Pending approval** to review requests. Expand **Relay throughput** for connection and traffic history. Open a device to set protocols, bandwidth and identity tags. A global device administrator can assign `tag:nas` to make a device independent of its registrant. Selecting neither UDP nor TCP blocks data tunnels while preserving policy delivery.
4. Open **Devices → Edge nodes** to manage relay, STUN, gateway and exit capabilities. Deployment generates Docker Compose and CLI instructions with a one-time key. Publish routes and exits from a node’s drawer. A Linux device with **Subnet router** enabled can also route subnets and DNS.
5. In **DNS**, review MagicDNS names and configure Split DNS upstreams. For a separate DNS gateway select **Subnets for DNS answers** in the same network with distinct backend ranges. Leave this empty for subnets on the same gateway. Grant access to both the resolver and the relevant subnets.
6. In **Access control → Visual rules**, choose a source network, devices or groups, a target and ports. Device targets support bidirectional access. Set short `.mesh` aliases on a specific device rule. Save to the draft and switch to **JSON policy** to edit, import or export the same `{"rules":[...]}` document. Omitted rules are marked for deletion. Preview the entire batch and confirm after reviewing gains, losses, retained grants and conflicts.
7. Use **Connectivity test** to check a source device, network, destination, protocol and port against the applied policy. Check delivery progress under the notification bell. Refresh a stale preview and confirm the new impact.
8. In **Settings → Certificates and operations**, download the public CA or an online backup and manage temporary support access. The server checks the operator’s grant on each delegated request.

## Browser tests

```sh
npm run build --prefix apps/web
bash tools/cargo.sh build --locked --features console
(cd apps/web && npx playwright install chromium)
npm test --prefix apps/web
MESHTERN_EMBEDDED=1 npm test --prefix apps/web
```

Tests launch a disposable center with a temporary CA on loopback and enroll real CLI devices. They cover the desktop and compact layouts, keyboard navigation, role boundaries, support revocation, concurrent edits, first-run setup and enrollment decisions. Windows uses Edge by default. Set `MESHTERN_BIN` to the absolute executable path or `MESHTERN_BROWSER` to a Playwright browser channel to override the defaults. The first run serves `apps/web/dist/` from disk. The second uses the embedded console. Set `MESHTERN_VERIFICATION_DIR` to an absolute directory outside the repository for 1440×900 screenshots of sign-in, devices, settings and edge nodes. Other snapshots use Playwright’s test output directory.
