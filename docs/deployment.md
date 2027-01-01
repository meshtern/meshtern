# Deploy and operate MeshTern

Start with the [container](../README.md#container-deployment), a [release bundle](../README.md#releases) or a [source build](../README.md#start-a-local-center). The examples below use Bash and assume `meshtern` is on your `PATH`. Run commands that reference `deploy/` from the repository root.

[First network](#first-network) · [Linux enrollment](#connect-a-linux-device) · [Gateways and DNS](#gateways-and-dns) · [Local images](#build-locally) · [Recovery](#backup-and-recovery)

## Remote access

Before running `init`, decide which names and IP addresses clients will use. Include them in `--hosts` so they appear in the server certificate. Initialize each center home or Compose volume **once**.

### Port migration

| Listener | v0.0.1-alpha.1 | v0.0.1-alpha.2 |
| --- | --- | --- |
| Management HTTPS (default) | TCP 8443 | TCP 3001 |
| Management HTTP behind a TLS proxy | Unavailable in release | TCP 3000 |
| Device gRPC with mutual TLS | TCP 8444 | TCP 28444 |
| Endpoint discovery | UDP 8444 | UDP 28444 |

Update firewall rules, reverse proxy upstreams and client URLs together. Existing device profiles retain their saved URLs. To keep those clients connected, set `MESHTERN_HTTPS_PORT=8443` and `MESHTERN_CONTROL_PORT=8444` on a standalone center, or set `MESHTERN_HOST_HTTPS_PORT=8443` and `MESHTERN_HOST_CONTROL_PORT=8444` with Compose. Reuse the existing home and CA.

### Listener configuration

`meshtern serve` uses explicit CLI addresses first, then full environment addresses, then the bind IP and port settings below. Full addresses include the port, for example `[::1]:3001`.

| Environment variable | Default | Effect |
| --- | --- | --- |
| `MESHTERN_BIND` | `127.0.0.1` (image `0.0.0.0`) | IPv4 or IPv6 address for both services |
| `MESHTERN_HTTPS` | unset | Full management address, equivalent to `--https` in either mode |
| `MESHTERN_PLAIN_HTTP` | `false` | `true` or `1` selects HTTP like `--plain-http` |
| `MESHTERN_PORT` | unset | Overrides either management port below |
| `MESHTERN_HTTP_PORT` | `3000` | HTTP port |
| `MESHTERN_HTTPS_PORT` | `3001` | HTTPS port |
| `MESHTERN_GRPC_ADDR` | unset | Full control address, equivalent to `--grpc` |
| `MESHTERN_CONTROL_PORT` | `28444` | Control TCP and discovery UDP port |
| `MESHTERN_TRUSTED_PROXIES` | empty | Comma-separated IP addresses or CIDRs, equivalent to `--trusted-proxies` |

For **Compose**, export `MESHTERN_LISTEN` with the server's bind address before following the [container steps](../README.md#container-deployment). Keep it set for subsequent Compose commands. Replace the loopback-only host list in the `init` command with, for example, `--hosts vpn.example.org,localhost,127.0.0.1`.

The [Compose file](../deploy/compose.yaml) reserves both management ports. Only the selected protocol listens. Set `MESHTERN_HOST_HTTP_PORT` (3000), `MESHTERN_HOST_HTTPS_PORT` (3001) and `MESHTERN_HOST_CONTROL_PORT` (28444 TCP and UDP) to change host ports on `MESHTERN_LISTEN` (default `127.0.0.1`). Use the three protocol-specific port variables above for container ports. The center runs as UID 65532 with a read-only root filesystem and all capabilities dropped. Its named volume holds `/var/lib/meshtern`.

Redis is optional. To use the bundled cache, uncomment `MESHTERN_REDIS_URL: redis://redis:6379/0` in the center environment and run `docker compose -f deploy/compose.yaml --profile redis up -d`. The profile alone starts Redis without connecting the center. For an external cache, set `MESHTERN_REDIS_URL` to a `redis://` or `rediss://` URL. SQLite remains the source of truth for sessions and one-time MFA challenges.

For a **standalone center**, use a private home. This example binds both services to all IPv4 interfaces. Adjust the addresses for your server and allow the ports above from your clients.

```sh
export MESHTERN_HOME="$HOME/.meshtern/center"
meshtern init --hosts vpn.example.org,localhost,127.0.0.1
meshtern serve --https 0.0.0.0:3001 --grpc 0.0.0.0:28444
```

Distribute the deployment's `ca.pem` to clients. The CLI and desktop service accept public and system roots alongside this CA for management HTTPS. Device gRPC trusts only the deployment CA and requires a client certificate. Keep `operator.token` private. A proxy that replaces the source IP on the control connection can interfere with discovery and inbound source checks.

### Certificate renewal and address changes

With automatic renewal enabled, the center renews its server certificate during the final 30 days of validity. It keeps the deployment CA and the current subject alternative names (SANs). The management HTTPS and control gRPC listeners load the new certificate for new connections without a restart. Manage a reverse proxy's own certificate separately.

Online agents also rotate their device credentials automatically in the final 30 days. The center keeps the previous and new credentials in two slots during the handover so an interrupted update can retry. Keep the device home writable and allow access to both management HTTPS and control gRPC.

Before moving the center, open **Settings** in the console and reissue the server certificate online with both the old and new DNS names or IP addresses in the SAN list. Test the new addresses, migrate clients and remove the old SANs only after the move. Reissuing the certificate keeps the CA and leaves saved client URLs unchanged.

### HTTPS reverse proxy

For a local Nginx or Caddy proxy, run `meshtern serve --plain-http --trusted-proxies 127.0.0.1,::1`. With Compose set `MESHTERN_PLAIN_HTTP=true` and put the proxy's actual source address as seen by the container in `MESHTERN_TRUSTED_PROXIES`. Restrict the HTTP listener to the proxy and local clients. TCP 28444 still requires device mTLS.

For Nginx on the same host, put this location in the HTTPS server block. Use the center's private address if the proxy runs elsewhere.

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP $remote_addr;
}
```

Rate limits use the TCP peer unless it matches a trusted IP or CIDR (for example `127.0.0.1,::1,10.0.0.0/8`). For trusted peers the center reads `X-Forwarded-For` from right to left, using the first valid untrusted IP or the leftmost valid IP if all are trusted. If none are valid, it uses a valid `X-Real-IP` or the peer. Configure the public edge to overwrite incoming client headers as shown above.

The console uses same-origin API paths with `HttpOnly`, `SameSite=Strict` session cookies (while CLI and automation clients use Bearer tokens). The API does not compare `Origin` or `Referer` with the upstream `Host`. Register the public HTTPS URL ending in `/oidc/callback` for OIDC.

Clients default to `https://localhost:3001` and `https://localhost:28444`. Set `MESHTERN_URL` or `--server` (`--url`) and `MESHTERN_GRPC` or `--grpc` for other URLs. Only local `meshtern api` calls support HTTP. With `MESHTERN_PLAIN_HTTP=true`, `meshtern api GET health` defaults to `http://127.0.0.1:3000` unless a URL is supplied.

## First-run setup

1. Initialize the data volume once with `meshtern init`, then start `meshtern serve`. For containers, follow the [Compose commands](../README.md#container-deployment).
2. Trust the center's `ca.pem` on your client. Read `operator.token` from the center home, or run `docker compose -f deploy/compose.yaml exec center cat /var/lib/meshtern/operator.token`.
3. Open the HTTPS console, paste the setup token and enter the organization name, administrator account and password (12–512 bytes). Select **Create and sign in** to enter the console immediately. Keep the file private because the token also authorizes operator API calls.

For unattended setup, set both `MESHTERN_ADMIN_USER` and `MESHTERN_ADMIN_PASSWORD` in the environment of `meshtern serve` or export them before the first `docker compose -f deploy/compose.yaml up -d`. Set `MESHTERN_ORG_NAME` to override the default `MeshTern`. Once an organization exists, subsequent starts ignore these settings. Remove the variables after provisioning.

The Community console and desktop use the only active organization. The CLI also selects it for `meshtern login LOGIN`, `meshtern enroll --name NAME` and `meshtern recover-admin LOGIN`. For older deployments with multiple active organizations, pass `--tenant ORGANIZATION_ID` to these commands. A suspended organization must be reactivated before sign-in. Setup cannot replace a suspended or deleted organization.

Set `MESHTERN_PASSWORD` for CLI sign-in. If the center requests a captcha, open the SVG at the printed path and enter the answer. In a non-interactive shell, rerun login with the printed `--captcha-id` and `--captcha-answer ANSWER`. For two-step sign-in, enter the authenticator code when prompted or supply `--code` or `MESHTERN_OTP`.

## First network

1. Create a network with an unused address pool. Leave the policy empty for default deny, or select an explicit personal or same-network rule.
2. Set allowed networks, admission mode and device limits in **Team → Member groups**. Assign accounts in **Team → Members**.
3. Enroll a client and a destination. Use employee sign-in or issue a scoped key for each unattended device under **Setup keys** (入网密钥). When rules allow automatic admission, review only the exceptions in **Devices → Pending approval**.
4. In **Access control**, select the destination device directly. Grant a source group access to one service, such as TCP 445 on a NAS. Enable bidirectional access only when both sides need to initiate connections. Preview the change, submit it and check delivery receipts for each device.
5. Verify that the service responds and an unrelated port stays closed. Withdraw the grant, check the enforcement receipts and confirm the service is no longer reachable.

See the [console guide](../apps/web/README.md#configure-a-network) for group rules and the [Windows guide](../apps/desktop/README.md#install-on-a-new-machine) for employee devices.

## Connect a Linux device

The agent needs Linux TUN, network administration rights, iproute2 and nftables. Use a privileged Bash shell and a separate home for each device. Replace the example addresses, CA path and device name.

### One-line Linux installation (systemd)

On an amd64 or arm64 host with systemd, run the [installer](../deploy/install-agent.sh) as root. The console command expects `./ca.pem` in your current directory. For an online install, use a trusted HTTPS location serving the same single certificate.

For `--ca-sha256`, copy the root CA's 64-digit X.509 DER SHA-256 fingerprint from **Settings → Certificates and operations** or run `openssl x509 -in ca.pem -outform DER | sha256sum` on the center. Transfer the fingerprint over a trusted channel. PEM line endings do not affect it. Keep the enrollment key out of command arguments and shell history when using the prompts below.

```bash
read -rp 'CA X.509 DER SHA-256: ' pin
read -rsp 'Enrollment key: ' key
echo
curl -fsSL https://raw.githubusercontent.com/meshtern/meshtern/v0.1.2/deploy/install-agent.sh -o install-agent.sh && MESHTERN_ENROLLMENT_KEY="$key" bash install-agent.sh --version v0.1.2 --server https://vpn.example.org:3001 --grpc https://vpn.example.org:28444 --ca-url https://files.example.org/ca.pem --ca-sha256 "$pin"
unset key
```

The installer checks the release archive against `SHA256SUMS.txt`. If `/etc/meshtern/ca.pem` exists, it skips the CA download. A supplied pin must match even for an existing or local CA.

For an offline or private release, copy the script, CA and a verified Linux archive to the device. Use the same prompts above, then run the following command. To use a trusted executable, replace `--bundle ./MeshTern-v0.1.2-Linux-amd64.tar.gz` with `--binary ./meshtern`. First enrollment still needs access to the center.

```bash
MESHTERN_ENROLLMENT_KEY="$key" bash install-agent.sh --bundle ./MeshTern-v0.1.2-Linux-amd64.tar.gz --ca ./ca.pem --ca-sha256 "$pin" --server https://vpn.example.org:3001 --grpc https://vpn.example.org:28444
unset key
```

The device name defaults to the hostname. Use `--name` and `--tenant` to override enrollment settings. If approval is pending, repeat the install with the same options and key after approval. On upgrade, rerun with the same `--home` (default `/var/lib/meshtern`) and service options. An existing `device.json` skips enrollment, preserving the device identity, virtual IP and saved connection settings. The installer restarts the service without needing the key.

Check `systemctl status meshtern-agent`. Run `bash install-agent.sh --uninstall` to stop and disable the service and remove its unit and environment file. Add `--purge` on that same command to delete device state. Repeat any custom `--service-name` and `--home` options. The executable and CA remain installed.

### Manual enrollment

```sh
export MESHTERN_HOME=/var/lib/meshtern/device
export MESHTERN_URL=https://vpn.example.org:3001
export MESHTERN_GRPC=https://vpn.example.org:28444
export MESHTERN_CA=/etc/meshtern/ca.pem
read -rs -p "Setup key: " MESHTERN_ENROLLMENT_KEY
export MESHTERN_ENROLLMENT_KEY
meshtern enroll --name laptop
unset MESHTERN_ENROLLMENT_KEY
```

If approval is pending, wait for the administrator, then repeat the key prompt and enrollment with the same home, name, organization and endpoint. Once the device is active, start the foreground agent in that shell.

```sh
meshtern agent --tun mt0 --listen 0.0.0.0:31000
```

### Discovery and fixed endpoints

Start with automatic discovery and leave both port-opening options off. The agent uses the same port number for UDP, TCP and secure WebSocket (WSS) tunnels. A public IPv4 address on each device is optional.

- **Automatic discovery.** Make the center's gRPC port reachable over UDP as well as TCP. Agents use their tunnel socket to contact the center and assigned edge nodes. Authorized peers send outbound UDP to each other, trying LAN addresses first, then public IPv6 before public IPv4. The default wildcard listener supports both families even when the center uses IPv4.
- **Restricted networks.** If UDP is blocked or the NAT assigns a different port for each destination, provide a reachable TCP/WSS listener or an authorized relay. Peers keep using the working path while retrying direct UDP at coordinated intervals. A required relay stays in use. Some carrier networks still require a relay.
- **Fixed endpoint.** Add `--endpoint 192.0.2.10:31000` to `meshtern enroll` or `--advertise 192.0.2.10:31000` to `meshtern agent`. Use an address peers can reach. For a fixed IPv6 endpoint, also set `--listen '[::]:31000'` on the agent. A fixed endpoint disables the center's UDP port discovery and automatic gateway mapping for this device.

### Optional UDP port access

Both options are disabled by default. Neither changes MeshTern access policy.

- **Gateway mapping.** On a trusted network, set `MESHTERN_PORT_MAPPING=1` for the Linux or Windows agent process or enable `port_mapping` in OpenWrt. With an eligible direct UDP peer, the agent requests a 120-second lease for its UDP tunnel socket on the local IPv4 gateway. It tries NAT-PMP first, then UPnP. A second NAT upstream may still prevent a direct path. Android uses automatic discovery and never requests a gateway mapping.
- **OpenWrt WAN input.** Enable `allow_p2p_wan` separately if this router should accept incoming UDP tunnel traffic from the WAN. The setting is independent of router management access. Leave it off to rely on outbound traffic and any existing firewall rules. If the agent started before fw4 created the WAN input chain, restart the agent once fw4 is ready to retry installation.

During discovery the agent rechecks the route to the center to select the uplink. If a host route sends control traffic through a different gateway from peer traffic, the mapping can stay on the control uplink. Leave mapping off in this configuration.

On an uplink change, disconnect, loss of authorization or shutdown, the agent requests removal when it can still verify the original gateway and port. A lease can remain until expiry if the old default route disappears, the gateway becomes unreachable, or the IGDv2 reply containing a newly assigned port is lost.

### Transport policy

Upgrade the center and agents together. Open the device in **Devices** and select **Config & limits → Tunnel protocols and compliance** to set the allowed protocols. Adjacent nodes try their shared transports in order, from UDP to TCP to WSS. A relay can use TCP on one hop and WSS on the other.

Clearing every protocol blocks data tunnels while keeping the control connection available. A required relay stays in the path. A transport change cannot open an additional application port.

### Status and diagnostics

Open a second shell with access to the same device home. Set `export MESHTERN_HOME=/var/lib/meshtern` for the systemd default or `export MESHTERN_HOME=/var/lib/meshtern/device` for the manual example.

| Command | Result |
| --- | --- |
| `meshtern status` | Show each service's path, local transport and the local DNS listener status |
| `meshtern diagnose TARGET_ID` | Diagnose a device or logical service using its ID from status |
| `meshtern disconnect` / `meshtern connect` | Disconnect or reconnect the local agent |
| `meshtern exit RESOURCE_ID` | Select an authorized personal exit |
| `meshtern exit` | Clear the personal choice. Enforced exit policy takes precedence |

For a direct path, `address_family` identifies the actual tunnel connection (`ipv4` or `ipv6`). Diagnostics report a public IPv6 candidate in `netcheck.public_ipv6` and an active gateway lease in `netcheck.port_mapped`. The `ipv4_mapping` value is `unknown` with fewer than two observations, `consistent` for identical addresses and ports, or `variable` when they differ. Only a working direct path confirms reachability.

`no_common_transport` means adjacent nodes share no allowed protocol. `endpoint_conflict` means multiple peers announced the same address and port.

## Gateways and DNS

Windows and Linux devices can route subnets. Open the device in **Devices** and enable **Subnet router** under **Config & limits**. Subnet routers can also forward authorized DNS traffic. Dedicated DNS gateways and internet exits require Linux. Manage dedicated gateways in **Edge nodes**.

### Subnets and internet exits

In **Network routes**, configure a subnet route with the real LAN prefix. Grant the required services in **Access control**. If sites share a subnet, assign each a distinct mapped prefix for clients. A conflict with a client's local subnet makes the affected mapping unavailable.

On a dedicated Linux gateway, enable IP forwarding for the address families in use. Run [gateway.sh](../deploy/gateway.sh) with administrative rights. This example forwards traffic from tunnel `mt0` through `eth0` to the site's actual LAN prefix, `192.168.1.0/24`.

```sh
bash deploy/gateway.sh up mt0 eth0 192.168.1.0/24
```

The script installs forwarding and masquerading rules with iptables and ip6tables. To remove this deployment, replace `up` with `down` and keep all other arguments identical.

For an **Internet exit**, allow the approved external destinations on the egress path. Exits exclude their own addresses, directly connected networks, private address space and the organization's reserved ranges. Use a subnet route for private sites. Managed exit restrictions can persist after the service stops. Release them through policy while the agent is connected before retiring it.

### Private DNS

A dedicated DNS gateway needs a route to its upstream resolver and can leave IP forwarding disabled. Under **DNS**, select the site subnets served by that resolver. An empty selection uses only subnets published by the same gateway.

Grant access to both the resolver and the relevant subnet services. The resolver maps only addresses the client can access. Use separate upstream resolvers for sites with overlapping private ranges.

The client agent serves authorized A and AAAA records over UDP and TCP at `127.77.0.53:53`. It provides no public recursion. Check `dns_available` in `meshtern status` before changing the system resolver, then test a private name.

```sh
dig @127.77.0.53 nas.bj.corp.example
```

If the agent cannot bind the port, the tunnel and DNS gateway keep running. Free the port or set `MESHTERN_DNS` to another loopback socket, restart the agent and match the forwarder's address and port. The following integrations assume the default listener.

**Linux with dnsmasq.** If dnsmasq already handles system DNS, copy [dnsmasq.conf.example](../deploy/dnsmasq.conf.example) to its active include directory under a dedicated filename. Replace `corp.example` with your private suffix and keep `mesh` for generated device names. Run `dnsmasq --test` before restarting the resolver. To detach it, remove only that file and reload the configuration. See [dnsmasq forwarding options](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html).

**Windows with NRPT.** Preview the [split DNS rules](../deploy/split-dns.ps1) in elevated PowerShell.

```powershell
.\deploy\split-dns.ps1 -Action up -Zone mesh,corp.example -WhatIf
```

Check the suffixes, then run the command without `-WhatIf`. Use `-Action down` with the same suffixes to remove matching MeshTern rules. The script uses [Add-DnsClientNrptRule](https://learn.microsoft.com/en-us/powershell/module/dnsclient/add-dnsclientnrptrule) and [Remove-DnsClientNrptRule](https://learn.microsoft.com/en-us/powershell/module/dnsclient/remove-dnsclientnrptrule).

These system settings persist across sign-out and service stops so private names stay on the private resolver path when the agent is unavailable. Applications that use their own DNS clients may bypass system settings. Access rules still apply to service traffic.

## Build locally

The [Dockerfile](../deploy/Dockerfile) uses Alpine 3.21 with CA certificates and time zone data. Run these commands from the [extracted Linux bundle](../README.md#releases) for your host architecture. Set `arch=arm64` for an arm64 host. Use the bundled static musl executable here. The default Ubuntu debug build depends on glibc.

```sh
arch=amd64
mkdir -p "out/container/linux-$arch"
install -m 755 meshtern "out/container/linux-$arch/meshtern"
cp -R LICENSE NOTICE third-party out/container/
export MESHTERN_IMAGE=meshtern:local
docker compose -f deploy/compose.yaml build
```

Keep `MESHTERN_IMAGE` set and follow the [container steps](../README.md#container-deployment), skipping the pull. Use `init` only with a new volume.

For a **multi-platform image**, stage both `linux-amd64/meshtern` and `linux-arm64/meshtern` under `out/container/` alongside the same notices. Loading both targets requires a multi-platform image store.

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -f deploy/Dockerfile -t meshtern:local --load out/container
```

The [build wrapper](../tools/cargo.sh) pins [huacnlee/cargo](https://github.com/huacnlee/cargo) and protoc. Cargo fetches the engine revision in the [manifest](../crates/meshtern/Cargo.toml) via Git. For a control-only binary, use `--no-default-features --features center --bin meshtern`. To embed the UI, build the Web assets first and use `--features console`, which enables `center`.

### Build the standalone agent

The edge binary uses the same device home, enrollment flow and local commands as `meshtern`. This build excludes the control center, SQLite, Axum and the Web console.

```sh
bash tools/cargo.sh build --locked --profile release-lite \
  --no-default-features --features engine --bin meshtern-agent
target/release-lite/meshtern-agent --version
```

Use `meshtern-agent` in place of `meshtern` in the [Linux device instructions](#connect-a-linux-device). Supported commands are `enroll`, `agent`, `rotate`, `announce`, `status`, `connect`, `disconnect`, `exit` and `diagnose`.

For an OpenWrt router, use a matching musl target such as `--target aarch64-unknown-linux-musl` or `--target x86_64-unknown-linux-musl`. Install the Rust target and configure its C compiler and linker before cross-compiling. The router needs TUN, iproute2 with JSON support and nftables.

For the Android ARM64 CLI, use the Android NDK toolchain and `--target aarch64-linux-android`. Enrollment and key rotation run from a shell with a writable device home. Running the tunnel directly requires network administration privileges, access to `/dev/tun`, iproute2 and nftables. A regular Android app needs a separate `VpnService` integration.

## Upgrading to v0.1.2

Back up the center, then upgrade the center, edge nodes, gateways and both peers in that order. Use the signed Android APK (version code 20) to update an existing release installation. A local debug build cannot replace a release-signed installation.

For [automatic peer discovery](#discovery-and-fixed-endpoints), keep both optional port settings off at first. Verify a direct connection or an authorized relay before changing the firewall. Some networks still require a relay. Gateway mapping and OpenWrt WAN access are independent of router management permissions.

Upgrade both the center and OpenWrt packages before enabling gateway access on a subnet. In the console, new rules for an untranslated IPv4 subnet with a single Linux gateway on the source network include that gateway by default. Clear the option for forwarding only. Existing rules and API requests that omit `target.include_gateway` retain their previous behavior. A gateway that lacks support continues to forward the subnet and reports the local access request as unsupported.

The gateway matches the current private IPv4 addresses on its configured LAN interfaces against the destination and source permissions. OpenWrt's **Router local access** mode further restricts TCP, UDP and IPv4 Ping. Local access stops when control confirmation expires. A device rule still governs the virtual address. Review the service selection before applying an all-ports subnet policy.

### Upgrading older infrastructure

Device display names and custom router services require a center running v0.1.1-rc.1 or later. A v0.1.1-beta.3 gateway can apply the HTTP, HTTPS and Ping presets. The console reports unsupported services separately.

Back up the center before upgrading. On first start, the center upgrades SQLite in a transaction (`v8 → v9 → v10 → v11 → v12 → v13 → v14`). Version 14 adds an optional display name and keeps the original hostname for DNS and enrollment. Existing IP mappings, aliases, certificates, and logical subnet, DNS, and exit services remain in place. A failed migration leaves the transaction uncommitted. To roll back, use the [pre-upgrade backup](#backup-and-recovery) with the matching binary. Do not run an older center against the upgraded database.

Upgrade the center before the OpenWrt agent and LuCI package. [Router service management](../apps/openwrt/README.md#services-on-the-router) defaults to **Off** on new installations. An enabled beta.3 switch becomes **Custom** with the same allowed services. **Allow all** follows explicit grants in **Access control**. Existing device rules that also grant LAN access still require a matching subnet policy. Existing manual firewall rules remain in place.

A replacement device has its own ID even if its name is unchanged. For personal devices, use a self rule to cover new enrollments under the same account. For infrastructure, assign an administrator-managed tag and grant access to that tag. Check the resulting changes in **Access control**.

## Backup and recovery

Run the backup against the current **center** home. Choose a new destination for each snapshot. Preserve the deployment home and issuer material separately. The SQLite snapshot alone cannot restore the whole deployment.

```sh
meshtern backup /secure/path/snapshot.db
```

**Restore offline.** Stop the center and isolate any older running copy. Point `MESHTERN_HOME` at the existing center home before restoring the snapshot.

```sh
meshtern recover /secure/path/snapshot.db
```

Recovery advances the authority epoch, clears service rules and sessions, disables enrollment keys and accounts, and revokes old device identities.

**Restore administrator access.** Independently verify the identity of an existing administrator. While the center is still stopped, replace `ORGANIZATION_ID` and `LOGIN` below. This command reactivates the first administrator in an organization with no active accounts.

```sh
read -rs -p "New administrator password: " MESHTERN_PASSWORD
export MESHTERN_PASSWORD
meshtern recover-admin LOGIN
unset MESHTERN_PASSWORD
```

Start the center with its original listener settings. Review the restored configuration, reauthorize accounts, enroll devices again and recreate approved service rules.

## Release reference

Run `./meshtern --version` on Linux or `.\service\meshtern.exe --version` on Windows. Keep `desktop\MeshTern.exe` with its `nsh` directory and `service\meshtern.exe` with `service\wintun.dll`. The Windows ZIP includes `deploy\install-service.ps1`. Both platforms include `LICENSE`, `NOTICE` and `third-party/`. The [release](https://github.com/meshtern/meshtern/releases) includes matching EasyTier source as `MeshTern-EasyTier-061c97cda8d9.tar.gz`. See [NOTICE](../NOTICE) for rebuild instructions.

The center, agent, console and desktop app share a version. Releases progress through four maturity stages: early preview builds use `-alpha.N`, public beta builds use `-beta.N`, feature-frozen release candidates use `-rc.N` (each starting at 1), and production releases drop the prerelease suffix (`vX.Y.Z`). During 0.x, compatible fixes increment the patch number. New capabilities or breaking changes increment the minor number. Release notes document migrations. Published tags and binaries are immutable.

See the [P1–P4 validation report](./p1-p4-validation.md) for measurements, failed runs, reproduction commands and remaining physical platform checks. The [P0 report](./p0-validation.md) covers the original engine experiment. The [roadmap](./roadmap.md) reserves P5 for future work and P6 for release acceptance.
