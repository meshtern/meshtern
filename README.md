# MeshTern Community

MeshTern connects people to specific services across private networks. A team can grant a group access to a NAS on one TCP port, approve eligible devices automatically and send exceptions to an administrator. The destination enforces the grant even if the source ignores a withdrawal.

The current milestone covers P1–P4. The control center uses Rust, SQLite, HTTPS and a mutually authenticated gRPC device stream. The Web console uses React and TypeScript. Windows has a separate NSH application and background service. Linux provides the CLI, endpoint agent, relay and gateway roles.

**Community is the open-source edition.** Both development repositories are private pending publication. The Community release will include the control center, agent, UI, [adapted EasyTier engine](https://github.com/r1172464137/MeshTern-EasyTier/tree/4a2eb158abc4cd9096dc6f7efc23c7dd3ac8a2c4) and build instructions. The engine maintains [upstream history](https://github.com/EasyTier/EasyTier/tree/f7186de73ef4fbd63f1c0b778fbd56919977058a) and the [upstream license](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/LICENSE). Community deployments support three tenants, each with multiple networks.

The future commercial edition will use an independently developed network engine. It will share neither EasyTier code nor the Community adaptations. Community development will continue. See the [edition plan](docs/editions.md) for scope and publication status.

## Releases

Community starts at `v0.0.1-beta.1`. The controller, agent, console and desktop app share a version. For each release, use `-beta.N` for testing and `-rc.N` for feature-frozen candidates, starting each counter at 1. Drop the suffix after release acceptance. During 0.x, increment the patch number for compatible fixes and the minor number for new capabilities or breaking changes. Document any migration steps in the release notes. Never replace a published tag or its binaries.

The evaluation bundles contain unsigned binaries with the Web console embedded. Check the archive against `SHA256SUMS` before extraction. Linux provides `./meshtern` and Windows provides `.\service\meshtern.exe`. Run `meshtern --version` to check the installed version. Skip compilation and substitute the executable for your platform wherever the commands use `target/debug/meshtern` or `meshtern`. For the container example, copy the Linux binary `./meshtern` into `out/container`. On Windows, keep the employee app at `desktop\MeshTern.exe` with its `nsh` directory. Follow the [Windows setup instructions](desktop/README.md) before using the employee app. The Windows bundle excludes Wintun and deployment credentials.

## Start a local center

Build on Linux x86-64 or WSL2 with a current stable Rust toolchain, a C/C++ build environment, pkg-config, CMake, curl, Git and Node.js 22.12 or later. The [build wrapper](tools/cargo.sh) verifies the pinned [huacnlee/cargo](https://github.com/huacnlee/cargo) binary and protobuf compiler. Cargo fetches the engine revision in [the manifest](crates/meshtern/Cargo.toml) via Git. While the repositories are private, configure Git read access to both in the build environment. Run these commands from the repository root.

```sh
npm ci --prefix web
npm run build --prefix web
bash tools/cargo.sh build --locked --features console
export MESHTERN_HOME="$HOME/.meshtern/center"
target/debug/meshtern init --hosts localhost,127.0.0.1
target/debug/meshtern serve
```

Keep the center home private and initialize it once. Trust its public `ca.pem` on the intended clients. Open `https://localhost:8443/`, choose **Platform** and use the contents of `operator.token` to create an organization. Save the organization ID. Sign out of Platform and sign in as the first organization administrator.

Suspended organizations still count toward the three-organization limit. In **Platform**, an operator can permanently delete an organization by typing its exact name. This frees its slot and name, removes its accounts, devices and policies, and preserves the audit trail. A replacement organization receives a new ID.

1. Create a network with an unused address pool. Configure group membership, admission mode, network scope and device limits.
2. Enroll two devices. Issue a scoped setup key for each unattended device or use employee sign-in. Only exceptional admissions need manual approval when group rules allow automatic admission.
3. Publish a resource on the destination. Grant the source group the required protocol and port. Preview the change and inspect the delivery receipts after submitting it.
4. Verify that the authorized service responds and an unrelated port stays closed. Withdraw the service and check the executor receipts.

See the [console guide](web/README.md) and [Windows client guide](desktop/README.md). To build a control-only binary, add `--no-default-features`. To include the UI, keep `--features console` and build Web assets first.

## Connect a Linux device

For remote clients, include the real server names or IP addresses at initialization. Bind `serve --https 0.0.0.0:8443 --grpc 0.0.0.0:8444` on the chosen server interfaces and permit both TCP ports from the clients. Keep each device home separate from the center. The agent requires Linux TUN, network administration rights, iproute2 and nftables. Run the following in a privileged Bash shell on the device. Replace the sample addresses, organization ID and CA path.

```sh
export MESHTERN_HOME=/var/lib/meshtern/device
export MESHTERN_URL=https://vpn.example.org:8443
export MESHTERN_GRPC=https://vpn.example.org:8444
export MESHTERN_CA=/etc/meshtern/ca.pem
read -rs -p "Setup key: " MESHTERN_ENROLLMENT_KEY
export MESHTERN_ENROLLMENT_KEY
meshtern enroll --tenant ORGANIZATION_ID --name laptop
unset MESHTERN_ENROLLMENT_KEY
meshtern agent --tun mt0 --listen 0.0.0.0:31000
```

For automatic UDP discovery, expose **UDP 8444** on the center alongside TCP 8444, or use the configured gRPC port for both. Each agent probes the center from its tunnel socket. The center sends observed addresses only to authorized neighbors. Peers behind different NATs can connect directly when each NAT reuses the same mapping for the center and the peer. If mappings depend on the destination or UDP is blocked, configure a reachable relay or stream listener.

For a fixed reachable address, add `--endpoint 192.0.2.10:31000` when enrolling or set `--advertise` on the agent. Either setting disables automatic discovery for that device. The agent binds UDP and TCP on the same port. Permit UDP for datagrams and TCP for both TCP and secure WebSocket (WSS) tunnels from approved peers. If enrollment is pending, repeat the same request in the same home after approval.

If both clients are behind NAT and UDP is blocked, give an approved relay a reachable TCP listener and enable TCP or WSS on each hop. Discovery assumes that the center sees the client's source IP on the control connection. A proxy that replaces that IP can prevent discovery or inbound source checks.

Under **Devices → Details → Tunnel protocols, tags and compliance**, administrators can restrict individual nodes. Each authorized hop tries the shared protocols in order, UDP, TCP, then WSS. Clearing every selection stops data tunnels while keeping the control connection available. A mandatory relay stays in the path. A change to the outer tunnel never grants a new application port. Upgrade the center and agents together before relying on these settings.

The agent runs in the foreground. In a second shell using the same home, run `meshtern status` to see each service's path and local transport. Use `meshtern diagnose RESOURCE_ID` for a specific resource. `no_common_transport` means the adjacent nodes have no permitted protocol in common. `endpoint_conflict` means multiple peers announced the same address and port. Run `meshtern disconnect` or `meshtern connect` to control the local connection. Use `meshtern exit RESOURCE_ID` to select an authorized personal exit and `meshtern exit` to clear it. Enforced policy takes precedence.

### Gateways and DNS

Only Linux devices can serve as subnet, DNS or exit gateways. An internet exit excludes its own addresses, on-link networks, private address space and the organization's reserved ranges. Publish a subnet resource and grant the required services to reach a private site.

On a dedicated Linux gateway, enable forwarding for the address families in use. Configure a gateway resource and its actual destination prefixes. Use the gateway's own tunnel and physical egress interface. For a site on `192.168.1.0/24`, run the following with administration rights.

```sh
bash deploy/gateway.sh up mt0 eth0 192.168.1.0/24
```

The script uses iptables and ip6tables to install forwarding and masquerading rules. Use `down` with exactly the same arguments when removing that deployment. Use mapped prefixes on clients when several sites share a subnet. A local subnet conflict makes the affected mapping unavailable. An exit gateway needs the approved external destinations on its egress path. Managed exit restrictions can persist across service stops. Revoke them through policy while the agent is connected before decommissioning a node.

A separate DNS gateway needs a route to its upstream resolver and can keep IP forwarding disabled. In **Resources → DNS upstream → Subnets for DNS answers**, select the site subnets the resolver serves. Leaving the selection empty uses only subnets published by that gateway. Give the client access to the resolver and the relevant subnet services. The resolver maps only addresses the client can access. Use separate upstream resources for sites with overlapping private ranges.

The agent serves authorized A and AAAA records over UDP and TCP on `127.77.0.53:53`. Test a private name with `dig @127.77.0.53 nas.bj.corp.example`. The agent does not provide public recursion. If the port is busy or binding is denied, the tunnel and DNS gateway keep running. Check `dns_available` in `meshtern status` before configuring the system resolver. Free the port or set `MESHTERN_DNS` to another loopback socket, restart the agent and point the forwarder at the same socket. The examples below assume the default listener.

- **Linux** with a system resolver already using dnsmasq. Copy [the sample](deploy/dnsmasq.conf.example) into the active include directory under a dedicated filename. Replace `corp.example` with your private suffix. Keep `mesh` for generated device names. Run `dnsmasq --test` before restarting that resolver. Remove only this file to detach the integration. See the [dnsmasq forwarding options](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html).
- **Windows** with an elevated PowerShell session. Preview `.\deploy\split-dns.ps1 -Action up -Zone mesh,corp.example -WhatIf`, then run it without `-WhatIf` for the intended suffixes. Use `-Action down` with the same suffixes to remove the matching MeshTern entries. The script uses the DNS Client [add](https://learn.microsoft.com/en-us/powershell/module/dnsclient/add-dnsclientnrptrule) and [remove](https://learn.microsoft.com/en-us/powershell/module/dnsclient/remove-dnsclientnrptrule) commands.

These administrative settings stay in place across sign-out and service stops. Private names should remain private when the agent is unavailable. Applications with their own DNS clients may bypass host resolver settings. Resource authorization still applies on the data path.

## Container deployment

Build the Linux binary with console assets as above. The image runs the center without network administration capabilities and stores its home in a named volume.

```sh
mkdir -p out/container
install -m 755 target/debug/meshtern out/container/meshtern
docker compose -f deploy/compose.yaml build
docker compose -f deploy/compose.yaml run --rm center init --hosts localhost,127.0.0.1
docker compose -f deploy/compose.yaml up -d
docker compose -f deploy/compose.yaml cp center:/var/lib/meshtern/ca.pem ./ca.pem
```

Use `docker compose -f deploy/compose.yaml exec center cat /var/lib/meshtern/operator.token` in a private terminal for initial setup. Ports bind to loopback by default. Set `MESHTERN_LISTEN` to the intended server address for remote deployments and include the client-facing names in `init`.

## Backup and recovery

Run `meshtern backup /secure/path/snapshot.db` against the current center home. Use a new destination for each backup. Preserve the deployment home and issuer material separately. The database snapshot alone does not contain the complete deployment.

To restore, stop the center and isolate any older running copy. In the existing home run `meshtern recover /secure/path/snapshot.db`. Recovery advances the authority epoch, removes service rules and sessions, disables old keys and accounts, and revokes old device identities. Verify the administrator independently. Set `MESHTERN_PASSWORD` to a new password, run `meshtern recover-admin ORGANIZATION_ID LOGIN` and clear the variable. Start the center, review saved configuration, reauthorize accounts and enroll devices again.

## Verification

Read the [P1–P4 test report](docs/p1-p4-validation.md) for exact measurements, failed runs, repeatable commands and the outstanding physical platform checks. The [P0 report](docs/p0-validation.md) covers the initial engine experiment. The [roadmap](docs/roadmap.md) keeps P5 for future work and P6 for release acceptance.
