# MeshTern Community

MeshTern connects people to specific services across private networks. A team can grant a group access to a NAS on one TCP port, approve eligible devices automatically and send exceptions to an administrator. The destination enforces the grant even if the source ignores a withdrawal.

The current milestone covers P1–P4. The control center uses Rust, SQLite, HTTPS and a mutually authenticated gRPC device stream. The Web console uses React and TypeScript. Windows has a separate NSH application and background service. Linux provides the CLI, endpoint agent, relay and gateway roles.

**Community is the open-source edition.** This development repository is private pending publication. The Community release will include the control center, agent, UI, engine changes and build instructions. The build adapts [EasyTier at a pinned revision](https://github.com/EasyTier/EasyTier/tree/f7186de73ef4fbd63f1c0b778fbd56919977058a) with [the managed UDP patch](p0/managed-udp.patch). See the [upstream license](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/LICENSE). Community deployments support three tenants, each with multiple networks.

The future commercial edition will use an independently developed network engine. It will share neither EasyTier code nor the Community adaptations. Community development will continue. See the [edition plan](docs/editions.md) for scope and publication status.

## Run a development build

The local evaluation bundles contain unsigned debug builds of MeshTern 0.2.0 with the Web console embedded. Extract the archive for the host. Linux provides `./meshtern` and Windows provides `.\service\meshtern.exe`. Skip compilation and substitute the executable for your platform wherever the commands use `target/debug/meshtern` or `meshtern`. For the container example, copy the Linux binary `./meshtern` into `out/container`. On Windows, keep the employee app at `desktop\MeshTern.exe` with its `nsh` directory. Follow the [Windows setup instructions](desktop/README.md) before using the employee app. The Windows bundle excludes Wintun and deployment credentials.

## Start a local center

Build on Linux x86-64 or WSL2 with a current stable Rust toolchain, a C/C++ build environment, pkg-config, CMake, curl, patch and Node.js 22.12 or later. The [build wrapper](tools/cargo.sh) verifies the pinned [huacnlee/cargo](https://github.com/huacnlee/cargo) binary, protobuf compiler and engine archive. It stages upstream sources in `.local/upstream`. Run these commands from the repository root.

```sh
npm ci --prefix web
npm run build --prefix web
bash tools/cargo.sh build --locked --features console
export MESHTERN_HOME="$HOME/.meshtern/center"
target/debug/meshtern init --hosts localhost,127.0.0.1
target/debug/meshtern serve
```

Keep the center home private and initialize it once. Trust its public `ca.pem` on the intended clients. Open `https://localhost:8443/`, choose **Platform** and use the contents of `operator.token` to create an organization. Save the organization ID. Sign out of Platform and sign in as the first organization administrator.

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
meshtern enroll --tenant ORGANIZATION_ID --name laptop --endpoint 192.0.2.10:31000
unset MESHTERN_ENROLLMENT_KEY
meshtern agent --tun mt0 --listen 0.0.0.0:31000
```

Use the reachable UDP address of this device for `--endpoint`. Allow UDP on the chosen port for approved peers. If enrollment is pending, repeat the same request in the same home after approval. The agent runs in the foreground. In a second shell using the same home, run `meshtern status`, `meshtern diagnose RESOURCE_ID`, `meshtern disconnect` or `meshtern connect`. Use `meshtern exit RESOURCE_ID` to select an authorized personal exit and `meshtern exit` to clear it. Enforced policy takes precedence.

### Gateways and DNS

On a dedicated Linux gateway, enable forwarding for the address families in use. Configure a gateway resource and its actual destination prefixes. Use the gateway's own tunnel and physical egress interface. For a site on `192.168.1.0/24`, run the following with administration rights.

```sh
bash deploy/gateway.sh up mt0 eth0 192.168.1.0/24
```

The script uses iptables and ip6tables to install forwarding and masquerading rules. Use `down` with exactly the same arguments when removing that deployment. Use mapped prefixes on clients when several sites share a subnet. A local subnet conflict makes the affected mapping unavailable. An exit gateway needs the approved external destinations on its egress path. Managed exit restrictions can persist across service stops. Revoke them through policy while the agent is connected before decommissioning a node.

The agent serves authorized A and AAAA records over UDP and TCP on `127.77.0.53:53`. Test a private name with `dig @127.77.0.53 nas.bj.corp.example`. The agent does not provide public recursion. Use the following opt-in system settings for ordinary applications. The examples assume the default listener. If you set `MESHTERN_DNS` to another loopback socket, update the forwarding configuration too.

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
