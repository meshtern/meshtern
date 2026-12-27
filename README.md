<div align="center">
  <img src="apps/web/public/tern.svg" width="72" height="72" alt="MeshTern" />
  <h1>MeshTern</h1>
  <p>Self-hosted, destination-enforced Zero Trust mesh VPN with an embedded Web console and native desktop client.</p>
  <p>
    <a href="https://github.com/r1172464137/MeshTern/releases/tag/v0.0.1-beta.1"><img src="https://img.shields.io/badge/release-v0.0.1--beta.1-00816f" alt="Release v0.0.1-beta.1" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0_%2F_LGPL--3.0-526471" alt="License AGPL-3.0 / LGPL-3.0" /></a>
    <a href="#start-a-local-center"><img src="https://img.shields.io/badge/built_with-Rust_%2B_TypeScript-2672a5" alt="Built with Rust + TypeScript" /></a>
    <a href="#container-deployment"><img src="https://img.shields.io/badge/container-GHCR_(amd64_%2F_arm64)-167891" alt="Container GHCR (amd64 / arm64)" /></a>
    <a href="#platform-support--beta-status"><img src="https://img.shields.io/badge/platforms-Linux_%C2%B7_Windows-00816f" alt="Platforms Linux · Windows" /></a>
  </p>
  <p><strong>English</strong> | <a href="README.zh-CN.md">简体中文</a></p>
  <p>
    <a href="#features">Features</a> ·
    <a href="#screenshots">Screenshots</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#documentation">Documentation</a> ·
    <a href="#license">License</a>
  </p>
</div>

## Screenshots

<a href="docs/images/console-en.png"><img src="docs/images/console-en.png" width="100%" alt="Web console showing a five-minute grant from the engineering group to the Beijing NAS on TCP 445" /></a>

<table>
  <tr>
    <td width="64%" align="center">
      <a href="docs/images/graph.png"><img src="docs/images/graph.png" width="100%" alt="Access policy graph showing which services each group can reach, including the engineering group's access to the Beijing NAS and GitLab" /></a>
    </td>
    <td width="36%" align="center">
      <a href="docs/images/desktop.png"><img src="docs/images/desktop.png" width="100%" alt="Windows app showing available services, direct and relayed paths, and latency" /></a>
    </td>
  </tr>
  <tr>
    <td align="center"><strong>Policy graph</strong> · Visual group-to-service map</td>
    <td align="center"><strong>Windows</strong> · NSH employee app</td>
  </tr>
</table>

## Features

- **Destination allowlists.** When you revoke a group's access to a NAS on TCP 445, the destination blocks traffic even if the client ignores the change.
- **Time-limited access.** Signed leases expire offline, and rolling back the clock or replaying an old policy cannot extend them.
- **Direct and relayed connections.** Peers automatically try allowed transports in order (UDP, TCP, WSS), with end-to-end Noise encryption through relays.
- **Cross-site access.** Linux gateways use NAT for overlapping subnets, split DNS for private names and managed exits for internet traffic.
- **Single-binary control center.** The Rust server stores state in SQLite and serves a bilingual Web console in English and Chinese.
- **Native Windows client.** Employees use the NSH app while a separate privileged service manages device keys, tunnels and exit policy.

## Architecture

The center distributes policy over mutually authenticated gRPC. Service traffic travels directly between peers or through an authorized relay.

```mermaid
flowchart LR
    Web["Web console"] -->|HTTPS| Center["Control center<br/>SQLite"]
    Center -.->|mTLS gRPC| Peer["Linux peer"]
    Center -.-> Relay["Relay"]
    Center -.-> Gateway["Linux gateway<br/>Subnet · DNS · Exit"]
    Center -.-> Service["Windows service"]
    App["NSH app"] <-->|Local IPC| Service
    Service <-->|Direct| Peer
    Service <--> Relay <--> Gateway
```

## Platform Support & Beta Status

<a name="verification"></a>

`v0.0.1-beta.1` covers P1–P4. See the [validation report](docs/p1-p4-validation.md) for development tests and [remaining checks](docs/p1-p4-validation.md#remaining-qualification).

| Platform | Roles | Verification |
| --- | --- | --- |
| Linux amd64 | Center, CLI, agent, relay, gateway | Lifecycle and network namespace tests on WSL2 |
| Linux arm64 | Center, CLI, agent, relay, gateway | Lifecycle tests under QEMU only. Physical hardware pending |
| Windows x64 | Center, CLI, NSH app and service | UI and foreground service tested without a tunnel. Privileged Wintun traffic, WFP enforcement and SCM service installation await bare-metal tests |
| Docker (GHCR) | Control center with Web console | HTTPS smoke tests on native amd64 and emulated arm64 |

## Quick Start

### Container deployment

The [Compose file](deploy/compose.yaml) targets `ghcr.io/r1172464137/meshtern:0.0.1-beta.2`. Sign in with `docker login ghcr.io` using an account with read access to the private package. Until that tag is available, [build locally](docs/deployment.md#build-locally) and skip the pull.

Compose binds to loopback by default. Management uses HTTPS on 3001 or HTTP on 3000 with `MESHTERN_PLAIN_HTTP=true` behind a TLS proxy. Control and discovery share 28444 (TCP and UDP). For [remote devices](docs/deployment.md#remote-access), set `MESHTERN_LISTEN` and adjust `--hosts` before initialization.

**1. Start the center.** Run from the repository root. Initialize the volume only once.

```sh
docker compose -f deploy/compose.yaml pull center
docker compose -f deploy/compose.yaml run --rm center init --hosts localhost,127.0.0.1
docker compose -f deploy/compose.yaml up -d
```

**2. Get the CA and setup token.** Trust `ca.pem` on your client. Keep the contents of `operator.token` private.

```sh
docker compose -f deploy/compose.yaml cp center:/var/lib/meshtern/ca.pem ./ca.pem
docker compose -f deploy/compose.yaml exec center cat /var/lib/meshtern/operator.token
```

**3. Create your organization.** Open [https://localhost:3001/](https://localhost:3001/). Paste the setup token, enter the organization name, administrator account and password, then select **Create and sign in**. The console opens immediately. Subsequent sign-ins use your account or configured SSO.

For unattended installation, [set the first administrator through environment variables](docs/deployment.md#first-run-setup).

<a name="build-locally"></a>

[Connect your first devices](docs/deployment.md#first-network) · [Build the container locally](docs/deployment.md#build-locally)

### Releases

Download an unsigned Linux or Windows bundle and `SHA256SUMS.txt` from [v0.0.1-beta.1](https://github.com/r1172464137/MeshTern/releases/tag/v0.0.1-beta.1). Verify the files in the download directory before extracting them.

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```

Each bundle includes the console. The beta.1 bundles use the [previous ports](docs/deployment.md#port-migration). On Linux, use `./meshtern` in place of `target/debug/meshtern` below. For Windows, follow the [installation guide](apps/desktop/README.md#install-on-a-new-machine). Supply Wintun separately.

<a name="connect-a-linux-device"></a><a name="gateways-and-dns"></a><a name="backup-and-recovery"></a>

[Linux enrollment](docs/deployment.md#connect-a-linux-device) · [Gateways and DNS](docs/deployment.md#gateways-and-dns) · [Backup and recovery](docs/deployment.md#backup-and-recovery)

### Start a local center

On Linux x86-64 or WSL2, install stable Rust, C/C++ build tools, pkg-config, CMake, curl, Git and Node.js 22.12+. Grant Git read access to both private repositories, MeshTern and [MeshTern-EasyTier](https://github.com/r1172464137/MeshTern-EasyTier/tree/4a2eb158abc4cd9096dc6f7efc23c7dd3ac8a2c4).

Run from the repository root. The [build wrapper](tools/cargo.sh) verifies the pinned Cargo and protobuf compiler.

```sh
npm ci --prefix apps/web
npm run build --prefix apps/web
bash tools/cargo.sh build --locked --features console
export MESHTERN_HOME="$HOME/.meshtern/center"
target/debug/meshtern init --hosts localhost,127.0.0.1
target/debug/meshtern serve
```

Keep `$MESHTERN_HOME` private. Trust its `ca.pem` and use `operator.token` for [first-run setup](docs/deployment.md#first-run-setup) at [https://localhost:3001/](https://localhost:3001/). On subsequent starts, skip `init` and run `serve` with the same home.

## Documentation

| Guide | Topics |
| --- | --- |
| [Deployment](docs/deployment.md) | Enrollment, transports, gateways, DNS, Docker and recovery |
| [Web console](apps/web/README.md) | Admission, access policies and delivery receipts |
| [Windows desktop](apps/desktop/README.md) | NSH app, service installation and diagnostics |
| [Architecture](docs/architecture.md) · [Protocol](docs/protocol.md) | Trust boundaries, leases and revocation |
| [P1–P4 validation](docs/p1-p4-validation.md) · [Roadmap](docs/roadmap.md) | Test evidence, limitations and planned work |

## License

MeshTern's original code is licensed under [AGPL-3.0](LICENSE).
EasyTier and the changes to its fork remain under LGPL-3.0.
See [NOTICE](NOTICE) for third-party terms, corresponding source and rebuild instructions.
