<div align="center">
  <a href="docs/brand/README.md"><img src="apps/web/public/tern.svg" width="72" height="72" alt="MeshTern" /></a>
  <h1>MeshTern</h1>
  <p>A self-hosted Zero Trust mesh VPN with per-service access enforced at the destination.</p>
  <p>
    <a href="https://github.com/meshtern/meshtern/releases"><img src="https://img.shields.io/badge/release-v0.1.2-0d9488" alt="MeshTern v0.1.2" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0_%2F_LGPL--3.0-526471" alt="License AGPL-3.0 / LGPL-3.0" /></a>
    <a href="#start-a-local-center"><img src="https://img.shields.io/badge/built_with-Rust_%2B_TypeScript-2672a5" alt="Built with Rust + TypeScript" /></a>
    <a href="#container-deployment"><img src="https://img.shields.io/badge/Docker-amd64_%2F_arm64-167891" alt="Docker amd64 / arm64" /></a>
    <a href="#platform-support--beta-status"><img src="https://img.shields.io/badge/platforms-Linux_%C2%B7_Windows_%C2%B7_OpenWrt_%C2%B7_Android-18181b" alt="Platforms Linux · Windows · OpenWrt · Android" /></a>
  </p>
  <p><strong>English</strong> | <a href="README.zh-CN.md">简体中文</a></p>
  <p>
    <a href="#screenshots">Screenshots</a> ·
    <a href="#features">Features</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#project-structure">Project Structure</a> ·
    <a href="#documentation">Documentation</a> ·
    <a href="#license">License</a>
  </p>
</div>

**Release `v0.1.2`** · Authorized peers [try direct UDP automatically](docs/deployment.md#discovery-and-fixed-endpoints), preferring LAN and then public IPv6. They can keep using an authorized relay while retrying direct connections. OpenWrt WAN tunnel access and automatic port mapping are off by default.

Start in Devices. Grant access to a specific device, your own devices, network members or tagged nodes. Review the [policy model](docs/beta1-policy.md), edit visually or in JSON, and preview destructive changes before applying them. New networks deny access by default. On OpenWrt, you can [grant access to the router itself](apps/openwrt/README.md#services-on-the-router) on its virtual IP and LAN address.

Switch virtual networks from the Windows and Android home screens. New console rules for eligible subnets include [the gateway's own LAN addresses](apps/openwrt/README.md#services-on-the-router) by default. Clear this option to grant forwarding only. Existing permissions and virtual IP rules stay unchanged. [Back up the center](docs/deployment.md#backup-and-recovery) before upgrading.

## Screenshots

These screenshots show the alpha.6 interface.

<a href="docs/images/console-en.png"><img src="docs/images/console-en.png" width="100%" alt="Web Console v3 dashboard with 24-hour P2P and relay trends, five online edge nodes and three pending enrollments" /></a>

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/satellites-en.png"><img src="docs/images/satellites-en.png" width="100%" alt="Five regional edge nodes and the Singapore node’s latency, load and client version" /></a>
      <br /><strong>Edge Nodes</strong> · Latency and load
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/rbac-dark.png"><img src="docs/images/rbac-dark.png" width="100%" alt="Dark mode permission matrix and resource scopes for the custom APAC Operations role" /></a>
      <br /><strong>RBAC</strong> · Permissions and resource scopes
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/graph.png"><img src="docs/images/graph.png" width="100%" alt="Access policy graph linking four groups to five destinations through seven service rules" /></a>
      <br /><strong>Policy graph</strong> · Groups, ports and destinations
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/desktop.png"><img src="docs/images/desktop.png" width="57%" alt="Windows desktop app listing authorized services, direct and relayed paths, and latency" /></a>
      <br /><strong>Windows</strong> · Native NSH desktop app
    </td>
  </tr>
</table>

## Features

- **Destination-enforced allowlists.** Give Design access to Studio NAS on TCP 445 and reserve SSH for Operations. The destination checks each signed, time-limited lease. Access expires on schedule even if the center goes offline.
- **Device Subnet Router.** Let an ordinary Linux device forward traffic to LAN services and DNS while retaining its device identity. Edge Nodes still support Subnet Gateway, Relay, P2P assistance and Internet Exit. Generate a Docker Compose or Linux CLI deployment plan from the console.
- **Two-step sign-in.** With 2FA enabled, enter your password and then a six-digit TOTP code. Administrators can require an offline SVG captcha for every password sign-in or after repeated failures.
- **Settings Center and Groups.** Configure organization details, login policy, network defaults and OIDC. Download the CA or export a live SQLite backup. Manage groups and enrollment keys under Members. Review pending requests under Devices.
- **Live telemetry.** The Vercel Monochrome Obsidian interface uses Tailwind CSS v4 and shadcn/ui. Compare direct P2P and edge node relay counts over 24 hours, 7 days or 30 days. Open an edge node to inspect latency and load. Switch between light and dark themes, English and Simplified Chinese, or use `Ctrl+K` / `⌘K` to search.
- **Lightweight agent.** The engine-only `meshtern-agent` is about 5–6 MB on Linux, depending on the target. It omits the center, SQLite and the embedded console. The [trimmed EasyTier fork](NOTICE) retains WireGuard support, including Linux kernel client integration.
- **Fine-grained RBAC.** Use built-in roles or create custom roles in a domain × action matrix. Scope access to networks, groups and edge nodes. Permission or scope changes immediately end affected sessions. API Token Profiles set permissions, scopes and maximum lifetimes.
- **Flexible ports and reverse proxies.** Configure all listeners with [environment variables](docs/deployment.md#listener-configuration). The CLI and desktop service trust public and system roots alongside your deployment CA for management HTTPS. Rate limits use forwarded client IPs only from [trusted proxies](docs/deployment.md#https-reverse-proxy) in `MESHTERN_TRUSTED_PROXIES`.
- **Native Windows client.** Employees use the NSH app to find services and check connection paths. A separate privileged service manages device keys, tunnels and exit policy.

## Architecture

The Rust control center embeds the console and stores state in SQLite. It serves management requests over **HTTPS 3001** by default, or **HTTP 3000** behind a TLS proxy with `MESHTERN_PLAIN_HTTP=true`. Devices use **TCP 28444** for mutually authenticated gRPC and **UDP 28444** for endpoint discovery.

```mermaid
flowchart TB
    Web["Web Console v3 · CLI"] -->|"HTTP 3000 / HTTPS 3001"| Center["Control center · SQLite"]
    Center -.->|"mTLS gRPC & UDP 28444"| Mesh
    subgraph Mesh["Device network"]
        direction LR
        App["NSH app"] <-->|Local IPC| Win["Windows service"]
        Win <-->|Direct| Peer["Linux / OpenWrt agent"]
        Android["Android VpnService"] <-->|JNI| Mobile["Rust engine"]
        Mobile <--> Peer
        Win <--> Sat["Edge Nodes<br/>Relay · P2P · Gateway · Exit"]
        Sat <--> Peer
        Sat --> Site["Private subnets<br/>Internet"]
    end
    style Sat font-size:15px
```

Device gRPC trusts only the deployment CA. Application traffic flows directly or through an authorized relay with end-to-end Noise encryption. New devices default to UDP and TCP. Existing WSS configurations remain supported. Linux gateways support NAT for overlapping subnets, split DNS and managed internet exits.

## Platform Support & Beta Status

<a name="verification"></a>

The [P1–P4 validation report](docs/p1-p4-validation.md) covers development tests and [remaining qualification](docs/p1-p4-validation.md#remaining-qualification).

| Platform | Components | Verification |
| --- | --- | --- |
| Linux amd64 | Center, CLI, agent and Edge Nodes | Lifecycle and network namespace tests on WSL2 |
| Linux arm64 | Center, CLI, agent and Edge Nodes | Lifecycle tested under QEMU. Physical hardware pending |
| [OpenWrt](apps/openwrt/README.md) | `meshtern-agent` under procd with optional LuCI settings and status pages | OpenWrt 23.05 / 24.10 (`.ipk`) and 25.12+ / Snapshot (`.apk`) for `x86_64` and `aarch64_generic`, plus an architecture-independent LuCI package |
| [Android 8.0+](apps/android/README.md) | Kotlin and Jetpack Compose. A foreground `VpnService` passes the TUN file descriptor to Rust through JNI | Release builds require the same signing certificate for in-place upgrades |
| Windows x64 | Center, CLI, NSH app and service | UI and foreground service tested without a tunnel. Wintun traffic, WFP enforcement and SCM installation await bare-metal testing |
| Docker | Center with embedded Web Console v3 | Local amd64 and emulated arm64 builds passed HTTPS, proxy-mode HTTP and first-run checks |

For an ARM64 source build, set `OPENWRT_ARM_ARCH` to the architecture reported by the router. Future community builds for `mips` and `mipsel` will need a custom Rust toolchain.

## Quick Start

**Upgrading from alpha.1?** Keep your existing data directory and CA. Follow the [port migration guide](docs/deployment.md#port-migration) before changing listeners or client URLs.

### Releases

Check [GitHub Releases](https://github.com/meshtern/meshtern/releases) for `v0.1.2`. Download the Linux amd64, Linux arm64 or Windows x64 bundle and `SHA256SUMS.txt` from the same release. If the bundles are not yet available, [build from source](#start-a-local-center).

The Linux bundles include a static musl executable with the embedded console, a Dockerfile for Alpine 3.21 and a Compose file. The [Windows installer and ZIP](apps/desktop/README.md#install-on-a-new-machine) include the desktop app, service and Wintun. Both platforms ship license notices. Download the source archive for documentation and build tools.

On Linux, verify and extract the bundle in a new directory. Use `arch=arm64` for Linux arm64.

```sh
arch=amd64
sha256sum -c --ignore-missing SHA256SUMS.txt &&
  tar -xzf "MeshTern-v0.1.2-Linux-$arch.tar.gz"
```

To start a local center, run the binary below or skip to [Docker Compose](#container-deployment). Initialize each home or volume **once**. To [connect remote devices](docs/deployment.md#remote-access), configure the bind address and include the server's public name in `--hosts` before initialization.

```sh
export MESHTERN_HOME="$HOME/.meshtern/center"
./meshtern init --hosts localhost,127.0.0.1
./meshtern serve
```

Trust `ca.pem` from the center home and open [https://localhost:3001/](https://localhost:3001/). Paste the contents of `operator.token` into the setup wizard, enter the organization name, administrator account and password, then select **Create and sign in**. Keep the token private. For later sign-ins, use your account or configured SSO. The single-organization console needs no organization ID.

[Connect your first devices](docs/deployment.md#first-network) · [Set up the first administrator with environment variables](docs/deployment.md#first-run-setup)

### Container deployment

<a name="build-locally"></a>

The [Compose file](deploy/compose.yaml) uses [`ghcr.io/meshtern/meshtern:0.1.2`](https://github.com/orgs/meshtern/packages/container/package/meshtern) for `linux/amd64` and `linux/arm64`. [Sign in to GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-to-the-container-registry) with `read:packages` access to pull this private image.

Run these commands from the repository root or the extracted Linux bundle. Compose binds to loopback by default. For remote access, set `MESHTERN_LISTEN` and adjust `--hosts` before initialization.

```sh
docker compose -f deploy/compose.yaml pull center
docker compose -f deploy/compose.yaml run --rm center init --hosts localhost,127.0.0.1
docker compose -f deploy/compose.yaml up -d center
docker compose -f deploy/compose.yaml cp center:/var/lib/meshtern/ca.pem ./ca.pem
docker compose -f deploy/compose.yaml exec center cat /var/lib/meshtern/operator.token
```

Trust the copied `ca.pem` and use the displayed token to [complete setup](docs/deployment.md#first-run-setup) at [https://localhost:3001/](https://localhost:3001/).

To pin an image, use the published manifest digest for this version in `MESHTERN_IMAGE` (`ghcr.io/meshtern/meshtern@sha256:<digest>`). You can also [build locally](docs/deployment.md#build-locally).

<a name="connect-a-linux-device"></a><a name="gateways-and-dns"></a><a name="backup-and-recovery"></a>

[Linux enrollment](docs/deployment.md#connect-a-linux-device) · [Gateways and DNS](docs/deployment.md#gateways-and-dns) · [Backup and recovery](docs/deployment.md#backup-and-recovery)

### Start a local center

On Linux x86-64 or WSL2, install stable Rust, C/C++ build tools, pkg-config, CMake, curl, Git and Node.js 22.12+. Grant Git read access to both private repositories, MeshTern and [meshtern/easytier](https://github.com/meshtern/easytier/tree/061c97cda8d963b2fa295630e665214b3071bf4c).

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

## Project Structure

```text
MeshTern/
├── apps/
│   ├── web/           Web Console v3 and Playwright tests
│   ├── desktop/       Windows NSH app and tests
│   ├── openwrt/       Agent and LuCI .ipk and .apk packages
│   └── android/       Jetpack Compose app and Android VpnService
├── crates/
│   ├── meshtern/      Rust center, CLI, agent and desktop service
│   └── meshtern-android/  JNI bridge to the Rust engine
├── deploy/            Docker, Compose, service and gateway scripts
├── docs/              Guides, design specs, screenshots and archived evidence
├── proto/             gRPC control protocol
├── tests/lab/         End-to-end network and platform tests
└── tools/             Pinned Cargo wrapper and repository preflight
```

## Documentation

| Guide | Topics |
| --- | --- |
| [Deployment](docs/deployment.md) | Ports, proxies, enrollment, gateways, DNS and recovery |
| [Web Console v3](apps/web/README.md) | Setup, admission, access policies and delivery receipts |
| [Windows desktop](apps/desktop/README.md) | NSH app, service installation and diagnostics |
| [OpenWrt and LuCI](apps/openwrt/README.md) | Package installation, router enrollment, procd and LAN forwarding |
| [Android](apps/android/README.md) | JNI and APK builds, sign-in, VPN permission and network changes |
| [Interface design](DESIGN.md) · [Desktop design](docs/design/desktop.md) | Console layout, themes and native window behavior |
| [Architecture](docs/architecture.md) · [Protocol](docs/protocol.md) | Trust boundaries, leases and revocation |
| [P1–P4 validation](docs/p1-p4-validation.md) · [Roadmap](docs/roadmap.md) | Test evidence, limitations and planned work |

## License

MeshTern's original code is licensed under [AGPL-3.0](LICENSE).
EasyTier and the changes to its fork remain under LGPL-3.0.
See [NOTICE](NOTICE) for third-party terms, corresponding source and rebuild instructions.
