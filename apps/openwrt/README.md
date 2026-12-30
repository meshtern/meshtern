# MeshTern for OpenWrt

The OpenWrt agent runs under procd. The optional LuCI app adds **Services → MeshTern → Status** and **Settings**. The agent starts disabled. For a publicly trusted HTTPS server, you only need the server URL and an enrollment key for the router.

## Install

The release workflow builds agent packages for `x86_64`, `aarch64_generic` and `aarch64_cortex-a53` in both formats. Choose the format for your router's package manager. Copy one matching agent and the optional LuCI package from the release or `out/openwrt/` to the router's `/tmp/`. Run the commands below over SSH with working package feeds. For a headless installation, omit the LuCI package.

### OpenWrt 23.05 / 24.10 (`opkg`, `.ipk`)

Check the architecture with `opkg print-architecture`. Choose the `all` LuCI package.

```sh
opkg update
opkg install /tmp/meshtern-agent_*.ipk /tmp/luci-app-meshtern_*.ipk
/etc/init.d/meshtern enable
```

### OpenWrt 25.12+ / Snapshot (`apk`, `.apk`)

Check the architecture with `apk --print-arch`. Choose the `noarch` LuCI package. Verify both downloads against the release's `SHA256SUMS.txt` before installing these unsigned packages.

```sh
apk update
apk add --allow-untrusted /tmp/meshtern-agent_*.apk /tmp/luci-app-meshtern_*.apk
/etc/init.d/meshtern enable
```

Both formats depend on `kmod-tun`, `ca-bundle`, `ip-full`, `nftables-json` and `firewall4`. Use the kernel module from the router's own firmware feed.

## Enroll in LuCI

1. Refresh LuCI and open **Services → MeshTern → Settings**. Enter the **Server URL**, for example `https://vpn.example.org`. Leave **gRPC URL** empty to use the endpoint returned after enrollment key validation. If none is configured, the agent uses the server host on port 28444. Enter an explicit HTTPS origin to override it.
2. Leave **CA PEM path** empty for public HTTPS. For a self-signed server, import its CA as a single PEM certificate up to 16 KiB. The upload replaces `/etc/meshtern/ca.pem`. You can also select an existing PEM path under `/etc/meshtern/` or `/etc/ssl/certs/`.
3. Leave the TUN name at `mt0` and the listener at `0.0.0.0:31000` unless they conflict with another service. Leave the advertised endpoint empty for automatic discovery. For a fixed endpoint, enter a reachable host and port. The package leaves WAN input policy unchanged. See [discovery and fixed endpoints](../../docs/deployment.md#discovery-and-fixed-endpoints).
4. Check **Enable MeshTern** and choose **Save & Apply**. Paste the enrollment key and choose **Enroll**. The form clears the key immediately. If approval is pending, wait for approval and submit the same key again without changing the device name or home.
5. Open **Status**. Check the virtual IP and control connection. Each authorized destination shows its path, transport and latency when available. Direct paths distinguish LAN from public connections. Relayed paths identify the first edge node when known. **Disconnect** pauses the tunnel while the agent keeps running. Clear **Enable MeshTern** and apply to stop the service.

The enrollment helper uses the router hostname. Keep the [UCI home](meshtern/files/meshtern.config) private and persistent. The enrolled profile retains the original origins and CA. Changing these fields affects subsequent enrollment.

## Enroll from SSH

For a self-signed server, copy its CA to `/etc/meshtern/ca.pem` first. The agent automatically loads `ca.pem` from its home when no CA path is configured. Use `meshtern.main.ca_file` for a different path and `meshtern.main.grpc_url` for an explicit gRPC origin. Use an interactive OpenWrt shell and turn off command tracing. The helper passes the key to the agent through `MESHTERN_ENROLLMENT_KEY`. It also accepts a single line on standard input. The key stays out of UCI and process arguments.

```sh
uci set meshtern.main.server_url='https://vpn.example.org'
uci commit meshtern
set +x
read -rs -p 'Enrollment key: ' MESHTERN_ENROLLMENT_KEY
printf '\n'
export MESHTERN_ENROLLMENT_KEY
meshtern-enroll
unset MESHTERN_ENROLLMENT_KEY
```

When enrollment returns `active`, start the agent and check the live status.

```sh
uci set meshtern.main.enabled='1'
uci commit meshtern
/etc/init.d/meshtern reload
meshtern-agent --home /etc/meshtern status
meshtern-agent --home /etc/meshtern diagnose
logread -e meshtern
```

## Route an authorized LAN subnet

Choose a dedicated LAN firewall zone, for example `lan` with `br-lan` on `192.168.31.0/24`. Run `fw4 zone lan` to check zone membership. Enable **LAN subnet router** in Settings or run the following.

```sh
uci set meshtern.main.lan_zone='lan'
uci set meshtern.main.subnet_router='1'
uci commit meshtern
/etc/init.d/meshtern reload
nft list chain inet fw4 forward
nft list chain inet fw4 srcnat
```

In **Devices**, enable subnet routing for the router and add the real LAN prefix. In **Access control**, select this subnet route as the destination. Grant only the required clients and services, then connect from an authorized client to a host on that LAN. For overlapping sites use [distinct mapped prefixes](../../docs/deployment.md#gateways-and-dns).

The [init script](meshtern/files/meshtern.init) selects directly connected RFC 1918 and IPv6 ULA prefixes in that zone. It enables the matching forwarding sysctls, accepts TUN traffic to those prefixes and established replies, masquerades on the LAN interface and drops other forwarding through this TUN. The engine enforces the access rules. The rules survive a firewall reload. After changing LAN addresses, reload MeshTern to refresh the prefixes. Set `subnet_router` back to `0` and apply, or stop the service, to remove the rules and restore forwarding flags the script enabled.

### Services on the router

Traffic to a LAN host crosses the firewall's `forward` chain. Traffic addressed to the router itself goes through `input`, which the package leaves unchanged. With the default reject policy, a granted service on the router can still refuse connections even when a LAN host works.

To allow a local service, select the router itself as the destination in **Access control** and grant only the required protocol and port. Check that the service listens on the virtual IP. In **Network → Firewall**, assign the TUN device to a dedicated zone with rejected input and forwarding by default. Add a traffic rule from that zone to **Device (input)** for the router's virtual IP and just the service port, for example TCP 18443. Keep WAN input unchanged. If a granted LAN service fails, check its mapped destination, LAN zone and forwarding rules instead.

## Build packages

Run [build-ipk.sh](scripts/build-ipk.sh) from a Linux or WSL2 checkout with Rust, GNU tar, binutils, the two musl toolchains and LuCI's `po2lmo`. The [Cargo wrapper](../../tools/cargo.sh) supplies the pinned Cargo and protoc. The license step uses Debian/Ubuntu's `/usr/share/common-licenses/GPL-3`. Set the SDK directories below to your extracted OpenWrt SDKs with their toolchains installed.

```bash
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
export OPENWRT_X86_64_SDK=/opt/openwrt-x86_64
export OPENWRT_AARCH64_SDK=/opt/openwrt-aarch64
export PO2LMO="$OPENWRT_X86_64_SDK/staging_dir/hostpkg/bin/po2lmo"
bash apps/openwrt/scripts/build-ipk.sh
```

The script builds static `release-lite` agents, verifies their ELF architectures, compiles Simplified Chinese translations and inspects each IPK archive. It compiles the ARM64 binary once and packages it for both ARM64 architectures. Set `OPENWRT_ARM_ARCHS` to a space-separated list to customize the targets, or set `OPENWRT_ARM_ARCH` for a single target. The list takes precedence. The Rust Tier 3 targets `mips` and `mipsel` lack prebuilt standard libraries and require a custom toolchain.

With `apk-tools` 3.x on `PATH`, the script also builds matching APKv3 packages in `out/openwrt/`. Install `fakeroot` and `jq` and use a full host build with `mkpkg`, `adbdump` and `add` (see the [release workflow](../../.github/workflows/release.yml)). The script checks metadata and unpacks each APK into a temporary root with scripts and networking disabled. An empty local package supplies the router dependencies for this check.

Set `APK` to select a host binary or `REQUIRE_APK=1` to require APK output in CI. Either setting makes a missing or incompatible tool an error. With both unset and no `apk-tools` 3.x detected, the script builds only IPKs.

```bash
APK=/opt/apk-tools/apk REQUIRE_APK=1 bash apps/openwrt/scripts/build-ipk.sh
```

For an OpenWrt build tree, link [meshtern](meshtern/Makefile) and [luci-app-meshtern](luci-app-meshtern/Makefile) into the tree's `package/` directory. Install the LuCI feed, enable the packages in `menuconfig` and pass `MESHTERN_SOURCE=/absolute/path/to/MeshTern` to `make package/meshtern/compile package/luci-app-meshtern/compile`. The LuCI feed builds language packs separately.
