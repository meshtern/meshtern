<div align="center">
  <a href="docs/brand/README.md"><img src="apps/web/public/tern.svg" width="72" height="72" alt="MeshTern" /></a>
  <h1>MeshTern</h1>
  <p>可自托管的零信任组网 VPN，由目标端按服务和端口执行访问策略。</p>
  <p>
    <a href="https://github.com/meshtern/meshtern/releases"><img src="https://img.shields.io/badge/release-v0.1.2-0d9488" alt="MeshTern v0.1.2" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0_%2F_LGPL--3.0-526471" alt="License AGPL-3.0 / LGPL-3.0" /></a>
    <a href="#从源码启动本地控制中心"><img src="https://img.shields.io/badge/built_with-Rust_%2B_TypeScript-2672a5" alt="Built with Rust + TypeScript" /></a>
    <a href="#容器部署"><img src="https://img.shields.io/badge/Docker-amd64_%2F_arm64-167891" alt="Docker amd64 / arm64" /></a>
    <a href="#平台支持与-beta-验证进度"><img src="https://img.shields.io/badge/platforms-Linux_%C2%B7_Windows_%C2%B7_OpenWrt_%C2%B7_Android-18181b" alt="Platforms Linux · Windows · OpenWrt · Android" /></a>
  </p>
  <p><a href="README.md">English</a> | <strong>简体中文</strong></p>
  <p>
    <a href="#产品截图">产品截图</a> ·
    <a href="#核心功能">核心功能</a> ·
    <a href="#快速开始">快速开始</a> ·
    <a href="#架构">架构</a> ·
    <a href="#项目结构">项目结构</a> ·
    <a href="#文档">文档</a> ·
    <a href="#许可证">许可证</a>
  </p>
</div>

**正式版 `v0.1.2`**　获准直连的设备会[自动尝试 UDP 打洞](docs/deployment.md#discovery-and-fixed-endpoints)，优先使用局域网和公网 IPv6。直连暂时不可用时，设备可通过授权中继通信并继续重试。OpenWrt 的 WAN 隧道入站和自动端口映射默认关闭。

从「设备」进入控制台。在「访问控制」中直接选择指定设备、本人设备、同网设备或标签节点，支持可视化与 JSON 策略双向编辑，高危变更支持预览确认。新网络默认拒绝访问。OpenWrt 支持按设备授权访问[路由器本机服务](apps/openwrt/README.md#services-on-the-router)，可同时使用虚拟 IP 和 LAN 地址。详见[策略契约](docs/beta1-policy.md)。

Windows 和 Android 首页可直接切换虚拟网络。在控制台为符合条件的子网新建策略时，默认勾选[允许访问网关本机](apps/openwrt/README.md#services-on-the-router)，取消后该策略仅允许子网转发。旧策略和虚拟 IP 授权保持不变。升级前请先[备份控制中心](docs/deployment.md#backup-and-recovery)。

## 产品截图

以下截图展示 alpha.6 界面。

<a href="docs/images/console-zh.png"><img src="docs/images/console-zh.png" width="100%" alt="Web 控制台 v3 总览，显示 24 小时直连与中转趋势、5 台在线边缘节点和 3 条待审批入网申请" /></a>

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/satellites-zh.png"><img src="docs/images/satellites-zh.png" width="100%" alt="五地边缘节点列表，右侧抽屉展示新加坡节点的延迟、负载和客户端版本" /></a>
      <br /><strong>边缘节点</strong> · 延迟与负载
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/rbac-dark.png"><img src="docs/images/rbac-dark.png" width="100%" alt="深色模式下的角色与权限页，展示亚太运维自定义角色的权限矩阵和数据作用范围" /></a>
      <br /><strong>RBAC</strong> · 权限矩阵与数据作用范围
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/graph.png"><img src="docs/images/graph.png" width="100%" alt="访问策略关系图，展示 4 个成员组通过 7 条规则访问 5 个目标" /></a>
      <br /><strong>策略关系图</strong> · 成员组、端口与目标
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/images/desktop.png"><img src="docs/images/desktop.png" width="57%" alt="Windows 桌面端展示授权设备、直连或中继路径及延迟" /></a>
      <br /><strong>Windows</strong> · 原生 NSH 桌面端
    </td>
  </tr>
</table>

## 核心功能

- **目标端执行白名单。** 设计组可以通过 TCP 445 访问工作室 NAS，只有运维组能用 SSH 管理它。目标端校验带签名的限时租约，即使与控制中心断开，授权也会按时到期。
- **设备子网代理（Device Subnet Router）。** 普通 Linux 设备可直接为局域网服务和 DNS 转发流量，保留原有设备身份。边缘节点仍支持子网网关、中转、P2P 协助和互联网出口。可在控制台生成 Docker Compose 配置或 Linux CLI 部署命令。
- **两步登录。** 启用双因素认证（2FA）后，先验证密码，再输入六位 TOTP 动态码。管理员可要求每次密码登录时显示离线 SVG 验证码，也可设为连续失败后触发。
- **设置中心与成员组。** 集中管理组织信息、登录策略、网络默认值和 OIDC，下载 CA 证书或在线导出 SQLite 备份。在「成员」中设置成员组、网络准入和设备上限，管理入网密钥。在「设备」中审批入网申请。
- **实时遥测。** 控制台采用 Tailwind CSS v4、shadcn/ui 和 Vercel Monochrome Obsidian 黑曜石灰阶配色。在「总览」中可对比近 24 小时、7 天或 30 天的 P2P 直连和边缘节点中转数量，边缘节点详情可查看延迟与负载。支持浅色与深色主题、中英文切换，以及 `Ctrl+K` / `⌘K` 快速搜索。
- **轻量节点。** 仅包含引擎的 `meshtern-agent` 在 Linux 上约为 5–6 MB，大小随目标架构而异。构建时去掉控制中心、SQLite 和内嵌控制台。[精简后的 EasyTier 分支](NOTICE)保留了 WireGuard 支持，包括 Linux 内核 WireGuard 客户端集成。
- **细粒度 RBAC。** 选用内置角色，或按「功能域 × 操作」自定义权限矩阵。可限定角色能管理的网络、成员组和边缘节点。修改权限或数据作用范围后，该角色成员的现有会话立即失效。API Token 模板可限定权限、资源范围和最长有效期。
- **端口与反向代理。** 所有监听地址和端口均可通过[环境变量](docs/deployment.md#listener-configuration)配置。CLI 和桌面服务访问管理接口时，同时信任部署 CA、公共根证书和系统根证书。限流只采信 `MESHTERN_TRUSTED_PROXIES` 中[可信代理](docs/deployment.md#https-reverse-proxy)转发的客户端 IP。
- **原生 Windows 客户端。** 员工通过 NSH 应用查找服务、查看连接路径。独立的特权服务负责设备密钥、隧道和出口策略。

## 架构

Rust 控制中心内嵌 Web 控制台，用 SQLite 存储数据。管理接口默认使用 **HTTPS 3001**，在 TLS 反向代理后设置 `MESHTERN_PLAIN_HTTP=true` 可切换至 **HTTP 3000**。设备通过 **TCP 28444** 建立双向 TLS 认证的 gRPC 连接，通过 **UDP 28444** 发现端点。

```mermaid
flowchart TB
    Web["Web 控制台 v3 · CLI"] -->|"HTTP 3000 / HTTPS 3001"| Center["控制中心 · SQLite"]
    Center -.->|"mTLS gRPC & UDP 28444"| Mesh
    subgraph Mesh["设备网络"]
        direction LR
        App["NSH 应用"] <-->|本地 IPC| Win["Windows 服务"]
        Win <-->|直连| Peer["Linux / OpenWrt 节点"]
        Android["Android VpnService"] <-->|JNI| Mobile["Rust 引擎"]
        Mobile <--> Peer
        Win <--> Sat["边缘节点 Edge Nodes<br/>中转 · P2P · 网关 · 出口"]
        Sat <--> Peer
        Sat --> Site["私有子网<br/>互联网"]
    end
    style Sat font-size:15px
```

设备 gRPC 只信任部署 CA。业务流量在节点间直传或经授权的中继转发，使用 Noise 端到端加密。新设备默认启用 UDP 和 TCP，已有的 WSS 配置仍然有效。Linux 网关通过 NAT 映射重叠网段，支持分流 DNS 和受管互联网出口。

## 平台支持与 Beta 验证进度

<a name="verification"></a>

[P1–P4 验证报告](docs/p1-p4-validation.md)记录了开发阶段的测试结果和[待验证项目](docs/p1-p4-validation.md#remaining-qualification)。

| 平台 | 支持的组件 | 验证情况 |
| --- | --- | --- |
| Linux amd64 | 控制中心、CLI、节点和边缘节点 | 在 WSL2 中完成生命周期和网络命名空间测试 |
| Linux arm64 | 控制中心、CLI、节点和边缘节点 | 在 QEMU 下完成生命周期测试，尚未验证物理机 |
| [OpenWrt](apps/openwrt/README.md) | procd 管理 `meshtern-agent`，可选装 LuCI 设置页和状态页 | OpenWrt 23.05 / 24.10 使用 `.ipk`，25.12+ / Snapshot 使用 `.apk`。两种格式均提供 `x86_64`、`aarch64_generic` 节点包和架构无关的 LuCI 插件包 |
| [Android 8.0+](apps/android/README.md) | Kotlin 与 Jetpack Compose 客户端，前台 `VpnService` 通过 JNI 将 TUN 文件描述符交给 Rust 引擎 | 正式版使用固定签名，覆盖升级要求新旧证书一致 |
| Windows x64 | 控制中心、CLI、NSH 应用和后台服务 | 已测试界面和未启用隧道的前台服务。Wintun 通信、WFP 策略执行和 SCM 服务安装仍待物理机验证 |
| Docker | 内嵌 Web 控制台 v3 的控制中心 | 本地构建的 amd64 和 QEMU 模拟的 arm64 镜像均通过 HTTPS、反代 HTTP 和首次设置检查 |

从源码构建 ARM64 包时，可将 `OPENWRT_ARM_ARCH` 设为路由器报告的包架构。后续社区适配 `mips` 和 `mipsel` 需要自定义 Rust 工具链。

## 快速开始

**从 alpha.1 升级时**，请保留原数据目录和 CA，按[端口迁移指南](docs/deployment.md#port-migration)同步调整监听端口和客户端地址。

### 下载发行包

在 [GitHub Releases](https://github.com/meshtern/meshtern/releases) 中选择 `v0.1.2`，下载 Linux amd64、Linux arm64 或 Windows x64 发行包和同一版本的 `SHA256SUMS.txt`。发行包尚未发布时，可[从源码构建](#从源码启动本地控制中心)。

Linux 发行包包含内嵌控制台的静态 musl 可执行文件、基于 Alpine 3.21 的 Dockerfile 和 Compose 配置。[Windows 安装程序和 ZIP](apps/desktop/README.md#install-on-a-new-machine) 均包含桌面端、后台服务和 Wintun。两个平台均随附许可声明，文档和构建工具请从源码包获取。

在 Linux 上，将两个文件放入同一个新目录，进入该目录后校验并解压。arm64 设备请改用 `arch=arm64`。

```sh
arch=amd64
sha256sum -c --ignore-missing SHA256SUMS.txt &&
  tar -xzf "MeshTern-v0.1.2-Linux-$arch.tar.gz"
```

直接运行以下命令启动本地控制中心，也可以跳至[容器部署](#容器部署)。每个数据目录或数据卷**只需初始化一次**。如需[接入远程设备](docs/deployment.md#remote-access)，请在初始化前配置监听地址，并将服务器域名加入 `--hosts`。

```sh
export MESHTERN_HOME="$HOME/.meshtern/center"
./meshtern init --hosts localhost,127.0.0.1
./meshtern serve
```

信任控制中心数据目录中的 `ca.pem`，打开 [https://localhost:3001/](https://localhost:3001/)。在向导中粘贴 `operator.token` 的内容，填写组织名称、管理员账号和密码，点击**创建并登录**。请妥善保管口令。后续直接使用账号密码或已配置的单点登录。单组织控制台无需输入组织 ID。

[接入首批设备](docs/deployment.md#first-network) · [通过环境变量设置首个管理员](docs/deployment.md#first-run-setup)

### 容器部署

<a name="build-locally"></a>

[Compose 配置](deploy/compose.yaml)默认使用 [`ghcr.io/meshtern/meshtern:0.1.2`](https://github.com/orgs/meshtern/packages/container/package/meshtern)，支持 `linux/amd64` 和 `linux/arm64`。拉取该私有镜像前，请使用具备 `read:packages` 权限的账号[登录 GHCR](https://docs.github.com/zh/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-to-the-container-registry)。

在仓库根目录或解压后的 Linux 发行包目录执行以下命令。Compose 默认仅监听回环地址。如需远程访问，请在初始化前设置 `MESHTERN_LISTEN` 并调整 `--hosts`。

```sh
docker compose -f deploy/compose.yaml pull center
docker compose -f deploy/compose.yaml run --rm center init --hosts localhost,127.0.0.1
docker compose -f deploy/compose.yaml up -d center
docker compose -f deploy/compose.yaml cp center:/var/lib/meshtern/ca.pem ./ca.pem
docker compose -f deploy/compose.yaml exec center cat /var/lib/meshtern/operator.token
```

信任复制出的 `ca.pem`，在 [https://localhost:3001/](https://localhost:3001/) 使用上一步显示的口令[完成首次设置](docs/deployment.md#first-run-setup)。

如需固定镜像版本，请使用该版本发布的多架构清单摘要，将 `MESHTERN_IMAGE` 设为 `ghcr.io/meshtern/meshtern@sha256:<摘要>`。也可以[在本地构建镜像](docs/deployment.md#build-locally)。

<a name="connect-a-linux-device"></a><a name="gateways-and-dns"></a><a name="backup-and-recovery"></a>

[Linux 设备入网](docs/deployment.md#connect-a-linux-device) · [网关与 DNS](docs/deployment.md#gateways-and-dns) · [备份与恢复](docs/deployment.md#backup-and-recovery)

### 从源码启动本地控制中心

在 Linux x86-64 或 WSL2 中安装稳定版 Rust、C/C++ 构建工具、pkg-config、CMake、curl、Git 和 Node.js 22.12 或更高版本。请确保 Git 能读取 MeshTern 和 [meshtern/easytier](https://github.com/meshtern/easytier/tree/061c97cda8d963b2fa295630e665214b3071bf4c) 两个私有仓库。

在仓库根目录执行以下命令。[构建脚本](tools/cargo.sh)会校验项目锁定的 Cargo 和 protobuf 编译器。

```sh
npm ci --prefix apps/web
npm run build --prefix apps/web
bash tools/cargo.sh build --locked --features console
export MESHTERN_HOME="$HOME/.meshtern/center"
target/debug/meshtern init --hosts localhost,127.0.0.1
target/debug/meshtern serve
```

限制其他用户访问 `$MESHTERN_HOME`。信任其中的 `ca.pem`，打开 [https://localhost:3001/](https://localhost:3001/)，用 `operator.token` [完成首次设置](docs/deployment.md#first-run-setup)。再次启动时，使用同一数据目录直接运行 `serve`，跳过 `init`。

## 项目结构

```text
MeshTern/
├── apps/
│   ├── web/           Web 控制台 v3 与 Playwright 测试
│   ├── desktop/       Windows NSH 桌面应用与测试
│   ├── openwrt/       节点与 LuCI 插件的 .ipk 和 .apk 安装包
│   └── android/       Jetpack Compose 应用与 Android VpnService
├── crates/
│   ├── meshtern/      Rust 控制中心、CLI、节点与桌面后台服务
│   └── meshtern-android/  连接 Rust 引擎的 JNI 桥接层
├── deploy/            Docker、Compose、服务安装与网关脚本
├── docs/              使用指南、设计规范、截图与历史验证记录
├── proto/             gRPC 控制协议
├── tests/lab/         端到端网络与跨平台测试
└── tools/             指定版本的 Cargo 构建脚本与仓库预检工具
```

## 文档

| 指南 | 内容 |
| --- | --- |
| [部署与运维](docs/deployment.md) | 端口、反向代理、设备入网、网关、DNS 与恢复 |
| [Web 控制台 v3](apps/web/README.md) | 首次设置、设备准入、访问控制与下发回执 |
| [Windows 桌面端](apps/desktop/README.md) | NSH 应用、服务安装与网络诊断 |
| [OpenWrt 与 LuCI](apps/openwrt/README.md) | 安装包、路由器入网、procd 服务和局域网转发 |
| [Android](apps/android/README.md) | 构建 JNI 库与 APK、登录、VPN 授权和网络切换 |
| [界面设计规范](DESIGN.md) · [桌面端设计](docs/design/desktop.md) | 控制台布局、主题与原生窗口行为 |
| [系统架构](docs/architecture.md) · [协议](docs/protocol.md) | 信任边界、授权租约与撤权 |
| [P1–P4 验证报告](docs/p1-p4-validation.md) · [路线图](docs/roadmap.md) | 测试记录、已知限制与后续计划 |

## 许可证

MeshTern 自研代码采用 [AGPL-3.0](LICENSE) 许可证。
EasyTier 及其分支中的修改继续遵循 LGPL-3.0。
第三方许可、对应源码和重新构建说明见 [NOTICE](NOTICE)。
