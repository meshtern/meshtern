<div align="center">
  <img src="apps/web/public/tern.svg" width="72" height="72" alt="MeshTern" />
  <h1>MeshTern</h1>
  <p>可自托管的零信任组网 VPN，由目标端执行访问策略，内置 Web 控制台，配套原生桌面客户端。</p>
  <p>
    <a href="https://github.com/r1172464137/MeshTern/releases/tag/v0.0.1-beta.1"><img src="https://img.shields.io/badge/release-v0.0.1--beta.1-00816f" alt="Release v0.0.1-beta.1" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0_%2F_LGPL--3.0-526471" alt="License AGPL-3.0 / LGPL-3.0" /></a>
    <a href="#从源码启动本地控制中心"><img src="https://img.shields.io/badge/built_with-Rust_%2B_TypeScript-2672a5" alt="Built with Rust + TypeScript" /></a>
    <a href="#容器部署"><img src="https://img.shields.io/badge/container-GHCR_(amd64_%2F_arm64)-167891" alt="Container GHCR (amd64 / arm64)" /></a>
    <a href="#平台支持与-beta-验证进度"><img src="https://img.shields.io/badge/platforms-Linux_%C2%B7_Windows-00816f" alt="Platforms Linux · Windows" /></a>
  </p>
  <p><a href="README.md">English</a> | <strong>简体中文</strong></p>
  <p>
    <a href="#核心功能">核心功能</a> ·
    <a href="#产品截图">产品截图</a> ·
    <a href="#快速开始">快速开始</a> ·
    <a href="#架构">架构</a> ·
    <a href="#文档">文档</a> ·
    <a href="#许可证">许可证</a>
  </p>
</div>

## 产品截图

<a href="docs/images/console-zh.png"><img src="docs/images/console-zh.png" width="100%" alt="Web 控制台展示研发组对北京 NAS 的访问授权，限 TCP 445 端口，租约为 5 分钟" /></a>

<table>
  <tr>
    <td width="64%" align="center">
      <a href="docs/images/graph.png"><img src="docs/images/graph.png" width="100%" alt="访问策略关系图展示各成员组可访问的服务，其中研发组可访问北京 NAS 和 GitLab" /></a>
    </td>
    <td width="36%" align="center">
      <a href="docs/images/desktop.png"><img src="docs/images/desktop.png" width="100%" alt="Windows 客户端展示可用资源、直连或中继路径及延迟" /></a>
    </td>
  </tr>
  <tr>
    <td align="center"><strong>策略关系图</strong> · 成员组与服务的可视化映射</td>
    <td align="center"><strong>Windows</strong> · NSH 员工客户端</td>
  </tr>
</table>

## 核心功能

- **目标端执行白名单。** 撤销研发组对 NAS 的 TCP 445 端口访问权后，即使客户端忽略变更，目标端也会阻断访问。
- **签名租约。** 设备离线后授权仍会按时到期，回拨时钟或重放旧策略都无法延长租约。
- **直连与中继。** 节点按 UDP、TCP、WSS 的顺序自动尝试双方允许的协议，中继流量由 Noise 端到端加密。
- **跨站点组网。** Linux 网关通过 NAT 映射重叠网段，支持分流 DNS 和受管互联网出口。
- **单文件部署。** 一个 Rust 可执行文件内置中英文 Web 控制台，控制中心用 SQLite 存储数据。
- **原生 Windows 客户端。** 员工通过 NSH 应用连接网络，独立的特权服务负责设备密钥、隧道和出口策略。

## 架构

控制中心通过双向 TLS 认证的 gRPC 连接下发策略。业务流量在节点间直传，或经授权的中继转发。

```mermaid
flowchart LR
    Web["Web 控制台"] -->|HTTPS| Center["控制中心<br/>SQLite"]
    Center -.->|mTLS gRPC| Peer["Linux 节点"]
    Center -.-> Relay["中继"]
    Center -.-> Gateway["Linux 网关<br/>子网 · DNS · 出口"]
    Center -.-> Service["Windows 服务"]
    App["NSH 应用"] <-->|本地 IPC| Service
    Service <-->|直连| Peer
    Service <--> Relay <--> Gateway
```

## 平台支持与 Beta 验证进度

`v0.0.1-beta.1` 覆盖 P1–P4。[验证报告](docs/p1-p4-validation.md)记录了开发阶段的测试结果和[待验证项目](docs/p1-p4-validation.md#remaining-qualification)。

| 平台 | 支持的角色 | 验证情况 |
| --- | --- | --- |
| Linux amd64 | 控制中心、CLI、节点、中继、网关 | 在 WSL2 中完成生命周期和网络命名空间测试 |
| Linux arm64 | 控制中心、CLI、节点、中继、网关 | 仅在 QEMU 下完成生命周期测试，尚未验证物理机 |
| Windows x64 | 控制中心、CLI、NSH 应用和后台服务 | 已测试界面和未启用隧道的前台服务。需特权的 Wintun 通信、WFP 策略执行和 SCM 服务安装仍待物理机验证 |
| Docker (GHCR) | 控制中心及 Web 控制台 | 原生 amd64 和 QEMU 模拟的 arm64 均通过 HTTPS 冒烟测试 |

## 快速开始

### 容器部署

[Compose 配置](deploy/compose.yaml)默认使用 `ghcr.io/r1172464137/meshtern:0.0.1-beta.2`。镜像目前为私有包，请先用有读取权限的账号执行 `docker login ghcr.io`。该标签发布前，请[本地构建镜像](docs/deployment.md#build-locally)并跳过拉取步骤。

Compose 默认仅监听回环地址。管理服务默认使用 HTTPS 3001，在 TLS 反向代理后设置 `MESHTERN_PLAIN_HTTP=true` 可切换为 HTTP 3000。控制流和端点发现共用 28444（TCP 和 UDP）。如需[接入远程设备](docs/deployment.md#remote-access)，请在初始化前设置 `MESHTERN_LISTEN` 并调整 `--hosts`。

**1. 启动控制中心。** 在仓库根目录执行以下命令，数据卷只需初始化一次。

```sh
docker compose -f deploy/compose.yaml pull center
docker compose -f deploy/compose.yaml run --rm center init --hosts localhost,127.0.0.1
docker compose -f deploy/compose.yaml up -d
```

**2. 获取证书和初始化口令。** 在客户端信任 `ca.pem`，妥善保管 `operator.token` 的内容。

```sh
docker compose -f deploy/compose.yaml cp center:/var/lib/meshtern/ca.pem ./ca.pem
docker compose -f deploy/compose.yaml exec center cat /var/lib/meshtern/operator.token
```

**3. 创建组织。** 打开 [https://localhost:3001/](https://localhost:3001/)，粘贴初始化口令，填写组织名称、管理员账号和密码。点击**创建并登录**即可进入控制台。以后直接用账号密码或已配置的单点登录，无需输入组织 ID。

无人值守部署可[通过环境变量设置首个管理员](docs/deployment.md#first-run-setup)。

[接入首批设备](docs/deployment.md#first-network) · [本地构建容器镜像](docs/deployment.md#build-locally)

### 下载发行包

从 [v0.0.1-beta.1 发布页](https://github.com/r1172464137/MeshTern/releases/tag/v0.0.1-beta.1)下载 Linux 或 Windows 发行包和 `SHA256SUMS.txt`。发行包未签名，解压前请在下载目录中校验文件。

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```

各平台发行包均内嵌 Web 控制台。beta.1 发行包仍使用[旧端口](docs/deployment.md#port-migration)。Linux 用户可将下方命令中的 `target/debug/meshtern` 换成 `./meshtern`。Windows 用户请按[安装指南](apps/desktop/README.md#install-on-a-new-machine)部署，并单独准备 Wintun。

[Linux 设备入网](docs/deployment.md#connect-a-linux-device) · [网关与 DNS](docs/deployment.md#gateways-and-dns) · [备份与恢复](docs/deployment.md#backup-and-recovery)

### 从源码启动本地控制中心

在 Linux x86-64 或 WSL2 中安装稳定版 Rust、C/C++ 构建工具、pkg-config、CMake、curl、Git 和 Node.js 22.12 或更高版本。请确保 Git 能读取 MeshTern 和 [MeshTern-EasyTier](https://github.com/r1172464137/MeshTern-EasyTier/tree/4a2eb158abc4cd9096dc6f7efc23c7dd3ac8a2c4) 两个私有仓库。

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

## 文档

| 指南 | 内容 |
| --- | --- |
| [部署与运维](docs/deployment.md) | 设备入网、传输协议、网关、DNS、容器与恢复 |
| [Web 控制台](apps/web/README.md) | 入网规则、访问策略与下发回执 |
| [Windows 桌面端](apps/desktop/README.md) | NSH 应用、服务安装与网络诊断 |
| [系统架构](docs/architecture.md) · [协议](docs/protocol.md) | 信任边界、授权租约与撤权 |
| [P1–P4 验证报告](docs/p1-p4-validation.md) · [路线图](docs/roadmap.md) | 测试记录、已知限制与后续计划 |

## 许可证

MeshTern 自研代码采用 [AGPL-3.0](LICENSE) 许可证。
EasyTier 及其分支中的修改继续遵循 LGPL-3.0。
第三方许可、对应源码和重新构建说明见 [NOTICE](NOTICE)。
