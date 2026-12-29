# MeshTern 开源社区版的 EasyTier 改造方案

**本方案仅适用于开源社区版。** P0 先验证 EasyTier 改造路线，社区版发布时公开对应的引擎源码和改动。商业版（企业版）另行自研网络引擎，不复用这里的 EasyTier 实现或补丁。两版的源码范围见[版本与授权](editions.md)。

## 社区版实际集成范围

[Cargo 依赖](../crates/meshtern/Cargo.toml)与[锁文件](../Cargo.lock)固定到 `meshtern/easytier` 的 [`061c97cda8d963b2fa295630e665214b3071bf4c`](https://github.com/meshtern/easytier/tree/061c97cda8d963b2fa295630e665214b3071bf4c)。构建时 Cargo 直接从 Git 取源。引擎仓库保留上游历史、LGPL-3.0 许可及四份原始第三方许可，并在清理全部未用上游节点/OSPF/RPC/管理壳/GUI/CLI 代码后，仅保留 `easytier-core` 与零代码生成的极简 `easytier-proto`（`Url`、`TunnelInfo`、`CompressionAlgoPb`）两个精简 crate（Rust 代码约 1.2 万行），延续 P4 的 UDP 会话来源过滤、仅构建 Rust 库和 1,024 项接收队列（含为控制报文保留的 4 个槽位）。

MeshTern 对 `easytier-core` 关闭默认特性，只启用 `chacha20`。

**保留 WireGuard 和内核 WireGuard。** 最小嵌入构建仍编译 UDP 会话分类与 WireGuard 分流；独立的 `easytier-core::wireguard` 模块在 `wireguard` 与 `kernel-wireguard` 特性下完整保留 BoringTun 隧道、多客户端引擎与 Linux 内核 WireGuard 接口配置能力，不污染默认最小依赖树，MeshTern 也不会因此自动启动 WireGuard。

- [UDP](../crates/meshtern/src/engine/transport.rs) 使用 EasyTier 的会话层、隧道升级与分包接口。候选地址由 MeshTern 的受管视图提供。
- [TCP 和 WSS](../crates/meshtern/src/engine/streams.rs) 共用一个 TCP 监听端口。TCP 使用 EasyTier 的分帧读写器，WSS 使用 Rustls 和 Tokio Tungstenite。两者接入与 UDP 相同的隧道接口。
- 身份绑定、逐跳认证、端到端中继、授权执行、选路、DNS 和出口保护由 MeshTern 实现。进程不启动上游完整节点、管理面、路由广播或公共中继。QUIC 属于[后续计划](roadmap.md)。

## 上游基线与改造设计

上游基线为 [EasyTier f7186de73ef4](https://github.com/EasyTier/EasyTier/tree/f7186de73ef4fbd63f1c0b778fbd56919977058a)。本页所有行号固定到这个提交。以下“现状”是源码观察，“改造”是计划。[P0 原型](p0-validation.md)在构建缓存中应用补丁，已验证 UDP 会话层和隧道的最小嵌入路径。

## 取舍

| 领域 | 处理方式 | 验证重点 |
|---|---|---|
| Rust 实例与事件 | 嵌入库，封装生命周期 | 服务启动和退出可观测 |
| TUN、TCP、UDP、WSS | 按目标平台集成 | 可独立启停，系统设置可恢复 |
| NAT 探测、STUN、打洞 | 保留算法，改造候选及协商 | 关闭对等路由同步仍能直连 |
| 加密通道 | 保留成熟的会话实现 | 对端身份受中心绑定约束 |
| 网络共享密钥 | 移除其在受管模式下的授权作用 | 无共享秘密即可注册、认证和吊销 |
| OSPF、节点发现 | 中心授权视图取代节点传播 | 未获授权的第三节点不可见 |
| ACL 与连接跟踪 | 复用分类能力，新增按授权终止的能力 | 旧 TCP 和 UDP 都停止，邻接服务继续 |
| 中继、多跳 | 保留数据转发，重做路由许可 | 不得任意选择第三方转发 |
| 子网代理、NAT | 复用映射和转发，绑定授权 | 目标还原、回程及失效都可追踪 |
| DHCP、DNS、出口 | 地址归中心，按授权配置主机网络 | 地址冲突与断线保护 |
| 上游 GUI、控制台 | 新客户端和新管理面 | 不暴露原生自由配置入口 |

允许修改上游核心。每处改动都应说明保留的上游行为、被替代的信任假设和回归场景。自研业务模块通过[引擎接口](architecture.md)调用网络能力。

## 嵌入实例

### 现状

- [库目标](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier/Cargo.toml#L29-L32)指向 `src/lib.rs`。[公开模块](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier/src/lib.rs#L8-L29)包含实例和隧道等接口。
- [默认 feature](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier/Cargo.toml#L329-L349)覆盖 CLI、TUN、管理面和端点发现等多种能力。引入库并不自动缩减这些能力。
- [原生工厂入口](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier/src/instance/factory.rs#L38-L66)有不同的编译条件。`native_instance_manager` 受 `management-rpc` 控制，`create_native_instance` 提供直接创建入口。
- [InstanceManager 启动](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/instance/manager.rs#L373-L402)在运行时异步启动实例并返回标识。返回标识早于启动任务完成。
- [实例与 TUN 句柄](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/instance/manager.rs#L441-L485)提供实例查询等操作。需要按目标构建核对可见性和条件编译。

### 改造

1. 建立最小 Rust 宿主，显式传入运行时和内存配置。记录工具链、特性树及目标平台。
2. 比较工厂直建与实例管理器两条路径的初始化、依赖和停止行为，选择能满足受管模式的最小入口。
3. 启动状态拆分为已创建、传输就绪、授权视图生效、可转发和停止。透出底层失败原因。
4. 每个逻辑网络持有独立实例上下文。停止单个网络不能回收其他网络的路由和任务。
5. 关闭用户可调用的未受管管理接口与自动发现入口。仅保留通过 Agent 授权的本地操作。
6. 按宿主提供 TUN 或系统数据包接口，避免假设所有平台都能接收相同文件描述符。

P0 必须观察一次成功启动、一次真实启动失败、一次清理后重启。通过业务探测确认可转发，单看实例 ID 或进程存活不足以验收。

## 中心路由与最小视图

### 现状

[Route trait](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/route/mod.rs#L107-L155)覆盖开启、关闭、下一跳、路由列表、代理前缀及按 IP 查找。[其他查询](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/route/mod.rs#L157-L186)还包含外部网络和节点信息。

仅实现 trait 不足以让新路由工作。上游还存在以下具体依赖。

| 入口 | 现有行为 | 需要处理 |
|---|---|---|
| [RouteAlgoInst](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L327-L373) | 构造 OSPF 或禁用路由 | 增加受管分支，返回实现相同契约的路由对象 |
| [add_route](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L716-L746) | 注册路由及关联接口 | 确保受管路由走完整初始化 |
| [运行入口](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L1888-L1902) | 仅在存在 OSPF 对象时调用注册 | 将受管分支接入启动流程 |
| [流量指标](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L1068-L1084) | 从 OSPF 查询实例标识 | 从已认证映射取标识，不为遥测恢复全图 |
| [退出清理](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L1562-L1572) | 撤回自身 OSPF 连接信息 | 受管退出撤销本地路径并向中心报告 |
| [路由同步](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/route/peer_ospf_route.rs#L3480-L3517) | 构造和发送对端同步请求 | 受管设备不启动此同步机制 |

### 改造

现有 `add_route<T>` 同时要求 `Route` 和 `PeerPacketFilter`，并把过滤器放进管线。受管路由需实现兼容的过滤语义，或分离查表注册与路由同步报文处理。不能为满足类型约束而重新打开对等拓扑同步。

`ManagedRoute` 是拟新增类型。中心下发只面向当前设备的视图，内容包括网络范围、版本、已授权目标、下一跳、必要中继和已批准前缀。

- 查 IP 时先限定实例和网络，再查精确主机或最长匹配前缀。
- 多个网关代理同一发布时由候选策略选路。不同站点使用不同映射，禁止按相同真实前缀混合。
- 路由表仅解决到达问题，服务许可由目的端和网关执行。
- 每次安装生成不可变快照。增量缺失时请求完整视图，不合并不连续的更新。
- 删除最后一条业务授权时回收目的记录、对端元数据、打洞任务和缓存。保留其他业务仍依赖的路径。
- 拒绝普通节点发布第三方前缀、公钥、外部网络及拓扑摘要。管理查询和诊断也只读受管视图。
- 未支持的查找返回不可达。没有授权时不得切回 OSPF、泛洪发现或默认任意转发。

### P0 对照

构造 A、B、C。只批准 A 到 B 的测试服务，B 可另外访问 C。对 A 的视图、事件、管理输出、候选和路由进行核对。

| 操作 | 预期 |
|---|---|
| 启动 A 和 B，禁用中继 | A 可在允许直连的测试网络到达 B |
| B 加入可访问 C 的网络 | A 不收到 C 的地址、身份和候选 |
| A 使用预置的 C 测试地址 | C 收不到获准的业务请求 |
| 管理员移除 A 到 B 的最后一项权限 | 旧路由失效，不再发起新打洞 |
| 延迟发送旧视图 | 新视图不被覆盖 |

## 直连协商

### 现状

[UDP 候选枚举](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/connectivity/hole_punch/peer_adapters.rs#L40-L64)从路由快照读取节点和 NAT 信息。[协商适配器](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/connectivity/hole_punch/peer_adapters.rs#L79-L103)基于 Peer RPC 获取客户端。取消路由同步后，原先的候选来源和首次协商通道都需要处理。

### 改造

保留可复用的端口探测、NAT 分类、探测时序与连接建立代码。候选的许可和交换由控制面负责。

1. A 请求访问授权资源。中心从核准视图解析目标 B，检验方向、服务和设备资格。
2. 两端分别向中心提交必要候选。中心创建短期协商标识，限定双方和网络。
3. 通过各自已认证的控制连接转发本次协商消息。禁止把控制中心当任意 Peer RPC 转发器。
4. 两端使用已批准候选进行打洞，成功后校验实际握手身份，再将连接放入可用集合。
5. 超时或直连不通时检查已批准的中继路径。没有中继许可时返回路径不可用。
6. 授权变更、换绑、超时或结束时注销协商标识。晚到的成功事件不能让已撤销连接重新可用。

初次实验分别保留“预知地址直连”和“控制面协商打洞”两组结果。前者证明传输和鉴权可行，后者才能证明摆脱路由快照与旧 RPC 的启动依赖。

记录 NAT 环境、最后有效候选、消息轮次、耗时和失败分类。打通单一环境不能推出全部 NAT 组合都能直连。

## 设备身份

### 现状

- [对端验证](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/conn/peer_conn.rs#L831-L876)处理固定公钥、网络秘密证明和可信凭据等多种来源。
- [发起方握手](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/conn/peer_conn.rs#L930-L951)使用 Noise XX。[发起方取远端公钥](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/conn/peer_conn.rs#L1036-L1059)和[响应方取远端公钥](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/conn/peer_conn.rs#L1348-L1371)分别具有自己的认证分支。
- [中继身份检查](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/relay_peer_map.rs#L74-L105)从路由记录中读取公钥、比对节点并检查凭据。

### 改造

实际握手对端公钥必须对应中心批准的设备和绑定版本。两端都检查，不能让角色提示、普通节点传播的公钥或旧网络共享密钥独立授予访问权。

- 控制面的 mTLS 身份只允许参与相应控制操作。
- 注册时使用绑定本次注册上下文的已认证握手证明数据私钥持有。沿用 [Noise 的密钥协商与通道绑定语义](https://noiseprotocol.org/noise.html)，不把 X25519 密钥用作签名密钥。
- 数据隧道建立后保留不可由业务数据包改写的来源设备身份。源虚拟地址必须符合该身份在目标网络获准使用的地址与前缀。
- 节点编号是引擎内的定位信息。发生重连或编号复用时，先清理旧会话与绑定关系。
- 轮换或吊销使旧绑定的直连、中继、待协商请求和已签发访问凭据失效。只持有旧控制身份不能静默换绑。
- 在经中继的连接上，目标仍核对端到端来源。只看到最后一跳的身份不能授权最终业务。

验收至少覆盖两端各自作为发起方、对端与批准绑定不一致、旧凭据过期、合法轮换以及重新注册后的旧会话。

### 受控中继的两层身份

上游有可供评估的端到端会话路径，不能只依赖相邻两跳的身份。

- [中继会话缓存](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/relay_peer_map.rs#L222-L245)取路由视图中的目标公钥并复核既有绑定。受管实现从中心视图读取身份，并按租户、网络与绑定代次隔离。
- [转发和本地发包分支](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/relay_peer_map.rs#L287-L323)区分转发包与本机发起的包。安全模式下，本机发起的包关联到最终对端会话，途经节点继续转发。
- [接收端处理](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L3228-L3255)区分中继握手与数据解密。受管转发业务只接受成功验证的端到端会话，不从转发报头独立推导身份。

拟复用安全模式下的端到端封装。A 到 B 的业务会话止于 B。每一跳另核对中心限定的相邻路径、有效期和跳数。中继只持有转发需要的上下文，不能以自己的逐跳会话代替 A 的设备身份。

验证时让两台来源设备通过同一受管中继到达同一资源，只授权其中一台。检查目标识别出的两种来源、会话拒绝结果和中继可见字段。变更端点绑定后，旧缓存和等待握手的包不得再次交付。

若改造后只能取得最后一跳身份，或业务在中继上解密后重新加密，则不发布该中继模式。子网网关和互联网出口作为最终 VPN 端点单独验收。

## 撤权必须到达正在转发的流

### 现状

| 源码 | 可观察行为 | 评审结论 |
|---|---|---|
| [网卡发出](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L2572-L2589) | 进入网卡处理链前执行 ACL | 来源端可早拒绝，不能承担唯一执行责任 |
| [对端入站](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L3274-L3288) | 解压后调用 ACL 并进入处理链 | 目的端需要保留已验证的来源上下文 |
| [规则热更新](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/acl/filter.rs#L139-L167) | 复用连接跟踪、限速和统计状态 | 更新规则与取消既有授权是两项操作 |
| [包处理分支](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/acl/filter.rs#L330-L375) | 有无法分类的包、无动作与已允许回包的处理 | 受管业务必须经过明确服务授权 |
| [处理器缓存](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/acl/processor.rs#L436-L455) | 可使用缓存结果并维护连接状态 | 缓存有效性要与业务授权同步 |
| [代理 ACL](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/gateway/proxy/proxy_acl.rs#L19-L55) | 请求读取路径带检查回调，观察结果与复制任务存在边界 | 需验证双向终止和实际调用点 |
| [TCP 代理](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/gateway/proxy/tcp_proxy_service.rs#L408-L446) | 建立真实目标连接并双向复制 | 代理任务需可被单独取消 |
| [UDP 映射标识](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/gateway/proxy/udp_proxy_engine.rs#L25-L45) | 以地址端口构造映射键并有独立条目标识 | 增补可定位身份与授权的反向索引 |
| [UDP 返回路径](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/gateway/proxy/udp_proxy_service.rs#L171-L201) | 按映射条目组装并排队回包 | 撤销后不能继续发出旧映射的排队响应 |

这些观察不能单独证明现有实现会怎样处理每条业务流。P0 和 P4 用连续流量分别覆盖端点与代理。

### 改造

建立以业务授权为中心的执行状态。资源端维护“来源绑定、目标资源、服务、方向”对应的有效许可集合。流条目引用该集合和当前版本。

1. 入口验证身份并按网络、地址、协议和方向定位具体服务。
2. 没有有效许可时拒绝数据。隧道存在、路由存在、NAT 命中均不能产生新权限。
3. 建流时建立从授权范围到活跃流的索引。正反方向共享同一个失效边界。
4. 收到变更时先原子发布新许可集合。新包立即按新集合判定。
5. 重新计算受影响服务的剩余允许来源。仍获另一条规则授权的业务可以继续。
6. 失去最后许可时阻断已有流，清除相关回包记录、连接跟踪与代理映射。让队列中的过期工作失效。
7. 完成执行屏障后再向中心确认。失联时由相同的本地截止逻辑触发清理。

### 不同路径的终止动作

| 路径 | 资源端动作 | 外部观测 |
|---|---|---|
| 直连 TCP | 禁止旧流继续传送业务字节，阻止新建 | 持续写入的序号停止到达 |
| 直连 UDP | 使原五元组授权失效并阻止回包 | 持续发送及更换源端口均不得交付 |
| 网关 TCP | 停止双向复制并关闭对应目标连接 | 下游服务器不再收到新业务字节 |
| 网关 UDP | 关闭对应套接字、移除映射并丢弃过期队列项 | 延迟应答不能送回原客户端 |
| 受控中继 | 目的端照常撤权，另回收不再需要的转发票据 | 通过其他中继不能恢复已撤服务 |
| 互联网出口 | 撤销目标范围的代理流、回包和授权，备用出口同步清理 | 外部观测端收不到新增业务序号，受管客户端不回落到本地 |
| 同隧道其他业务 | 未失去许可的条目保留 | 持续请求保持成功，无误断 |

断流以停止授权范围内的数据交付衡量。应用何时收到 TCP 错误还受协议栈影响。单独观察本地套接字状态或收到 ACK 无法代替流量证据。

## 子网、地址与出口

[IPv4 代理映射表](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/gateway/proxy/cidr_table.rs#L64-L107)已有用原始网络位和映射主机位恢复目标的实现。该查找受编译条件影响。上游[子网代理说明](https://www.easytier.cn/guide/network/point-to-networking.html)列出了等长网段映射、单地址发布和内置 NAT。

北京和上海各自的 `192.168.1.10` 在中心登记为两个不同资源。以下例子用于确认先授权再还原地址。

| 客户端目的 | 发布与服务 | 访问者 | 预期 |
|---|---|---|---|
| `10.201.1.10:443` | 北京 NAS 网站 | 小林 | 北京获准网关转到 `192.168.1.10:443` |
| `10.201.1.10:22` | 北京 NAS SSH | 小周 | 不向内网发起连接 |
| `10.201.2.10:443` | 上海 NAS 网站 | 小林 | 不可发现，已知地址也不可用 |
| `10.201.1.10:443` | 北京 NAS 网站 | 北京网关切换后的小林 | 同一发布，备用网关重新建流 |

### 配置来源

- [DHCP 宿主](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier/src/instance/runtime_host/dhcp.rs#L10-L38)读取当前地址和 DHCP 标志。受管实例只应用中心分配，禁止自行抢占网段。
- [DNS 运行宿主](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier/src/instance/runtime_host/magic_dns.rs#L20-L73)提供 DNS 运行生命周期。系统解析配置由 Agent 管理，按网络记录原状态及本次变更。
- [路由与出口参数](https://github.com/EasyTier/EasyTier/blob/f7186de73ef4fbd63f1c0b778fbd56919977058a/easytier-core/src/peers/peer_manager.rs#L201-L214)包含出口列表。MeshTern 在传给引擎前，只提供该主体和该业务获准使用的候选。
- 网关和出口分开授权。可代理北京子网不自动允许转发普通互联网流量。
- DNS 解析和实际路径应用同一生效版本。路由不可用时先执行断线保护，再清理过期指向。

### 故障切换

控制中心选择有资格参与的候选，客户端从中选择健康路径。主备看顺序，按连接看流标识，默认模式看来源设备和目标。已有流保留原路径，只有失效的路径退出。

网关断电后，源地址转换和 TCP 复制状态随之丢失。首版通过客户端新建或应用重试切换。备用网关必须拥有自己的有效执行视图，不接受来源端单独声称授权有效。

覆盖 VPN 路径中断、网关局域网断开和单个目标下线三种情况。前两者影响不同的候选集合，最后一种不应使其他主机失去健康网关。

## 变更拆分与停止条件

| 顺序 | 最小变更 | 必须得到的证据 | 未通过时 |
|---|---|---|---|
| F1 | 嵌入宿主、事件桥接、启停清理 | 独立实例可启动、失败可见、退出无残留 | 缩小特性集合，核对实例生命周期 |
| F2 | 注入受管路由和已批准设备映射 | 无对等传播时双端可达，第三端不可见 | 检查路由注册、候选与查表调用 |
| F3 | 双向身份绑定与中心打洞协商 | 可以禁用旧共享秘密、旧协商和中继进行直连 | 分离身份、协商和传输原因 |
| F4 | 资源端服务授权与撤权 | TCP、UDP 停止，邻接服务继续，失联有界 | 不进入正式组网交付，重新评审执行位置 |
| F5 | 多网络、受管中继和子网代理 | 地址重叠、备用路径和换绑不扩大权限 | 保留已验证范围，阻止未验证路径发布 |
| F6 | 出口、DNS 和系统恢复 | IPv4、IPv6、DNS 均遵循断线保护 | 禁用不满足约束的模式并阻止对应验收 |

F1 至 F4 是 P0 的重点。F5 在 P1 验证多网络，在 P2 用一条获准的固定单跳中继路径验证端到端身份与撤权。完整中继调度、多跳、子网代理和备用网关在 P4 验收。F6 的最终范围见[测试计划](roadmap.md)。

### P0 最小证据包

- 上游 SHA、构建特性、目标平台、运行参数的脱敏摘要。
- A、B、C 实际收取的节点清单、路由、候选及协商事件。
- 同一使用场景下，固定地址直连与控制面打洞的独立结果。
- 一次服务撤权的受理、安装、清理、确认时间及双向序号记录。
- 另一服务连续可用的记录，失联租约的签发与最终截止时间。
- 停止后系统路由和 DNS 差异，重启后旧状态没有恢复的证据。

若需要保留节点互相传播第三方拓扑才能直连，或只能断开整条隧道来撤销单项服务，应将 P0 判为未通过。记录限制及候选调整，重新评审后决定如何修正。

## 社区版上游跟踪与商业版独立实现

每次更新上游时先固定新旧提交，按本页各入口核对语义变化。行号迁移后重新生成来源引用。重点复查启动分支、信任来源、旧会话、代理回程、平台清理和默认特性。

1. 建立受影响入口与回归用例的对应关系，保留来源、许可及修改记录。
2. 比较受管模式下的最小可见视图、选路结果和撤权时序。拒绝默认恢复未受管能力的更新。
3. 在与原基线相同的拓扑运行回归，分别记录上游行为与受管适配结果。
4. 未来自研引擎只接触经授权的稳定契约和可观察验收行为。对照[版本与授权](editions.md)审核实际代码来源。
5. 两个引擎独立通过同一套授权与路由用例。跨引擎协议互通需要另做验证，不能从接口相同推导。

本方案仅定义改造边界。实现期的引擎接口、事件模型和消息格式分别由[架构](architecture.md)与[协议](protocol.md)约束。
