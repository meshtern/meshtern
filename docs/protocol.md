# 数据与通信契约

本页说明逻辑模型、协议设计和当前社区版的实现范围。下文的示例保留设计意图。实际数据结构以 [SQLite 表定义](../crates/meshtern/src/infra/schema.sql)、[HTTPS 接口](../crates/meshtern/src/api/mod.rs)和 [gRPC 消息](../proto/control.proto)为准。

[产品需求](PRD.md)定义允许的行为，[架构](architecture.md)说明执行位置。本文说明中心如何保存变更、设备如何按序应用变更，以及如何区分执行确认和实际断流。

## 社区版 P1–P4 的通信约定

### 准入与执行确认

管理服务默认使用 HTTPS 3001，启用 `--plain-http` 后改用 HTTP 3000。CLI 和桌面服务的 HTTPS 客户端同时信任公共根证书、系统根证书和部署的 `ca.pem`。控制流使用双向 TLS，仅信任部署的 `ca.pem`。

默认按 TCP 直连地址限流。只有直连地址匹配 `MESHTERN_TRUSTED_PROXIES` 时，中心才从右向左查找 `X-Forwarded-For` 中首个不受信的有效 IP。若全部受信，取最左侧有效 IP。若没有有效 IP，依次尝试 `X-Real-IP` 和直连地址。

- 控制中心按进程限制注册挑战、注册、密码登录和 OIDC 请求。每个来源 IP 最多积累 60 次请求额度，每 250 毫秒恢复 1 次。全局最多积累 256 次，每 10 毫秒恢复 1 次。密码登录还按组织和账号限制为 8 次，每 10 秒恢复 1 次，最多并行校验 8 个密码。超限返回 HTTP 429，拒绝的请求不会延长等待时间。
- 每张设备证书的 `Sync` 连接额度上限为 6 次，每 2 秒恢复 1 次。新连接替代仍在线的旧会话时记录 `device.concurrent_login` 审计事件并输出告警。超限返回 gRPC `RESOURCE_EXHAUSTED`，保留当前会话。
- OIDC 组映射改变后，中心在同一事务内更新成员组、停用旧注册凭据并记录受影响的执行端。成员登录不需要读取这些执行端的管理权限。组策略的 `force_exit` 只能引用本组织的出口资源，删除或改变资源类型前须先解除引用。
- 平台操作员可用 `DELETE /api/v1/tenants/{t}` 和请求体 `{"name":"组织全名"}` 永久删除组织。暂停仍占用名额。删除事务清理账号、设备、凭据、网络和策略，保留历史审计、删除事件及创建请求标识。重新使用名称将分配新的组织 ID。旧的创建请求不能恢复组织。操作员的委托支持会话无权执行删除。

- 组管理员或临时支持人员代发注册凭据或处理审批时，目标须为其权限范围内的普通成员。目标至少属于一个组，全部所属组都在授权范围内。员工自助入网仍按组织准入规则执行。临时支持会话的读取按授权和路径记录首次使用，写操作逐次记录。审计列表以末行 `id` 作为下一页的 `before` 游标。
- 设备合规状态、协议设置等影响权限的操作与策略变更共用投递记录。加入网络和迁移地址保留成员信息响应正文，并与返回 204 的受跟踪操作一样，通过 `x-operation-id` 响应头提供查询标识。逐设备、逐网络显示待确认、已执行、离线或失败，以及最近确认的序号。若旧授权可能继续有效，`lease_not_after` 表示旧许可的保守最晚截止，实际断流仍须单独观测。
- 控制流先发送 `Welcome`，再按网络探测时间并请求完整签名视图。当前实现发送完整快照。重连期间保留未过期的安装状态，新会话完成同步前暂停相应业务。执行失败后仍探测并重新投递，其他网络独立工作。
- 设备离开网络后，中心通过 `Welcome.withdrawals` 发送待清理网络的编号、序号和操作 ID。客户端卸载旧视图并更新执行状态后，才逐项发送 `Applied`。离线设备在重连时补领清理请求。中心核对会话、设备绑定、恢复代次、网络、序号和操作 ID，旧客户端未确认的清理保留为待执行。
- 策略预览和保存会拒绝新引入的地址或别名冲突。若定时规则或成员变更激活了已有冲突，中心撤下冲突授权及配套的执行端和中继许可，继续下发其他服务。管理员可直接修改或删除冲突规则。
- 控制中心使用域名时，客户端按 gRPC 地址和 CA 保存最近通过 TLS 验证的对端地址。出口保护阻断系统解析时，控制连接可直连该地址，仍按原域名校验证书。若中心更换 IP 且旧地址已不可达，客户端需要恢复域名解析才能发现新地址。

### 独立 DNS 网关

本地解析器对有权访问但仅有 IPv4 地址的名称，收到 AAAA 查询时返回 `NOERROR` 和空答案。对没有权限的名称仍返回 `NXDOMAIN`。最匹配的授权域内所有解析器都不可用时返回 `SERVFAIL`，不会转发给上级域或公共解析器。若本地端口被占用或缺少绑定权限，状态中的 `dns_available` 为 `false`，组网和独立网关转发继续运行。

DNS 资源的 `dns_subnets` 可引用同一网络内的子网资源 ID。同一上游关联的原始地址段不能重叠。留空时只匹配同一执行设备发布的子网。独立 DNS 网关只需能通过站点路由访问上游，无需开启 IP 转发。

中心按每个来源实际生效的子网授权生成地址映射和各自的截止时间。解析网关只能改写授权范围内的应答，不会因此获得转发权限。客户端按当前有效的 DNS 和子网授权筛选结果。映射变化和子网撤权都要求相关解析网关重新确认。

### 每跳隧道

管理员在设备的 `PUT …/devices/{id}/posture` 请求中提交 `tags`、`compliant` 和可选的 `transports`。新设备默认允许 `["udp","tcp","wss"]`。省略该字段保留原值，空集合关闭全部数据隧道，未知值拒绝。控制流独立于此设置。中心将协议集合写入签名视图中的本机和相邻设备。涉及此字段的部署需同步升级中心与 Agent。

Agent 在相邻两端的交集中按 UDP、TCP、WSS 顺序尝试。较小设备 ID 先发起连接。若只能从另一侧连通，另一端也可对已授权的对端发起 TCP 或 WSS。每跳分别选择协议，强制中继路径不能改为直连。多个相邻节点共用同一 UDP 地址和端口时，暂停这些节点的 UDP 路径，仍可使用获准的 TCP 和 WSS。默认自动选址在控制域名仅解析到 IPv6 时使用 IPv6 监听和探测。

未配置 `--endpoint` 或 `--advertise` 的 Agent 在 `Resume.capabilities` 声明 `udp-discovery-v1`。存在允许 UDP 的相邻节点时，中心经双向 TLS 每 12 秒下发一次 32 字节的 `udp_challenge`。Agent 从隧道 UDP 套接字将原值发往中心的 gRPC 同号 UDP 端口，默认为 28444。中心只接受 3 秒内来自同一控制连接源 IP 的一次响应，不向 UDP 来源回包。

中心只在内存中保留观测地址，UDP 映射 36 秒未刷新即过期。签名快照的 `observed_endpoints` 只含同一组织、当前设备绑定且有共同传输协议的相邻节点。只有双方都允许 UDP 才会下发观测端口。强制中继时两端只获得各自相邻中继的地址。同一公网 IP 下优先使用原地址。

TCP 和 WSS 仍连接登记的监听端口。两端允许流式连接时，监听方可以接受来自控制流所见 IP 的连接，随后仍须通过设备身份验证。这样，即使 UDP 从启动时就被封锁，NAT 后的设备也能主动连接获准的公网中继。若 NAT 对不同目的地址分配不同公网端口，UDP 打洞可能失败，应配置可达的中继或流式监听器。

TCP 和 WSS 共用注册端口的 TCP 监听器。首次 `Welcome.tunnel_certificate` 携带用注册公钥签发、仅供服务端认证的证书。WSS 用组织部署的 CA 和预期的 `<device_id>.meshtern.invalid` 校验证书，连接到视图中的地址，无需公共 DNS 解析。三种传输均通过 Noise 校验设备绑定和租户。逐跳认证不替代中继业务的端到端身份与授权检查。协议变化、重连和路径切换都不能延长租约。

## 标识与作用域

| 字段 | 语义 | 生命周期 |
|---|---|---|
| `tenant_id` | 组织边界 | 组织删除后不复用 |
| `network_id` | 租户内逻辑网络 | 移动设备切网不改变网络身份 |
| `principal_id` | 账号或工作负载主体 | 与可更改的名称、邮箱分离 |
| `device_id` | 获批设备身份 | 正常轮换密钥时保持 |
| `binding_ver` | 控制公钥与数据公钥的绑定代次 | 换绑后递增 |
| `membership_id` | 设备加入网络形成的关系 | 退出再加入生成新关系 |
| `resource_id` | 设备、发布的主机或其他业务资源 | 与可迁移地址分离 |
| `service_id` | 资源上的服务定义 | 对应实际方向、协议及端口或类型 |
| `publication_id` | 站点真实前缀到访问前缀的发布 | 多个网关可以承担同一发布 |
| `grant_id` | 面向具体授权关系的凭据标识 | 到期、替换或撤销后不复活 |
| `operation_id` | 一次管理操作 | 关联投递、确认、审计及重试 |

持久化标识采用不可复用的独立 ID。示例用短文本方便对照。IP 地址按地址族和规范化二进制值比较，前缀另外保存长度。不要用地址字符串排序判断交叠。

绝对时间统一为 UTC。JSON 使用带时区的 RFC 3339 文本，协议示例用 Unix 毫秒。工作日规则单独保留策略时区和下一个生效边界。持续时间明确单位。

## 存储设计

单机 SQLite，集群 PostgreSQL。下表列出核心关系和约束，省略显示名、创建人等通用字段。除部署全局对象外，主键、外键与唯一索引均包含 `tenant_id`，表内以 `T` 简写。

### 部署、账号与权限

| 表 | 主键或唯一键 | 关键内容 |
|---|---|---|
| `deployments` | deployment_id | 发行类型、可用额度、已用租户数、恢复代次 |
| `license_versions` | deployment_id + serial | 已验证的许可范围、有效期、宽限和导入记录 |
| `tenants` | tenant_id | deployment_id、状态、当前策略修订和登录配置版本 |
| `principals` | T + principal_id | 用户或服务、状态、有效期、身份代次 |
| `idp_links` | T + issuer + subject | 指向本租户的主体，保留来源标识 |
| `local_credentials` | T + credential_id | 主体、类型、凭据引用、状态和最近轮换时间 |
| `groups` | T + group_id | 主体组、设备组、资源组或服务组 |
| `group_members` | T + group_id + member_id | 成员类型和来源，实施时按类型建受外键约束的关系 |
| `role_bindings` | T + role_binding_id | 操作者、角色、委派网络或组、有效期 |
| `support_grants` | T + support_id | 代维用户、批准人、操作范围、开始和截止 |
| `client_policies` | T + policy_id | 适用组、入口、操作限制、自动审批与出口回退条件 |

平台账号与租户业务身份分别解析。平台代维须关联有效的 `support_id`。应急账号不因名字相同与外部账号合并。

外部登录使用签发方和主体组合，参考 [OIDC 主体标识](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)。把多个组织共用的身份源接入时还要确认具体组织归属和被信任的组映射。

### 注册与密钥

| 表 | 主键或唯一键 | 关键内容 |
|---|---|---|
| `enrollment_keys` | T + key_id | 校验材料、网络、用途、上限、已用次数、截止与撤销时间 |
| `enrollments` | T + enrollment_id | 注册意图、请求标识、主体、两公钥指纹、审批与结果 |
| `devices` | T + device_id | 归属主体、状态、当前绑定代次、设备属性版本 |
| `device_bindings` | T + device_id + binding_ver | 控制证书序列、两把公钥、持有证明结果、停用时间 |
| `device_sessions` | T + device_id + session_epoch | 绑定代次、会话所有者和有效期，同租户同设备只允许一个当前会话 |
| `user_sessions` | T + session_id | 主体、登录强度、设备、身份源及会话失效时间 |

设备私钥留在本机。数据库只保存校验和签发所需的公有材料、受保护的引用或不可直接用于登录的验证值。注册码只在签发时展示完整内容。

### 网络、地址与发布

| 表 | 唯一性与关联 | 关键内容 |
|---|---|---|
| `networks` | T + network_id | 隔离域、名称、内部 DNS 区域 |
| `memberships` | T + membership_id | network_id、device_id、成员状态，同网络同设备只允许一个活动成员 |
| `address_pools` | T + network_id + pool_id | 地址族、前缀、用途、组与保留范围 |
| `address_claims` | T + network_id + family + address | 当前归属、预留、冷却截止、最晚授权到期 |
| `address_history` | T + change_id | 原设备、新设备、审批、时间、迁移结果 |
| `sites` | T + site_id | 地理站点标识和管理范围 |
| `publications` | T + publication_id | 源站点、真实前缀、访问前缀、所属网络、选择模式 |
| `gateway_members` | T + publication_id + device_id | 获准网关、顺序、状态与权限代次 |
| `resources` | T + resource_id | 直接设备或站点发布、目标网络、主机选择与安全等级 |
| `services` | T + service_id | 资源、方向、协议、端口区间或 ICMP 类型、等级覆盖 |
| `dns_records` | T + network_id + record_id | 规范化名称、记录类型、目标资源、上限 TTL |
| `path_policies` | T + path_id | 获准的中继、跳数、出口集合、强制目标及断线动作 |

地址与映射前缀共享冲突检查范围。相同真实前缀允许位于不同站点。呈现在同一客户端视图中的目标必须唯一，包含跨网络授权的目的与本地保留前缀。

一条数据库唯一键无法排除 `/24` 与其内部 `/25` 交叠。写入时在网络范围内串行检查前缀区间，跨网络发布按固定网络顺序取得写权限，随后重算受影响视图。

### 规则、签发与执行

| 表 | 主要键 | 关键内容 |
|---|---|---|
| `rules` | T + rule_id | 版本、主体表达式、来源、资源、服务、条件、有效期 |
| `rule_targets` | T + rule_id + target_id | 规则与受限资源或组的引用 |
| `policy_revisions` | T + policy_rev | 生效变更、操作者、提交时间、受影响范围 |
| `grant_sets` | T + scope_id + generation | 源绑定、目标服务、允许来源集合、状态与截止 |
| `grants` | T + grant_id | 授权集合与代次、受众、签发时间、最晚有效时间 |
| `view_cursors` | T + recipient_id + network_id | 恢复代次、会话代次、已发布与已应用的视图序号、该网络最近有效确认 |
| `operations` | T + operation_id | 请求指纹、受理时间、目标版本、汇总进度 |
| `operation_targets` | T + operation_id + executor_id + network_id | 所需变更、覆盖它的投递代次与视图序号、执行结果、未确认原因与截止 |
| `outbox` | T + event_id | 本事务需投递的变更、受众范围和处理游标 |
| `audit_events` | T + audit_id | 事件、主体、范围、追踪标识、时间和脱敏差异 |
| `usage_batches` | T + meter_id + batch_id | 计量点、稳定批次标识、统计日与内容摘要，重连后沿用原标识 |
| `usage_daily` | T + day + dimension_id | 日汇总字节、连接次数、计量位置和完整性 |

策略表达式使用有类型的引用。目标是设备时校验其网络成员关系，目标是子网资源时校验发布归属。把可观察的 TCP 会话、UDP 映射和单调时钟计时器留在执行端，不逐包写控制数据库。

### 约束示例

以下 SQLite 示例只展示“设备属于正确租户”及“同一网络地址只保留一个占位”两个约束。使用复合外键，防止 ID 恰好一致时跨租户引用。

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE devices (
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, device_id)
);

CREATE TABLE networks (
    tenant_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, network_id)
);

CREATE TABLE memberships (
    tenant_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    membership_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, membership_id),
    UNIQUE (tenant_id, network_id, membership_id),
    FOREIGN KEY (tenant_id, device_id)
        REFERENCES devices (tenant_id, device_id),
    FOREIGN KEY (tenant_id, network_id)
        REFERENCES networks (tenant_id, network_id)
);

CREATE TABLE address_claims (
    tenant_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    family INTEGER NOT NULL CHECK (family IN (4, 6)),
    address BLOB NOT NULL,
    membership_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'assigned', 'cooling')),
    PRIMARY KEY (tenant_id, network_id, family, address),
    CHECK (state <> 'assigned' OR membership_id IS NOT NULL),
    FOREIGN KEY (tenant_id, network_id)
        REFERENCES networks (tenant_id, network_id),
    FOREIGN KEY (tenant_id, network_id, membership_id)
        REFERENCES memberships (tenant_id, network_id, membership_id)
);
```

每个 SQLite 连接在事务前启用[外键约束](https://www.sqlite.org/foreignkeys.html)。生产迁移还要覆盖租户根、成员活动唯一性、地址编码和冷却时间。PostgreSQL 对应使用二进制地址字段与相同的关系约束。

### 必须原子完成的写入

| 操作 | 同一事务内完成 | 并发冲突结果 |
|---|---|---|
| 建租户 | 检查部署额度、占用名额、建立租户与首个管理员、记录审计 | 第四个社区租户失败且无残余 |
| 设备获批 | 固定请求、检查资格和配额、消耗注册码、建立设备及绑定、登记签发工作 | 相同请求拿原结果，其他请求超额失败 |
| 分配地址 | 检查池与冷却、占位、关联成员、记录版本 | 同一地址只能被一个成员占用 |
| 变更策略 | 比较预期版本、更新规则和签发边界、登记操作目标、待发事件与审计 | 后提交者重新预览 |
| 撤销设备 | 递增身份代次或标记吊销、终止会话资格、冻结相关续签、登记投递 | 旧会话不能再发布授权 |
| 迁移地址 | 校验旧占位已释放、确认新审批、切换归属并保留历史 | 旧身份不获得新设备权限 |
| 汇总用量 | 对指定计量点登记批次，首次登记时累加对应统计日的字节数和连接次数 | 同批同内容只确认一次，内容冲突不入账并报告异常 |

批次标识至少保留到对应统计日关闭接收且汇总过期。已关闭的统计日拒绝迟到批次，不能因去重记录清理而重新累加历史流量。

证书签发和网络发送不在数据库事务内执行。签发任务使用确定的请求标识，在落库时核对授权版本并登记可能持有许可的执行端，持久化成功后才能交给设备。版本已变化时丢弃过时结果。

撤权与签发结果在同一授权范围内串行提交。先完成的签发即使尚未送达，也纳入撤权清单。先完成的撤权阻止旧版本签发提交。投递端不再发送已作废的待发项，已在途的旧消息不能覆盖执行端的新代次。

SQLite 以显式写事务保护竞争资源。PostgreSQL 以受影响的租户、配额、网络或授权范围为锁定单位。重试只对有幂等语义的操作开放。

## 管理接口

管理 API 示例前缀为 `/api/v1`。浏览器提交操作时携带当前认证会话，服务端查出实际组织、角色和委派范围。列表、导出和单条查询遵循同一范围过滤。

| 方法和路径 | 目的 | 结果 |
|---|---|---|
| `POST /tenants` | 创建组织 | 201 或额度冲突 |
| `DELETE /tenants/{t}` | 平台操作员按全名确认永久删除并释放名额 | 204 |
| `POST /tenants/{t}/enrollment-keys` | 创建有范围的预授权 | 201，仅此次返回秘密 |
| `POST /tenants/{t}/enrollments/{e}/approve` | 批准指定注册意图 | 202，返回设备标识 `device_id` 和注册请求标识 `request` |
| `POST /tenants/{t}/policy/preview` | 预览修改后授权差异 | 200，返回基准版本和影响摘要 |
| `POST /tenants/{t}/policy/changes` | 提交已预览的变更 | 202，返回受理记录 |
| `POST /tenants/{t}/devices/{d}/revoke` | 紧急吊销设备 | 202，返回受影响执行端数 |
| `GET /tenants/{t}/operations/{op}` | 查询真实执行进度 | 200，含未完成范围 |
| `GET /tenants/{t}/access/explain` | 查询某主体为何可访问服务 | 200，仅返回可见原因 |

### 仅撤销 SSH 的请求与结果

管理员预览后，以 `If-Match` 提交预览版本，并提供 `Idempotency-Key`。示例为逻辑测试数据，管理接口中的版本字符串与下文 Protobuf 整数表示相同修订。

```json
{
  "base_policy_rev": "41",
  "changes": [
    {
      "action": "remove_rule",
      "rule_id": "bj-ssh-employees"
    }
  ]
}
```

同一请求被中心接受后返回 HTTP 202。

```json
{
  "operation_id": "op-bj-42",
  "policy_rev": "42",
  "accepted_at": "2026-12-26T09:30:00.000Z",
  "state": "pending",
  "required_executors": 2,
  "applied_executors": 0
}
```

本例有两个仍持有效授权的北京网关，HTTPS 由单独规则授予。执行完成前查询可能返回以下结果。

```json
{
  "operation_id": "op-bj-42",
  "state": "partial",
  "targets": [
    {"device_id": "bj-gw-a", "state": "applied", "view_seq": "17"},
    {"device_id": "bj-gw-b", "state": "offline", "lease_not_after": "2026-12-26T09:30:07Z"}
  ]
}
```

备网关的租约过期可以显示“已到期，未确认”，不能伪造执行确认。示例中备网关按失联场景处理，不能用主网关的成功覆盖它。

### 管理错误

错误体包含 `code`、可展示原因和 `request_id`，字段级错误只包含允许展示的对象。禁止向无权限调用者返回内部拓扑或堆栈。

| HTTP | 业务码示例 | 调用方动作 |
|---|---|---|
| 400 | `INVALID_PREFIX` | 修正地址或映射长度 |
| 401 | `SESSION_EXPIRED` | 重新登录 |
| 403 | `OPERATION_LOCKED` | 展示受管限制，不能从 CLI 绕开 |
| 404 | `RESOURCE_NOT_VISIBLE` | 对不存在和无权发现的资源给出一致结果 |
| 409 | `TENANT_LIMIT`、`ADDRESS_CONFLICT` | 显示配额或冲突范围 |
| 409 | `IDEMPOTENCY_MISMATCH` | 同一幂等键不得绑定不同请求内容 |
| 409 | `STALE_PREVIEW` | 获取新版本并重新预览 |
| 409 | `RESOURCE_IN_USE` | 先解除策略、强制出口或 DNS 引用 |
| 400 | `INVALID_FORCED_EXIT` | 选择当前组织中已有的出口资源 |
| 429 | `RATE_LIMITED` | 暂停请求，稍后再试 |
| 503 | `AUTHORITY_UNAVAILABLE` | 不报告写入成功，凭幂等键核对已知结果 |

幂等键在调用主体、租户或部署、操作种类范围内唯一。重放已完成请求只返回原结果的允许部分。一次性秘密不因幂等重试而再次展示。

## 设备控制流

### 建立身份

| 时点 | 双方行为 | 未满足条件时 |
|---|---|---|
| 引导 | Agent 验证中心服务身份，提交登录或注册资格 | 不签发正式控制证书 |
| 注册 | 中心给出一次性上下文，绑定两公钥、主体、组织和请求 | 等待审批或结束意图 |
| 证明 | 关联控制证书请求的持有证明和本次已认证数据握手 | 不允许同一证明移植到另一次注册 |
| 激活 | 中心保存新绑定，Agent 用签发证书建立 mTLS | 不发送普通节点信息 |
| 加载 | 协商版本和能力，获取本设备视图和时间基准 | 只允许恢复与诊断 |
| 业务 | 端到端握手证明对端与批准公钥相符 | 不激活业务路径 |

正常轮换复核原控制会话、旧数据密钥和新密钥的持有证明，递增绑定代次。控制面密钥轮换也要核对既有身份和新钥。失钥恢复通过独立审批，旧绑定、会话与相关投递都失效。

### 五个不能互换的版本

| 名称 | 范围 | 用途 |
|---|---|---|
| `recovery_epoch` | 控制部署 | 阻断旧库恢复后旧凭据、旧消息重新生效 |
| `binding_ver` | 设备 | 绑定两套密钥与本次设备身份 |
| `session_epoch` | 设备控制连接 | 排除已被替代的控制连接 |
| `policy_rev` | 租户 | 标记管理操作生效顺序，便于追溯 |
| `view_seq` | 接收设备和网络 | 判断该接收方的增量是否连续 |

不同设备的 `view_seq` 不需要相等。只影响财务组的变更不应导致研发设备误判丢包。单个授权集合另有 `generation`，防止已撤销的旧凭据在同一设备视图下复活。

### 同一设备加入多个网络

同一租户内，一台设备只建立一条双向 `Sync` 流，共用一个 `session_epoch`。每帧通过 `Scope.network_id` 选择该设备获准的一个网络。加入或退出网络不替换设备会话。退出时撤回该网络的视图和路径，不能用旧成员关系恢复。

- 建连或重连后，Agent 在同一条流上为每个网络分别发送 `Resume`。中心按网络回放增量或补发完整视图。
- `Probe`、`Confirmation`、`ViewUpdate` 和 `Applied` 只作用于帧指定的网络。探测随机值、授权截止、视图游标与失联判定按网络隔离。
- 单网缺失更新、确认超时或需要重同步时，其他网络独立运行。整条流关闭则所有网络同时判失联，各自执行租约规则。重连后新会话代次使旧流的所有帧失效。

### 可编译的控制流片段

示例只覆盖同步、执行确认和心跳。注册、打洞及签发正文按后文契约另行定义。所有有安全含义的标识都需要在外部消息入口解码为有效领域对象。Protobuf 的默认值不自动产生授权。

```protobuf
syntax = "proto3";
package meshtern.control.v1;

service Control {
  rpc Sync(stream AgentFrame) returns (stream CenterFrame);
}

message Scope {
  string tenant_id = 1;
  string network_id = 2;
  string device_id = 3;
  uint64 binding_ver = 4;
  uint64 recovery_epoch = 5;
  uint64 session_epoch = 6;
}

message AgentFrame {
  Scope scope = 1;
  oneof event {
    Resume resume = 2;
    Applied applied = 3;
    Probe probe = 4;
  }
}

message CenterFrame {
  Scope scope = 1;
  oneof event {
    ViewUpdate update = 2;
    Confirmation confirmation = 3;
  }
}

message Resume {
  uint64 last_applied_seq = 1;
  repeated string capabilities = 2;
  bool require_snapshot = 3;
}

message ViewUpdate {
  uint64 base_seq = 1;
  uint64 view_seq = 2;
  uint64 policy_rev = 3;
  bool full_snapshot = 4;
  repeated string operation_ids = 5;
  bytes signed_view = 6;
}

message Applied {
  uint64 view_seq = 1;
  string operation_id = 2;
  enum Result {
    RESULT_UNSPECIFIED = 0;
    APPLIED = 1;
    RESYNC_REQUIRED = 2;
    FAILED = 3;
  }
  Result result = 3;
  string reason_code = 4;
}

message Probe {
  bytes nonce = 1;
  uint64 last_applied_seq = 2;
}

message Confirmation {
  bytes nonce = 1;
  uint64 required_seq = 2;
  int64 server_time_ms = 3;
}
```

首个业务帧之前，服务通过认证握手分配当前会话上下文。客户端不能自行指定更高代次。消息外层 `Scope` 要与会话及受保护正文一致。

协议演进按 [Proto3 字段规则](https://protobuf.dev/programming-guides/proto3/)保留已删除字段编号和名字。未知审计展示字段可忽略。缺少执行新安全语义所需的能力时停止对应业务，返回明确的升级原因。

### 视图与凭据

`signed_view` 携带对确定载荷字节的签名封装。设计采用标准签名容器和成熟实现，具体库在 P0 固定。跨语言不能假设[序列化后的 Protobuf 天然规范化](https://protobuf.dev/programming-guides/serialization-not-canonical/)。

接收方验证签发者、用途、原始载荷字节和受众后解析一次。外层字段仅便于路由，不得覆盖已验证的内部值。

| 受保护字段集合 | 内容 |
|---|---|
| 身份 | 签发方、用途、签发密钥标识、租户、恢复代次 |
| 受众 | 接收设备、绑定代次、网络及本次会话上下文 |
| 顺序 | 基准序号、目标序号、策略修订、完整的 `operation_ids` 列表、全量标识 |
| 变更 | 新增或替换的成员、授权集合、删除项、路由、DNS 和路径 |
| 时效 | 签发时刻、有效起点、最晚截止和所引用的授权期限 |

每张业务凭据还要包含如下语义。

- 唯一授权 ID、集合代次、组织、源和目标网络。
- 主体、来源设备标识、来源绑定版本及实际数据公钥指纹。
- 目标资源、最终执行设备及其绑定、站点发布或出口范围。
- 服务、方向、协议、端口或 ICMP 类型，必要的目标前缀。
- 允许路径、等级、起始时间、最晚截止和策略修订。
- 对中继另签仅适用相邻跳、下一跳和跳数的转发许可。

同一资源可由多个网关执行时，每个获准执行端收到对应的许可。来源携带的凭据必须落在目标本地仍有效的集合内。离线时单凭来源提供的“更新”不能延长授权。

### 协商消息

| 消息 | 必要字段 | 作用 |
|---|---|---|
| `ConnectIntent` | 请求 ID、资源、服务、网络 | 在中心查出获准的对端与路径 |
| `CandidateOffer` | 协商 ID、来源绑定、受众、候选、截止 | 只向本次协商的对端转交 |
| `CandidateAnswer` | 协商 ID、响应绑定、候选和结果 | 核对双端身份及事务仍有效 |
| `PathReady` | 路径 ID、实际握手对端、绑定和结果 | 更新路径观测，不扩大服务集合 |
| `PathCancel` | 协商 ID、取消原因、关联版本 | 释放候选和任务，拒绝晚到结果 |

中心只转交允许的协商结构。禁止中继时不建立依赖中继的首次协商。对端不接收其他租户或不相关用户的候选地址。

### 接收顺序

| 输入 | 本地状态变更 | 返回 |
|---|---|---|
| 已验证的首份完整视图 | 建立基准，安装后开放获准业务 | `APPLIED` |
| 重复的已应用视图 | 保持原截止时间，核对操作关联 | 返回原执行结果 |
| 过时代次或序号 | 不改变当前权限 | 拒绝旧会话或报告当前游标 |
| 基准等于当前且增量连续 | 应用变更，按顺序发布 | 完成后 `APPLIED` |
| 基准不符、同序号内容冲突 | 暂停无法证明有效的范围，隔离有问题的更新 | `RESYNC_REQUIRED` |
| 完整视图修复缺口 | 校验代次和新鲜度，替换当前网络视图并清理失效状态 | 按签名列表逐项确认 |
| 只部分安装成功 | 保持已撤权限关闭，禁止未完成的扩权 | `FAILED` 和原因 |

中心把此次视图实际覆盖的待确认操作写入 `signed_view`，外层 `operation_ids` 必须与签名列表一致。投递前按执行端和网络记录每项操作对应的恢复代次、绑定、会话代次和视图序号。仅列入该视图能完成的动作，后续重新授权时仍需清理已撤销代次的旧流。

全部安装和清理完成后，执行端为列表中的每项操作发送一条 `Applied`，共用该视图序号并分别填写 `operation_id`。无关联操作时只确认游标，省略操作标识。更新失败或需重同步时返回整份视图的失败结果，不确认其中任何操作。

中心只接受匹配本次投递记录的确认。重复确认不重复计数，缺失项保持待确认并可随新快照重发。高序号、心跳和恢复游标均不能代替单项确认。补报只证明当前执行结果，不能倒推历史断流时间。

## 时限与撤权

### 本地时间模型

设备发出带一次性随机值的探测，记录包含休眠时间的本地经过时间 `m0`。控制中心确认当前会话、权威状态和应安装的视图后，回复该随机值与中心时间 `S`。首次同步先建立有效时间基准。

对绝对截止 `E`，保守地把本次时间样本转换为本地期限。所有持续时间统一为毫秒。

```text
剩余预算 = max(0, E - S - 时钟不确定度)
本地最晚截止 = m0 + 剩余预算
实际截止 = min(授权截止, 身份截止, 时间规则边界, 适用的失联截止)
```

`m0` 位于本轮发送之前，网络传播不会被加回寿命。已经超时、重放或来自其他会话的确认无效。同一授权的后续时间校准只能缩短本地期限。延长需要新签发的有效续期及新版本，心跳本身不能续租。

- 普通资源按最近有效签发最长 5 分钟执行，敏感资源按 30 秒执行，均为可配置默认值。
- 极高敏感资源在首轮试验中每次签发最长 10 秒，按签发时刻计算硬截止。中心在到期前重新核定并签发新授权。即使心跳正常，只要没有新授权，到期也必须停止。
- 每个网络每 1 秒探测一次。取已获有效确认的探测中最大的本地发出时刻 `m0`，满 3 秒仍未更新即判失联。若流明确关闭，取关闭时刻与上述时刻中的较早者。迟到的旧确认不得改变基准。
- 极高敏感失联截止为判定时刻加管理员指定宽限，默认 0 秒，首轮试验允许 0 至 2 秒。实际截止仍取所有适用期限的最早值。10 秒硬期限及 2 秒宽限上限均为试验参数。
- 控制节点从权威存储失去确认时不再产生有效保活。若采用批量验证或短缓存，须把陈旧上界计入 3 秒预算。
- 若确认中的 `required_seq` 高于本地且无法立即同步，暂停差异范围。范围未知时暂停该网络，直到安装新鲜视图。

当前 [Agent 计时实现](../crates/meshtern/src/domain/lease.rs)在 Windows 使用 `GetTickCount64`，在 Linux 使用 [CLOCK_BOOTTIME](https://man7.org/linux/man-pages/man3/clock_gettime.3.html)。在同一份视图内，中心探测和本机时钟前跳分别估计时间，取较大的估计值，避免重复扣减同一次校时。后续回拨不能增加剩余时间。真实休眠和唤醒仍需逐平台验证。

无法证明剩余预算时暂停受保护流量并重新同步。系统时钟回拨不得导致租约增加。恢复旧数据库时隔离旧签发者，更新 `recovery_epoch` 并重新核查身份。离线旧节点在原期限结束前仍可能有效，不提前复用其地址或路径。

### 执行屏障

撤销以来源身份、绑定、目标、服务和方向为业务范围。执行端的流键还包含网络、授权代次和连接或映射标识。多个允许来源同时存在时先求剩余有效集合。

当一条规则删除或到期时，已有 TCP 连接可以沿用同时覆盖该服务的其他有效授权。网络、对端设备、成员关系、设备绑定和资源必须保持一致。全部授权失效后，即使重新添加同名规则也需要新建连接。

1. 在受理时记录 `t0`、执行端清单和在线状态。事务内补齐并发签发的执行端，停止旧资格续签并创建投递工作。
2. 资源端安装新授权边界，阻止新建失效服务。已有转发任务不能继续使用旧判定。
3. 关停失效流、撤回等待中的协商、清理回包与代理状态。对排队工作核对实际代次。
4. 保留其他规则仍允许的业务，以及同一隧道上未被撤销的服务。
5. 记录本端完成时刻并回送 `APPLIED`。中心记录收到确认的时间 `t_ack` 和执行结果。
6. 测试环境独立观测最后成功交付、连续拒绝及重连结果，按[路线图](roadmap.md)计算延迟上界。

控制台的“已执行”表示相关执行端完成本地屏障并确认。实际断流是否达标由验收流量证明。已断开、执行失败及租约到期未确认均分别计数。

### 回放向量

| 初始条件 | 后续事件 | 必须满足 |
|---|---|---|
| 当前视图 16，SSH 和 HTTPS 可用 | 应用 17 撤销 SSH，再收到 16 | 17 保持生效，HTTPS 继续 |
| 当前视图 16 | 收到以 17 为基准的 18 | 不应用不连续增量，要求完整视图 |
| 同一流上甲网视图 16、乙网视图 4 | 甲网停止确认，乙网确认视图 5 | 甲网按期判失联，乙网继续运行，会话代次不变 |
| 完整视图 19 覆盖两次撤权 | 只收到第一项确认两次 | 第一项只结算一次，第二项待确认，补报后才完成 |
| 两条规则均允许 HTTPS | 删除其中一条 | 仍可访问，解释结果只显示剩余来源 |
| 绑定代次 4 | 切换到 5 后提交旧凭据 | 不接受代次 4，虚拟地址保持 |
| 30 秒租约已用 22 秒 | 断控、切网、重放最后一次续期 | 剩余不超过 8 秒 |
| 极高敏感资源持续在线 | 存储不可达但旧控制进程仍能响应 TCP | 超出有效心跳预算即停止 |
| 设备休眠超过期限 | 唤醒后第一笔请求 | 先重建可信基准，无自动沿用旧许可 |
| 站点网关双机 | 备用机未收到更新且已过期 | 不允许来源端单独恢复访问 |
| 数据库恢复到旧版本 | 旧控制会话重连 | 要求新恢复代次及当前身份重新确认 |

## 兼容与数据清理

- 管理 API、控制流、策略语义和引擎适配接口独立标版本。升级前公开兼容矩阵。
- 数据迁移先新增可共存结构，完成回填与行为验证后再移除旧结构。不可逆迁移前保留可恢复备份。
- 消息明细可以压缩，撤销代次及失效边界的保存必须覆盖全部可能仍有效的旧凭据。审计清理不得重置授权状态。
- 审计默认 90 天，按日汇总默认 30 天，逐流明细默认关闭。禁止记录登录秘密、完整令牌、私钥或业务载荷。
- 缺少本地快照、时间基准或可验证会话时，允许恢复通道，暂停相关业务。离线商业许可证的有效期不能代替安全租约。
