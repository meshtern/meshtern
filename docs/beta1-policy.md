# MeshTern beta.1 策略契约

管理接口沿用 `/api/v1/tenants/{tenant}` 前缀。网络内的设备无需额外发布即可成为目标。只有显式规则授予访问权。

## 管理数据

- `PUT /devices/{d}` 接受 `{"name":"家里路由器"}`。显示名去掉首尾空白后为 1–120 个字符，不能含控制字符。返回 `id`、`name` 与原主机名 `hostname`。传入原主机名即可清除自定义名。身份、入网审批、地址与 DNS 均保留。目标规则中显式配置的名称继续优先。
- `GET /inventory` 的设备与边缘节点记录会返回 `can_rename`。修改活动设备需具备 `devices:write` 并覆盖设备所属的全部网络及分组。边缘节点另需 `satellites:write`。服务端在写入时重新判断权限，实际变更记录为 `device.renamed`。

- `POST /networks` 在原有请求上增加可选 `initial_policy`。省略或 `"deny"` 创建零规则网络。`"self"` 或 `"mesh"` 需要全局网络写入、策略写入和策略发布权限，在同一事务内创建一条普通、可编辑、可撤销的显式规则，保留网络及规则审计。全端口模板覆盖 TCP/UDP 1–65535 与 ICMP/ICMPv6 0–255。
- `PUT /devices/{d}/posture` 的 `tags` 是全量列表。仅全局 `devices:admin` 可改身份标签，仍需原有设备和边缘节点权限。身份标签格式为 `tag:<slug>`，slug 使用小写 ASCII 字母、数字和连字符，首尾为字母或数字，长度 1–63。保留已有能力标志 `relay/p2p/gateway/exit`，仅改身份标签时保留其它标志。入网请求和设备自报状态无授标权限。
- 任一身份标签使设备独立于原成员的启用状态、分组和到期时间，保留设备自身状态检查。保留登记人用于追溯，不继承其个人权限，移除最后一个身份标签时恢复个人约束。边缘节点属于基础设施，不能进入本人设备集合。
- `GET /inventory` 返回 `rules` 和仅含子网、出口、DNS 的 `resources`。逻辑服务沿用原 `put_resource/remove_resource`、权限及网络约束。禁止新增设备壳。底层 `satellites` 路由和能力标志不改名。

## 规则与下发

将 `Rule.resource` 替换为以下 `target` 之一。增加 `bidirectional`，默认 `false`。原 `id/network/subjects/services`、时间、租约、路径、主机限制和禁用字段保持原义。

| target | 匹配条件 |
| --- | --- |
| `{"kind":"self"}` | 来源和目标都是同一账号、同网、非标签的个人设备 |
| `{"kind":"mesh"}` | 同网成员 |
| `{"kind":"tag","tag":"tag:nas"}` | 同网拥有指定身份标签的设备 |
| `{"kind":"device","device_id":"D","network":"N"}` | 指定网络中的唯一设备，允许显式跨网。可选 `name`、`names`、`mapped` 保留历史显示名、别名及单地址映射 |
| `{"kind":"device","device_id":"D","network":"N","router_access":"virtual_and_lan"}` | 同网指定来源设备访问 OpenWrt 本机。仅虚拟地址时使用 `virtual`。每条规则最多 64 个 TCP/UDP 单端口（1–65535）或 IPv4 Ping（ICMP 8），使用关键租约、零宽限。LAN 地址另需同一来源、目标与服务的有效子网授权。详见[本机防火墙](../apps/openwrt/README.md#services-on-the-router) |
| `{"kind":"subnet","id":"S"}`、`{"kind":"exit","id":"E"}`、`{"kind":"dns","id":"R"}` | 同租户且类型相符的逻辑服务 |

来源由 `network` 和 `subjects` 限定。禁止自身回环。双向仅适用前四类设备目标，对匹配的每对成员编译同端口反向许可，去重并按实际方向处理路径，不能放宽主体或目标范围。受限管理员不能通过动态集合、反向授权或起始模板扩大委派范围。仅向获授权双方和必要中继发放签名视图，沿用原撤权屏障和三级租约。

- 可视化和 JSON 编辑共用 `{"rules":[...]}` 所表示的规则集。按 ID 计算本次增删改，整批 `POST /policy/preview`，展示 gained/lost/retained、执行端数量和冲突。确认后原批次 `POST /policy/changes`，携带预览版本 `If-Match` 和幂等键。变更内容或版本变化后重新预览。审计记录操作者、来源 IP、完整前后差异。
- `GET /access/explain` 沿用 `device,network,resource,protocol,port` 查询。对设备，`resource` 是具体的 `device:<目标网络 ID>:<设备 ID>`，对逻辑服务为服务 ID。预览与签名授权中的 `resource` 使用同一标识，逻辑服务 ID 不可占用设备前缀。按当前编译结果返回 `allowed,sources,rev`，不暴露越权节点。
- SQLite v9 在打开时按租户将旧规则转为上述结构，保留跨网关系、代次、地址映射与别名，删除设备壳。迁移和版本更新共用事务。迁移不修改设备身份、成员地址、签发记录或历史审计。

## 客户端

本地状态与 Android 共用 `services[]`。签名视图的 `Outbound` 和状态增加 `same_owner: boolean` 和 `relay_name: string | null`。仅同账号个人设备为真，仅实际使用中继时状态携带首跳显示名。旧视图缺省为 false 和 null。控制流继续使用原签名载荷，无需改 proto。

客户端将 device 按 same_owner 分为我的设备、其他设备，subnet 单列子网路由，exit 和 dns 沿用专有控件。路径按已有 direct_kind、transport 和实际中继显示，不猜测缺失的所有者或链路。
