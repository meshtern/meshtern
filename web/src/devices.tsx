import { useState } from "react";
import { Check, Laptop, Network as NetworkIcon, Plus, X } from "lucide-react";
import type { Device, Network, Progress } from "./api";
import { Action, ActionForm, dateTime, Empty, list, Modal, Query, useBoard, useText, value } from "./ui";
import { CopyValue } from "./auth";

function DevicePanel({ device, close }: { device: Device; close: () => void }) {
  const { data, request, track, refresh } = useBoard();
  const t = useText();
  const [action, choose] = useState("");
  const [nonce] = useState(() => crypto.randomUUID());
  const [result, setResult] = useState<{ allowed: boolean; sources: Record<string, number | null> }>();
  const admin = data.actor.role === "admin";
  const active = device.status === "active";
  const available = data.networks.filter(net => !device.memberships.some(item => item.network === net.id));
  const commands: Record<string, string> = {
    disabled: t("停用设备", "Disable device"), active: t("启用设备", "Enable device"),
    revoked: t("吊销身份", "Revoke identity"), deleted: t("删除设备", "Delete device"),
  };
  const account = (id: string | null) => data.accounts.find(user => user.id === id)?.login ?? id ?? "—";
  async function update(route: string, body: unknown, method: "PUT" | "DELETE" = "PUT") {
    const result = await request<Progress>(route, { method, body });
    if (result.required_executors) {
      close();
      track(result);
      return;
    }
    await refresh();
    choose("");
  }
  return <Modal title={device.name} close={close} wide>
    <CopyValue text={device.id} />
    <dl className="properties">
      <dt>{t("账号", "Account")}</dt><dd>{account(device.owner)}</dd>
      <dt>{t("系统", "OS")}</dt><dd>{device.os}</dd>
      <dt>{t("客户端", "Client")}</dt><dd>{device.version}</dd>
      <dt>{t("密钥版本", "Key version")}</dt><dd>{device.binding}</dd>
      <dt>{t("最近在线", "Last seen")}</dt><dd>{dateTime(device.last_seen)}</dd>
      <dt>{t("审批来源", "Approved by")}</dt>
      <dd>{device.approver === "auto" ? t("自动准入", "Automatic") : account(device.approver)}</dd>
    </dl>
    <div className="records">
      {device.memberships.map(item => <article key={item.id}>
        <strong className="grow">{data.networks.find(net => net.id === item.network)?.name}</strong>
        <code>{item.address}</code>
        {admin && <button className="link delete" onClick={() => choose(item.network)}>
          {t("移出网络", "Remove from network")}
        </button>}
      </article>)}
    </div>
    {active && admin && <>
      {!!available.length && <details>
        <summary>{t("加入其他网络", "Join another network")}</summary>
        <ActionForm label={t("加入", "Join")} run={form =>
          update(`/networks/${value(form, "network")}/members/${device.id}`, { address: value(form, "address") || null })}>
          <label>{t("网络", "Network")}<select name="network">
            {available.map(net => <option key={net.id} value={net.id}>{net.name}</option>)}
          </select></label>
          <label>{t("虚拟地址", "Virtual address")}
            <input name="address" placeholder={t("自动分配", "Automatic assignment")} /></label>
        </ActionForm>
      </details>}
      <details>
        <summary>{t("隧道协议、标签与合规状态", "Tunnel protocols, tags and compliance")}</summary>
        <ActionForm label={t("更新设备", "Update device")} run={form => update(`/devices/${device.id}/posture`,
          { tags: list(form, "tags"), compliant: form.has("compliant"), transports: form.getAll("transport") })}>
          <fieldset>
            <legend>{t("允许的隧道协议", "Allowed tunnel protocols")}</legend>
            <div className="row">
              {(["udp", "tcp", "wss"] as const).map(protocol => <label key={protocol} className="check">
                <input type="checkbox" name="transport" value={protocol} defaultChecked={device.transports.includes(protocol)} />
                {protocol.toUpperCase()}
              </label>)}
            </div>
            <small>{t("全部取消后，该设备将无法建立数据隧道。", "Clear all to block data tunnels on this device.")}</small>
          </fieldset>
          <label>{t("设备标签", "Device tags")}<input name="tags" defaultValue={device.tags.join(", ")} placeholder="gateway, relay, exit" /></label>
          <label className="check"><input type="checkbox" name="compliant" defaultChecked={!!device.compliant} />
            {t("合规设备", "Compliant device")}</label>
        </ActionForm>
      </details>
    </>}
    {!!device.memberships.length && data.resources.length > 0 && <details>
      <summary>{t("核对访问权限", "Check access")}</summary>
      <ActionForm label={t("查询", "Check")} run={async form => {
        setResult(undefined);
        const query = new URLSearchParams({ device: device.id, network: value(form, "network"),
          resource: value(form, "resource"), protocol: value(form, "protocol"), port: value(form, "port") });
        setResult(await request<NonNullable<typeof result>>(`/access/explain?${query}`));
      }}>
        <div className="split" onChange={() => setResult(undefined)}>
          <label>{t("来源网络", "Source network")}<select name="network">
            {device.memberships.map(member => <option key={member.id} value={member.network}>
              {data.networks.find(net => net.id === member.network)?.name}
            </option>)}
          </select></label>
          <label>{t("目标资源", "Destination")}<select name="resource">
            {data.resources.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select></label>
          <label>{t("协议", "Protocol")}<select name="protocol">
            {["tcp", "udp", "icmp", "icmpv6"].map(protocol => <option key={protocol} value={protocol}>{protocol.toUpperCase()}</option>)}
          </select></label>
          <label>{t("端口或类型", "Port or type")}<input type="number" name="port" min={0} max={65535} defaultValue={443} required /></label>
        </div>
      </ActionForm>
      {result && <div role="status">
        {result.allowed ? t("已授权", "Allowed") : t("未授权", "Denied")}
        {Object.entries(result.sources).map(([rule, expires]) => <div key={rule}>
          {rule} · {expires === null ? t("无到期时间", "No expiry") : t("到期时间", "Expires") + " " + dateTime(expires)}
        </div>)}
      </div>}
    </details>}
    {admin && <div className="row">
      {device.status !== "revoked" && <>
        <button onClick={() => choose(active ? "disabled" : "active")}>{active ? commands.disabled : commands.active}</button>
        <button className="delete" onClick={() => choose("revoked")}>{commands.revoked}</button>
      </>}
      <button className="delete" onClick={() => choose("deleted")}>{commands.deleted}</button>
    </div>}
    {action && <Modal title={commands[action] ?? t("移出网络", "Remove from network")} close={() => choose("")}>
      <ActionForm label={t("确认", "Confirm")} danger={action !== "active"} cancel={() => choose("")} run={async () => {
        if (action === "revoked") {
          track(await request<Progress>(`/devices/${device.id}/revoke`, { method: "POST", key: nonce }));
          close();
          return;
        }
        if (!commands[action]) return update(`/networks/${action}/members/${device.id}`, undefined, "DELETE");
        await update(`/devices/${device.id}/status`, { status: action });
        close();
      }}>
        <p>{device.name} · {commands[action] ?? data.networks.find(net => net.id === action)?.name}</p>
        {["revoked", "deleted"].includes(action) &&
          <p>{t("旧凭据将永久失效，重新接入需要注册设备。", "This permanently invalidates the old identity. Re-enrollment is required.")}</p>}
      </ActionForm>
    </Modal>}
  </Modal>;
}

export function Devices() {
  const { data, request, refresh, show } = useBoard();
  const t = useText();
  const [query, search] = useState("");
  const [selected, select] = useState("");
  const current = data.devices.find(device => device.id === selected);
  const found = data.devices.filter(device =>
    [device.name, device.os, device.id, ...device.tags, ...device.memberships.map(member => member.address),
      data.accounts.find(user => user.id === device.owner)?.login].join(" ").toLowerCase().includes(query.toLowerCase().trim()));
  const status = (device: Device) => {
    if (device.status === "revoked") return t("已吊销", "Revoked");
    if (device.status === "disabled") return t("已停用", "Disabled");
    return device.online ? t("在线", "Online") : t("离线", "Offline");
  };
  return <>
    <div className="page-title">
      <h1>{t("设备", "Devices")}</h1>
      {data.actor.role !== "auditor" && <button className="primary push" onClick={() => show("admission")}>
        <Plus />{t("设备入网", "Enroll devices")}</button>}
    </div>
    {data.pending.length > 0 && <>
      <h2>{t("待审批", "Pending requests")}</h2>
      <div className="records">
        {data.pending.map(item => <article key={item.id}>
          <div className="grow"><strong>{item.name}</strong><small>{item.os} · {item.kind}</small>
            <small>SHA-256 · {item.fingerprint}</small></div>
          <span className="grow">{data.accounts.find(user => user.id === item.owner)?.login}</span>
          <span className="grow">{item.networks.map(id => data.networks.find(net => net.id === id)?.name).join(", ")}</span>
          {data.actor.role !== "auditor" && (data.actor.role === "admin" || item.owner !== data.actor.id) &&
            <Action run={async () => {
              await request(`/enrollments/${encodeURIComponent(item.id)}/approve`, { method: "POST" });
              await refresh();
            }}><Check />{t("通过", "Approve")}</Action>}
          {data.actor.role === "admin" && <Action run={async () => {
            await request(`/enrollments/${encodeURIComponent(item.id)}`, { method: "DELETE" });
            await refresh();
          }}><X />{t("拒绝", "Reject")}</Action>}
        </article>)}
      </div>
    </>}
    <Query value={query} change={search} label={t("查找设备、成员或地址", "Find a device, member or address")} />
    <div className="records">
      {found.map(device => <article key={device.id}>
        <Laptop /><div className="grow"><strong>{device.name}</strong><small>{device.os} · {device.version}</small></div>
        <div className="grow">{data.accounts.find(user => user.id === device.owner)?.login}
          <small>{device.tags.join(", ")}</small></div>
        <div className="grow">{device.memberships.map(member => <div key={member.id}>{member.address}</div>)}</div>
        <span className={device.online && device.status === "active" ? "success" : "muted"}>{status(device)}</span>
        <button onClick={() => select(device.id)}>{t("详情", "Details")}</button>
      </article>)}
      {!found.length && <Empty title={t("暂无匹配的设备", "No matching devices")} />}
    </div>
    {current && <DevicePanel key={current.id} device={current} close={() => select("")} />}
  </>;
}

function NetworkPanel({ network, close }: { network?: Network; close: () => void }) {
  const { data, refresh, request, track } = useBoard();
  const t = useText();
  const [previous, changePool] = useState("");
  const old = network?.pools.find(pool => pool.cidr === previous);
  const admin = data.actor.role === "admin";
  async function save(form: FormData) {
    const pool = { cidr: value(form, "cidr"), group: old?.group ?? value(form, "group"), expand: previous || null };
    if (network) await request(`/networks/${network.id}/pools`, { body: pool });
    if (!network) await request("/networks", { body: { name: value(form, "name"), pool } });
    await refresh();
    close();
  }
  return <Modal title={network?.name ?? t("新建网络", "New network")} close={close}>
    {network && <>
      <CopyValue text={network.id} />
      <div className="records">
        {network.pools.map(pool => <article key={pool.cidr}>
          <code className="grow">{pool.cidr}</code><span>{pool.group || t("默认", "Default")}</span>
          {admin && <button onClick={() => changePool(pool.cidr)}>{t("扩容", "Expand")}</button>}
        </article>)}
      </div>
    </>}
    {admin && <ActionForm run={save} cancel={close} key={previous}
      label={!network ? t("创建网络", "Create network") : previous ? t("扩容", "Expand") : t("添加地址池", "Add pool")}>
      {!network && <label>{t("网络名称", "Network name")}<input required name="name" /></label>}
      <label>{previous ? t("新网段应包含 ", "New prefix must contain ") + previous : t("IPv4 地址池", "IPv4 pool")}
        <input name="cidr" required placeholder="100.78.0.0/24" /></label>
      {!previous && <label>{t("分配给", "Allocate to")}
        <select name="group"><option value="">{t("默认", "Default")}</option>
          {data.groups.map(group => <option key={group.name}>{group.name}</option>)}
        </select>
      </label>}
      {previous && <button type="button" className="link" onClick={() => changePool("")}>
        {t("改为新增地址池", "Add a separate pool")}</button>}
    </ActionForm>}
    {admin && network && <details>
      <summary>{t("批准地址迁移", "Approve address transfer")}</summary>
      <ActionForm run={async form => {
        const result = await request<Progress>(`/networks/${network.id}/migrate`, {
          body: { address: value(form, "address"), previous: value(form, "old"), replacement: value(form, "new") },
        });
        close();
        if (result.required_executors) return track(result);
        await refresh();
      }} label={t("迁移地址", "Transfer address")}>
        <label>{t("原设备 ID", "Previous device ID")}<input name="old" required /></label>
        <label>{t("保留的地址", "Reserved address")}<input name="address" required /></label>
        <label>{t("替换设备", "Replacement device")}<select name="new" required>
          {data.devices.filter(device => device.status === "active").map(device =>
            <option key={device.id} value={device.id}>{device.name}</option>)}
        </select></label>
        <small>{t("仅在原设备已删除或吊销且地址冷却结束后可迁移。", "Only available after deletion or revocation and the address cooldown.")}</small>
      </ActionForm>
    </details>}
  </Modal>;
}

export function Networks() {
  const { data } = useBoard();
  const t = useText();
  const [selected, select] = useState("");
  return <>
    <div className="page-title">
      <h1>{t("网络", "Networks")}</h1>
      {data.actor.role === "admin" && <button className="primary push" onClick={() => select("new")}>
        <Plus />{t("新建网络", "New network")}</button>}
    </div>
    <div className="records">
      {data.networks.map(net => <article key={net.id}>
        <NetworkIcon /><strong className="grow">{net.name}</strong>
        <div className="grow">{net.pools.map(pool => <div key={pool.cidr}>{pool.cidr} {pool.group}</div>)}</div>
        <div className="grow">{data.devices.filter(d => d.memberships.some(m => m.network === net.id)).length}
          {t(" 台设备", " devices")}</div>
        <button onClick={() => select(net.id)}>{t("地址池", "Address pools")}</button>
      </article>)}
      {!data.networks.length && <Empty title={t("暂无网络", "No networks")} />}
    </div>
    {selected && <NetworkPanel network={data.networks.find(item => item.id === selected)} close={() => select("")} />}
  </>;
}
