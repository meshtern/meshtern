import { useState } from "react";
import { Globe2, Laptop, Plus, Router, Server, Trash2 } from "lucide-react";
import type { Resource } from "./api";
import {
  Action, ActionForm, Checks, Empty, list, Modal, OrderedDevices, Query, useBoard, useText, value, type Text,
} from "./ui";

function kinds(t: Text) {
  return {
    device: t("设备", "Device"), subnet: t("子网网关", "Subnet gateway"),
    dns: t("DNS 上游", "DNS upstream"), exit: t("互联网出口", "Internet exit"),
  };
}

function ResourceEditor({ item, close }: { item?: Resource; close: () => void }) {
  const { data, preview } = useBoard();
  const t = useText();
  const [id] = useState(() => item?.id ?? crypto.randomUUID());
  const [network, setNetwork] = useState(item?.network ?? data.networks[0].id);
  const [kind, setKind] = useState(item?.kind ?? "device");
  const [executors, setExecutors] = useState(item?.executors ?? []);
  const subnets = data.resources.filter(r => r.kind === "subnet" && r.network === network && r.id !== id);
  const gateway = kind === "subnet" || kind === "dns";
  const tag = kind === "exit" ? "exit" : "gateway";
  const candidates = data.devices.filter(device => device.status === "active" &&
    device.memberships.some(member => member.network === network) &&
    (kind === "device" || (device.os === "linux" && device.tags.includes(tag))));
  async function save(form: FormData) {
    const resource: Resource = {
      id, kind, network,
      name: value(form, "name"),
      executors: kind === "device" ? [value(form, "device")] : executors,
      mapped: value(form, "mapped") || null, backend: value(form, "backend") || null,
      names: list(form, "names").map(name => name.toLowerCase()),
      alias_host: value(form, "alias_host") || null,
      dns_priority: Number(form.get("priority")),
      dns_subnets: form.getAll("dns_subnets").map(String),
      balance: kind === "subnet" ? value(form, "mode") as Resource["balance"] : "primary",
      mandatory: form.has("mandatory"),
    };
    await preview([{ action: "put_resource", resource }], t("预览资源变更", "Preview resource changes"));
    close();
  }
  return <Modal title={item ? t("编辑资源", "Edit resource") : t("新建资源", "New resource")} close={close}>
    <ActionForm run={save} cancel={close} label={t("预览影响", "Preview impact")}>
      <label>{t("资源名称", "Resource name")}<input name="name" defaultValue={item?.name} required /></label>
      <div className="split">
        <label>{t("网络", "Network")}
          <select value={network} onChange={event => { setNetwork(event.target.value); setExecutors([]); }}>
            {data.networks.map(net => <option key={net.id} value={net.id}>{net.name}</option>)}
          </select>
        </label>
        <label>{t("类型", "Type")}
          <select value={kind} onChange={event => { setKind(event.target.value as Resource["kind"]); setExecutors([]); }}>
            {Object.entries(kinds(t)).map(([key, name]) => <option value={key} key={key}>{name}</option>)}
          </select>
        </label>
      </div>
      {kind === "device" ? <label>{t("目标设备", "Device")}
        <select required name="device" defaultValue={item?.executors[0] ?? ""}>
          <option value="" disabled>{t("选择设备", "Choose a device")}</option>
          {candidates.map(device => <option key={device.id} value={device.id}>{device.name}</option>)}
        </select>
      </label> : <OrderedDevices members={candidates} selected={executors} select={setExecutors}
        title={kind === "exit" ? t("添加出口设备", "Add an exit") : t("添加网关", "Add a gateway")}
        placeholder={t(`选择带有 ${tag} 标签的 Linux 设备`, `Choose a Linux device tagged ${tag}`)} />}
      {gateway && <>
        <small>{t("网关解密隧道流量后转发给目标，列表顺序决定主备优先级。", "Gateways decrypt traffic for the destination. Their order sets failover priority.")}</small>
        <label>{kind === "dns" ? t("解析器地址", "Resolver address") : t("实际网段", "LAN prefix")}
          <input required name="backend" defaultValue={item?.backend ?? ""} placeholder={kind === "dns" ? "192.168.1.53/32" : "192.168.1.0/24"} />
        </label>
        {kind === "subnet" && <label>{t("网关选择", "Gateway selection")}
          <select name="mode" defaultValue={item?.balance ?? "client_target"}>
            <option value="client_target">{t("按客户端与目标", "Client and destination")}</option>
            <option value="primary">{t("主备", "Active / standby")}</option>
            <option value="connection">{t("按连接", "Per connection")}</option>
          </select>
        </label>}
      </>}
      <label>{kind === "exit" ? t("目标网段", "Destination prefix") : t("映射网段", "Mapped prefix")}
        <input name="mapped" key={kind} defaultValue={kind === item?.kind ? item.mapped ?? "" : ""}
          required={kind === "exit"} placeholder={kind === "exit" ? "0.0.0.0/0"
            : kind === "device" ? t("默认使用虚拟地址", "Device address by default") : t("留空自动分配", "Automatic if left blank")} />
      </label>
      {kind !== "exit" && <label>{kind === "dns" ? t("分流域", "Split DNS zones") : t("内部名称", "Aliases")}
        <input name="names" key={kind} required={kind === "dns"} defaultValue={kind === item?.kind ? item.names.join(", ") : ""} placeholder={kind === "dns" ? "corp.example" : "nas.bj.mesh"} />
      </label>}
      {kind === "dns" && <label>{t("优先级（小值优先）", "Priority (lowest first)")}
        <input type="number" name="priority" min="0" max="65535" defaultValue={item?.dns_priority ?? 0} />
      </label>}
      {kind === "dns" && subnets.length > 0 && <>
        <Checks name="dns_subnets" title={t("解析结果对应的子网", "Subnets for DNS answers")}
          selected={item?.dns_subnets} options={subnets.map(r => ({ id: r.id, name: `${r.name} · ${r.mapped}` }))} />
        <small>{t("独立 DNS 网关需选择对应子网。留空只解析同一网关发布的子网。",
          "Select the subnets served by a separate DNS gateway. Leave blank for subnets on this gateway only.")}</small>
      </>}
      {kind === "subnet" && <label>{t("别名对应的内网地址", "LAN address for aliases")}
        <input name="alias_host" defaultValue={item?.alias_host ?? ""} placeholder="192.168.1.10" />
      </label>}
      {kind === "exit" && <label className="check">
        <input type="checkbox" name="mandatory" defaultChecked={item?.mandatory} />
        {t("强制经过此出口", "Require this exit")}
      </label>}
    </ActionForm>
  </Modal>;
}

export function Resources() {
  const t = useText();
  const { data, show, preview } = useBoard();
  const [query, search] = useState("");
  const [editor, edit] = useState<Resource | "new">();
  const admin = data.actor.role === "admin";
  const records = data.resources.filter(item => [item.name, ...item.names, item.mapped, item.backend]
    .join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <div className="page-title">
      <h1>{t("资源", "Resources")}</h1>
      {admin && <button className="primary push" onClick={() => data.networks.length ? edit("new") : show("networks")}>
        <Plus />{data.networks.length ? t("新建资源", "New resource") : t("创建网络", "Create a network")}</button>}
    </div>
    <Query value={query} change={search} label={t("查找资源、地址或域名", "Find a resource, address or name")} />
    <div className="records">
      {records.map(item => {
        const Icon = { device: Laptop, subnet: Router, exit: Globe2, dns: Server }[item.kind];
        return <article key={item.id}>
          <Icon />
          <div className="grow"><strong>{item.name}</strong><small>{item.names.join(", ")}</small></div>
          <div className="grow">{kinds(t)[item.kind]}<small>{item.mapped}{item.backend && " → " + item.backend}</small></div>
          <div className="grow">{data.networks.find(net => net.id === item.network)?.name}
            <small>{item.executors.map(id => data.devices.find(device => device.id === id)?.name ?? id).join(", ")}</small>
          </div>
          {admin && <>
            <button onClick={() => edit(item)}>{t("编辑", "Edit")}</button>
            <Action className="icon" aria-label={t("删除 ", "Delete ") + item.name} run={() =>
              preview([{ action: "remove_resource", resource_id: item.id }], t("预览删除影响", "Preview deletion"))}>
              <Trash2 />
            </Action>
          </>}
        </article>;
      })}
      {!records.length && <Empty title={t("暂无匹配的资源", "No matching resources")} />}
    </div>
    {editor && <ResourceEditor item={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
