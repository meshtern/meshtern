import { useState } from "react";
import { Globe2, Laptop, Plus, Router, Server, Trash2 } from "lucide-react";
import type { Resource } from "@/lib/api";
import {
  Action, ActionForm, Checks, Empty, list, Modal, OrderedDevices, Query, useBoard, useText, value, type Text,
} from "@/components/shared/ui";

function kinds(t: Text) {
  return {
    device: t("device"), subnet: t("subnetGateway"),
    dns: t("dnsUpstream"), exit: t("internetExit"),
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
  const candidates = (kind === "device" ? data.devices : data.satellites.filter(node => node.capabilities[tag])).filter(device => device.status === "active" &&
    device.memberships.some(member => member.network === network) &&
    (kind === "device" || (device.os === "linux")));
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
    await preview([{ action: "put_resource", resource }], t("previewResourceChanges"));
    close();
  }
  return <Modal title={item ? t("editResource") : t("newResource")} close={close}>
    <ActionForm run={save} cancel={close} label={t("previewImpact")}>
      <label>{t("resourceName")}<input name="name" defaultValue={item?.name} required /></label>
      <div className="split">
        <label>{t("network")}
          <select value={network} onChange={event => { setNetwork(event.target.value); setExecutors([]); }}>
            {data.networks.map(net => <option key={net.id} value={net.id}>{net.name}</option>)}
          </select>
        </label>
        <label>{t("type")}
          <select value={kind} onChange={event => { setKind(event.target.value as Resource["kind"]); setExecutors([]); }}>
            {Object.entries(kinds(t)).map(([key, name]) => <option value={key} key={key}>{name}</option>)}
          </select>
        </label>
      </div>
      {kind === "device" ? <label>{t("targetDevice")}
        <select required name="device" defaultValue={item?.executors[0] ?? ""}>
          <option value="" disabled>{t("chooseADevice")}</option>
          {candidates.map(device => <option key={device.id} value={device.id}>{device.name}</option>)}
        </select>
      </label> : <OrderedDevices members={candidates} selected={executors} select={setExecutors}
        title={kind === "exit" ? t("addAnExit") : t("addAGateway")}
        placeholder={t("selectLinuxSatellite")} />}
      {gateway && <>
        <small>{t("gatewayOrderHint")}</small>
        <label>{kind === "dns" ? t("resolverAddress") : t("lanPrefix")}
          <input required name="backend" defaultValue={item?.backend ?? ""} placeholder={kind === "dns" ? "192.168.1.53/32" : "192.168.1.0/24"} />
        </label>
        {kind === "subnet" && <label>{t("gatewaySelection")}
          <select name="mode" defaultValue={item?.balance ?? "client_target"}>
            <option value="client_target">{t("clientAndDestination")}</option>
            <option value="primary">{t("activeStandby")}</option>
            <option value="connection">{t("perConnection")}</option>
          </select>
        </label>}
      </>}
      <label>{kind === "exit" ? t("destinationPrefix") : t("mappedPrefix")}
        <input name="mapped" key={kind} defaultValue={kind === item?.kind ? item.mapped ?? "" : ""}
          required={kind === "exit"} placeholder={kind === "exit" ? "0.0.0.0/0"
            : kind === "device" ? t("deviceAddressByDefault") : t("automaticIfLeftBlank")} />
      </label>
      {kind !== "exit" && <label>{kind === "dns" ? t("splitDnsZones") : t("aliases")}
        <input name="names" key={kind} required={kind === "dns"} defaultValue={kind === item?.kind ? item.names.join(", ") : ""} placeholder={kind === "dns" ? "corp.example" : "nas.bj.mesh"} />
      </label>}
      {kind === "dns" && <label>{t("priorityLowestFirst")}
        <input type="number" name="priority" min="0" max="65535" defaultValue={item?.dns_priority ?? 0} />
      </label>}
      {kind === "dns" && subnets.length > 0 && <>
        <Checks name="dns_subnets" title={t("subnetsForDnsAnswers")}
          selected={item?.dns_subnets} options={subnets.map(r => ({ id: r.id, name: `${r.name} · ${r.mapped}` }))} />
        <small>{t("dnsSubnetHint")}</small>
      </>}
      {kind === "subnet" && <label>{t("lanAddressForAliases")}
        <input name="alias_host" defaultValue={item?.alias_host ?? ""} placeholder="192.168.1.10" />
      </label>}
      {kind === "exit" && <label className="check">
        <input type="checkbox" name="mandatory" defaultChecked={item?.mandatory} />
        {t("requireThisExit")}
      </label>}
    </ActionForm>
  </Modal>;
}

export function Resources() {
  const t = useText();
  const { data, show, preview, can } = useBoard();
  const [query, search] = useState("");
  const [editor, edit] = useState<Resource | "new">();
  const writable = can("resources:write") && !!data.networks.length;
  const records = data.resources.filter(item => [item.name, ...item.names, item.mapped, item.backend]
    .join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <div className="page-title">
      <h1>{t("resources")}</h1>
      {(writable || (!data.networks.length && can("networks:write", true) && can("networks:read"))) && <button className="primary push" onClick={() => data.networks.length ? edit("new") : show("networks")}>
        <Plus />{data.networks.length ? t("newResource") : t("createANetwork")}</button>}
    </div>
    <Query value={query} change={search} label={t("findAResourceAddressOrName")} />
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
          {writable && <button onClick={() => edit(item)}>{t("write")}</button>}
          {can("resources:admin") && <Action className="icon" aria-label={t("deletePrefix") + item.name} run={() =>
              preview([{ action: "remove_resource", resource_id: item.id }], t("previewDeletion"))}>
              <Trash2 />
            </Action>}
        </article>;
      })}
      {!records.length && <Empty title={t("noMatchingResources")} />}
    </div>
    {editor && <ResourceEditor item={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
