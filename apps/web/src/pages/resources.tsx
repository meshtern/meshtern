import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useState } from "react";
import { Globe2, Laptop, Plus, Router, Server, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { BatchActions, ListTable } from "@/components/shared/list-table";
import type { Resource } from "@/lib/api";
import {
  Action, ActionForm, Checks, list, Modal, OrderedDevices, useBoard, useText, value, type Text,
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
  const satelliteOptions = data.satellites
    .filter(node => node.capabilities[kind === "exit" ? "exit" : "gateway"])
    .map(node => ({ ...node, badge: t("satellites") }));
  const routerOptions = data.devices.filter(device => !device.satellite && device.subnet_router)
    .map(device => ({ ...device, badge: t("device") }));
  const executorsForKind = gateway ? [...satelliteOptions, ...routerOptions] : satelliteOptions;
  const candidates = (kind === "device" ? data.devices : executorsForKind).filter(device =>
    device.status === "active" && (kind === "device" || device.os === "linux") &&
    device.memberships.some(member => member.network === network));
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
      <Label>{t("resourceName")}<Input name="name" defaultValue={item?.name} required /></Label>
      <div className="split">
        <Label>{t("network")}
          <Select name="network" value={network} options={data.networks}
            onValueChange={id => { setNetwork(id); setExecutors([]); }} />
        </Label>
        <Label>{t("type")}
          <Select name="kind" value={kind} options={Object.entries(kinds(t)).map(([id, name]) => ({ id, name }))}
            onValueChange={id => { setKind(id as Resource["kind"]); setExecutors([]); }} />
        </Label>
      </div>
      {kind === "device" ? <Label>{t("targetDevice")}
        <Select key={network} required name="device" defaultValue={network === item?.network ? item.executors[0] : ""}
          placeholder={t("chooseADevice")} options={candidates} />
      </Label> : <OrderedDevices members={candidates} selected={executors} select={setExecutors}
        title={kind === "exit" ? t("addAnExit") : t("addAGateway")}
        placeholder={gateway ? t("selectLinuxGateway") : t("selectLinuxSatellite")} />}
      {gateway && <>
        <small>{t("gatewayOrderHint")}</small>
        <Label>{kind === "dns" ? t("resolverAddress") : t("lanPrefix")}
          <Input required name="backend" defaultValue={item?.backend ?? ""} placeholder={kind === "dns" ? "192.168.1.53/32" : "192.168.1.0/24"} />
        </Label>
        {kind === "subnet" && <Label>{t("gatewaySelection")}
          <Select name="mode" defaultValue={item?.balance ?? "client_target"} options={[
            { id: "client_target", name: t("clientAndDestination") }, { id: "primary", name: t("activeStandby") },
            { id: "connection", name: t("perConnection") },
          ]} />
        </Label>}
      </>}
      <Label>{kind === "exit" ? t("destinationPrefix") : t("mappedPrefix")}
        <Input name="mapped" key={kind} defaultValue={kind === item?.kind ? item.mapped ?? "" : ""}
          required={kind === "exit"} placeholder={kind === "exit" ? "0.0.0.0/0"
            : kind === "device" ? t("deviceAddressByDefault") : t("automaticIfLeftBlank")} />
      </Label>
      {kind !== "exit" && <Label>{kind === "dns" ? t("splitDnsZones") : t("aliases")}
        <Input name="names" key={kind} required={kind === "dns"} defaultValue={kind === item?.kind ? item.names.join(", ") : ""} placeholder={kind === "dns" ? "corp.example" : "nas.bj.mesh"} />
      </Label>}
      {kind === "dns" && <Label>{t("priorityLowestFirst")}
        <Input type="number" name="priority" min="0" max="65535" defaultValue={item?.dns_priority ?? 0} />
      </Label>}
      {kind === "dns" && subnets.length > 0 && <>
        <Checks name="dns_subnets" title={t("subnetsForDnsAnswers")}
          selected={item?.dns_subnets} options={subnets.map(r => ({ id: r.id, name: `${r.name} · ${r.mapped}` }))} />
        <small>{t("dnsSubnetHint")}</small>
      </>}
      {kind === "subnet" && <Label>{t("lanAddressForAliases")}
        <Input name="alias_host" defaultValue={item?.alias_host ?? ""} placeholder="192.168.1.10" />
      </Label>}
      {kind === "exit" && <Label className="check">
        <Checkbox name="mandatory" defaultChecked={item?.mandatory} />
        {t("requireThisExit")}
      </Label>}
    </ActionForm>
  </Modal>;
}

export function Resources() {
  const t = useText();
  const { data, show, preview, can } = useBoard();
  const [editor, edit] = useState<Resource | "new">();
  const writable = can("resources:write") && !!data.networks.length;
  const networks = new Map(data.networks.map(net => [net.id, net.name]));
  const devices = new Map([...data.devices, ...data.satellites].map(node => [node.id, node.name]));
  const types = kinds(t);
  return <>
    <div className="page-title">
      <h1>{t("resources")}</h1><Badge>{data.resources.length}</Badge>
      {(writable || (!data.networks.length && can("networks:write", true) && can("networks:read"))) && <Button className="ml-auto" onClick={() => data.networks.length ? edit("new") : show("networks")}>
        <Plus />{data.networks.length ? t("newResource") : t("createANetwork")}</Button>}
    </div>
    <ListTable items={data.resources} empty={t("noMatchingResources")} searchLabel={t("findAResourceAddressOrName")}
      batch={can("resources:write") && can("resources:admin") && can("resources:deploy") && {
        label: item => item.name,
        toolbar: (rows, clear) => <BatchActions entity="resources" rows={rows} clear={clear} actions={["delete"]} />,
      }}
      search={item => [item.name, ...item.names, item.mapped, item.backend, ...item.executors.map(id => devices.get(id))].join(" ")}
      headers={[t("resourceName"), t("type"), t("mappedPrefix"), t("network"), t("executors"), t("actions")]}
      filters={[
        { label: t("type"), all: t("allTypes"), options: Object.entries(types).map(([id, name]) => ({ id, name })),
          matches: (item, kind) => item.kind === kind },
        { label: t("network"), all: t("allNetworks"), options: data.networks,
          matches: (item, network) => item.network === network },
      ]}>
      {(item, checkbox, checked) => {
        const Icon = { device: Laptop, subnet: Router, exit: Globe2, dns: Server }[item.kind];
        return <tr key={item.id} className={checked ? "bg-brand-soft" : ""}>
          {checkbox}
          <td><div className="flex items-center gap-2">
            <Icon className="text-muted-foreground" />
            <div><strong>{item.name}</strong><small>{item.names.join(", ")}</small></div>
          </div></td>
          <td>{types[item.kind]}</td>
          <td><code>{item.mapped || "—"}</code>{item.backend && <small>→ {item.backend}</small>}</td>
          <td>{networks.get(item.network) ?? item.network}</td>
          <td>{item.executors.map(id => devices.get(id) ?? id).join(", ")}</td>
          <td><div className="flex items-center gap-1">
            {writable && <Button variant="outline" size="sm" onClick={() => edit(item)}>{t("write")}</Button>}
            {can("resources:admin") && <Action variant="ghost" size="icon" aria-label={t("deletePrefix") + item.name}
              run={() => preview([{ action: "remove_resource", resource_id: item.id }], t("previewDeletion"))}>
              <Trash2 />
            </Action>}
          </div></td>
        </tr>;
      }}
    </ListTable>
    {editor && <ResourceEditor item={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
