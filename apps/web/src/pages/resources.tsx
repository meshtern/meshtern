import * as layout from "@/components/shared/layout";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DropdownMenu } from "@/components/ui/dropdown";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useState } from "react";
import { ChevronDown, Globe2, Plus, Router, Server, Trash2 } from "lucide-react";
import { BatchActions, ListTable } from "@/components/shared/list-table";
import type { Device, Inventory, Resource, Satellite } from "@/lib/api";
import {
  Action, ActionForm, Checks, list, Modal, OrderedDevices, useBoard, useText, value,
} from "@/components/shared/ui";

function canExecute(node: Device | Satellite, kind: Resource["kind"]) {
  if ("capabilities" in node) {
    return node.os === "linux" && node.capabilities[kind === "exit" ? "exit" : "gateway"];
  }
  return kind !== "exit" && !node.satellite && node.subnet_router && (node.os === "windows" || node.os === "linux");
}

function ServiceEditor({ item, kind, node, close }: {
  item?: Resource; kind: Resource["kind"]; node?: Device | Satellite; close: () => void;
}) {
  const { data, preview } = useBoard();
  const t = useText();
  const [id] = useState(() => item?.id ?? crypto.randomUUID());
  const networks = node && !item ? data.networks.filter(net => node.memberships.some(m => m.network === net.id)) : data.networks;
  const [network, setNetwork] = useState(item?.network ?? networks[0].id);
  const [executors, setExecutors] = useState(item?.executors ?? (node ? [node.id] : []));
  const subnets = data.resources.filter(r => r.kind === "subnet" && r.network === network && r.id !== id);
  const gateway = kind === "subnet" || kind === "dns";
  const candidates = [
    ...data.satellites.filter(node => canExecute(node, kind)).map(node => ({ ...node, badge: t("satellites") })),
    ...data.devices.filter(node => canExecute(node, kind)).map(node => ({ ...node, badge: t("device") })),
  ].filter(node => node.status === "active" && node.memberships.some(member => member.network === network));
  async function save(form: FormData) {
    const resource: Resource = {
      id, kind, network,
      name: value(form, "name"),
      executors,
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
      <Label>{t("network")}
        <Select name="network" value={network} options={networks}
          onValueChange={id => { setNetwork(id); setExecutors(node && !item ? [node.id] : []); }} />
      </Label>
      <OrderedDevices members={candidates} selected={executors} select={setExecutors}
        title={kind === "exit" ? t("addAnExit") : t("addAGateway")}
        placeholder={gateway ? t("selectGateway") : t("selectLinuxSatellite")} />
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
            : t("automaticIfLeftBlank")} />
      </Label>
      {kind !== "exit" && <Label>{kind === "dns" ? t("splitDnsZones") : t("aliases")}
        <Input name="names" key={kind} required={kind === "dns"} defaultValue={kind === item?.kind ? item.names.join(", ") : ""} placeholder={kind === "dns" ? "corp.example" : "nas.bj.mesh"} />
      </Label>}
      {kind === "dns" && <Label>{t("priorityLowestFirst")}
        <Input type="number" name="priority" min="0" max="65535" defaultValue={item?.dns_priority ?? 0} />
      </Label>}
      {kind === "dns" && subnets.length > 0 && <>
        <Checks key={network} name="dns_subnets" title={t("subnetsForDnsAnswers")}
          selected={network === item?.network ? item.dns_subnets : []} options={subnets.map(r => ({ id: r.id, name: `${r.name} · ${r.mapped}` }))} />
        <small>{t("dnsSubnetHint")}</small>
      </>}
      {kind === "subnet" && <Label>{t("lanAddressForAliases")}
        <Input name="alias_host" defaultValue={item?.alias_host ?? ""} placeholder="192.168.1.10" />
      </Label>}
      {kind === "exit" && <Label className="min-h-7.5">
        <Checkbox name="mandatory" defaultChecked={item?.mandatory} />
        {t("requireThisExit")}
      </Label>}
    </ActionForm>
  </Modal>;
}

export function NodeServices({ node }: { node: Device | Satellite }) {
  const t = useText();
  const { data, can, preview } = useBoard();
  const [editor, edit] = useState<Resource | "subnet" | "exit">();
  const items = data.resources.filter(item => item.kind !== "dns" && item.executors.includes(node.id));
  const writable = can("resources:write") && data.networks.length > 0;
  const create = writable && node.status === "active" &&
    node.memberships.some(m => data.networks.some(net => net.id === m.network));
  const subnet = create && canExecute(node, "subnet");
  const exit = create && canExecute(node, "exit");
  const [checked, check] = useState<string[]>([]);
  const selected = items.filter(item => checked.includes(item.id));
  const batch = writable && can("resources:admin") && can("resources:deploy");
  if (!items.length && !subnet && !exit) return null;
  return <div className="grid min-w-0 gap-3">
    <h3>{t("routes")}</h3>
    {batch && selected.length > 0 && <BatchActions entity="resources" rows={selected} actions={["delete"]} clear={() => check([])} />}
    {items.map(item => <div key={item.id} className={layout.row}>
      {batch && <Checkbox aria-label={t("batch.select", { name: item.name })} checked={checked.includes(item.id)}
        onCheckedChange={on => check(on ? [...checked, item.id] : checked.filter(id => id !== item.id))} />}
      <div className={layout.grow}>{item.name}<small>{item.kind === "exit" ? t("internetExit") : t("subnetRoute")} · {item.mapped}{item.backend && " → " + item.backend}</small></div>
      {writable && <Button size="sm" variant="outline" onClick={() => edit(item)}>{t("write")}</Button>}
      {can("resources:admin") && <Action variant="ghost" size="icon" aria-label={t("deletePrefix") + item.name}
        run={() => preview([{ action: "remove_resource", resource_id: item.id }], t("previewDeletion"))}>
        <Trash2 />
      </Action>}
    </div>)}
    <div className={layout.row}>
      {subnet && <Button variant="outline" onClick={() => edit("subnet")}><Plus />{t("subnetRoute")}</Button>}
      {exit && <Button variant="outline" onClick={() => edit("exit")}><Plus />{t("internetExit")}</Button>}
    </div>
    {editor && <ServiceEditor node={node} kind={typeof editor === "string" ? editor : editor.kind}
      item={typeof editor === "string" ? undefined : editor} close={() => edit(undefined)} />}
  </div>;
}

export function NetworkRoutes() {
  const { data, can, show, preview } = useBoard();
  const t = useText();
  const [editor, edit] = useState<Resource | "subnet" | "exit">();
  const writable = can("resources:write") && data.networks.length > 0;
  const nodes = new Map([...data.devices, ...data.satellites].map(node => [node.id, node]));
  const networks = new Map(data.networks.map(net => [net.id, net.name]));
  const routes = data.resources.filter(item => item.kind !== "dns");
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("routes")}</h1><Badge>{routes.length}</Badge>
      {writable && <div className="ml-auto">
        <DropdownMenu variant="default" label={t("addRoute")} trigger={<><Plus />{t("addRoute")}<ChevronDown /></>}>
          <Button variant="ghost" role="menuitem" tabIndex={-1} onClick={() => edit("subnet")}><Router />{t("subnetRoute")}</Button>
          <Button variant="ghost" role="menuitem" tabIndex={-1} onClick={() => edit("exit")}><Globe2 />{t("internetExit")}</Button>
        </DropdownMenu>
      </div>}
      {!data.networks.length && can("networks:read") && can("networks:write", true) && <Button className="ml-auto" onClick={() => show("networks")}>
        <Plus />{t("createANetwork")}
      </Button>}
    </div>
    <ListTable items={routes} empty={t("noRoutes")} searchLabel={t("findADeviceServiceOrResource")}
      search={route => [route.name, route.backend, route.mapped, ...route.executors.map(id => nodes.get(id)?.name)].join(" ")}
      filters={[{ label: t("network"), all: t("allNetworks"), options: data.networks,
        matches: (route, network) => route.network === network }]}
      headers={[t("resourceName"), t("lanPrefix"), t("mappedPrefix"), t("executors"), t("actions")]}>
      {route => {
        const rule = data.rules.find(rule => "id" in rule.target && rule.target.id === route.id);
        return <tr key={route.id}>
          <td><div className={layout.identity}>
            <span className={layout.iconTile}>{route.kind === "exit" ? <Globe2 /> : <Router />}</span>
            <div><strong>{route.name}</strong>
              <small>{networks.get(route.network)} · {t(route.kind === "exit" ? "internetExit" : "subnetRoute")}</small>
              {route.mandatory && <Badge className="bg-(--status-warn)/15">{t("failClosed")}</Badge>}
            </div>
          </div></td>
          <td><code>{route.backend ?? "—"}</code></td>
          <td><code>{route.mapped ?? "—"}</code></td>
          <td>{route.executors.map(id => {
            const node = nodes.get(id);
            const online = node?.status === "active" && node.online;
            return <div key={id} className="flex items-center gap-2">
              {node && <span role="img" aria-label={t(online ? "online" : "offline")} className={layout.statusDot(online)} />}
              {node?.name ?? id}
            </div>;
          })}</td>
          <td><div className={layout.row}>
            {writable && <Button size="sm" variant="outline" onClick={() => edit(route)}>{t("write")}</Button>}
            {can("policies:read") && <Button size="sm" variant="link" onClick={() => show("policies", rule?.id)}>{t("policies")}</Button>}
            {can("resources:admin") && <Action variant="ghost" size="icon" aria-label={t("deletePrefix") + route.name}
              run={() => preview([{ action: "remove_resource", resource_id: route.id }], t("previewDeletion"))}>
              <Trash2 />
            </Action>}
          </div></td>
        </tr>;
      }}
    </ListTable>
    {editor && <ServiceEditor kind={typeof editor === "string" ? editor : editor.kind}
      item={typeof editor === "string" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}

export function deviceAliases(data: Inventory) {
  const devices = new Map([...data.devices, ...data.satellites].map(node => [node.id, node.name]));
  const internalCanonical = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.mesh$/i;
  const shortLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const now = Date.now();
  return data.rules.flatMap(rule => {
    if (rule.disabled || rule.expires != null && rule.expires <= now) return [];
    const target = rule.target;
    if (target.kind !== "device") return [];
    const deviceName = devices.get(target.device_id) || "";
    const autoName = shortLabel.test(deviceName.toLowerCase()) ? `${deviceName.toLowerCase()}.mesh` : "";
    const names = Array.from(new Set([
      ...(autoName ? [autoName] : []),
      ...(target.names ?? []).filter(name => !internalCanonical.test(name)),
    ]));
    return [{
      id: rule.id, device: target.device_id, name: target.name || deviceName || target.device_id,
      network: target.network, names,
    }];
  });
}

export function Dns() {
  const t = useText();
  const { data, show, preview, can } = useBoard();
  const [editor, edit] = useState<Resource | "new">();
  const writable = can("resources:write") && !!data.networks.length;
  const upstreams = data.resources.filter(item => item.kind === "dns");
  const networks = new Map(data.networks.map(net => [net.id, net.name]));
  const devices = new Map([...data.devices, ...data.satellites].map(node => [node.id, node.name]));
  const aliases = deviceAliases(data);
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("dns")}</h1>
      {(writable || (!data.networks.length && can("networks:write", true) && can("networks:read"))) &&
        <Button className="ml-auto" onClick={() => data.networks.length ? edit("new") : show("networks")}>
          <Plus />{data.networks.length ? t("addDns") : t("createANetwork")}</Button>}
    </div>
    {can("policies:read") && <details className="mb-5 min-w-0 rounded-lg border bg-card px-4 py-2 shadow-xs open:pb-4">
      <summary className="py-2 font-semibold hover:text-brand">MagicDNS · .mesh</summary>
      <p className="mb-4">{t("magicHint")}</p>
      <ListTable items={aliases} empty={t("noAliases")} searchLabel={t("findAlias")}
        search={item => [item.name, item.id, ...item.names].join(" ")}
        headers={[t("device"), t("aliases"), t("network"), t("policyName")]}
        filters={[{ label: t("network"), all: t("allNetworks"), options: data.networks,
          matches: (item, network) => item.network === network }]}>
        {item => <tr key={item.id}><td>{item.name}</td><td><code>{item.names.join(", ") || "—"}</code></td>
          <td>{networks.get(item.network) ?? item.network}</td><td>{item.id}</td></tr>}
      </ListTable>
      <Button variant="link" onClick={() => show("policies")}>{t("policies")}</Button>
    </details>}
    {can("resources:read") && <>
    <h2>Split DNS</h2>
    <ListTable items={upstreams} empty={t("noMatchingResources")} searchLabel={t("findAResourceAddressOrName")}
      batch={can("resources:write") && can("resources:admin") && can("resources:deploy") && {
        label: item => item.name,
        toolbar: (rows, clear) => <BatchActions entity="resources" rows={rows} clear={clear} actions={["delete"]} />,
      }}
      search={item => [item.name, ...item.names, item.mapped, item.backend, ...item.executors.map(id => devices.get(id))].join(" ")}
      headers={[t("resourceName"), t("priorityLowestFirst"), t("mappedPrefix"), t("network"), t("executors"), t("actions")]}
      filters={[
        { label: t("network"), all: t("allNetworks"), options: data.networks,
          matches: (item, network) => item.network === network },
      ]}>
      {(item, checkbox, checked) => {
        return <tr key={item.id} className={checked ? "bg-brand-soft" : ""}>
          {checkbox}
          <td><div className={layout.identity}>
            <span className={layout.iconTile}><Server /></span>
            <div><strong>{item.name}</strong><small>{item.names.join(", ")}</small></div>
          </div></td>
          <td>{item.dns_priority}</td>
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
    </>}
    {editor && <ServiceEditor kind="dns" item={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
