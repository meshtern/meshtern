import * as layout from "@/components/shared/layout";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DropdownMenu } from "@/components/ui/dropdown";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useState } from "react";
import { ChevronDown, Copy, Globe2, Plus, Router, Trash2 } from "lucide-react";
import { BatchActions, ListTable } from "@/components/shared/list-table";
import { GatewayAccess } from "@/components/shared/router-access";
import { deviceHostname, isWireGuard, type Change, type Device, type Inventory, type Resource, type Satellite } from "@/lib/api";
import { allTraffic, subnetGateway } from "@/lib/rules";
import { Tabs } from "@/components/ui/tabs";
import { useCopy } from "@/components/shared/auth";
import {
  Action, ActionForm, Checks, list, Modal, OrderedDevices, useBoard, useText, value,
} from "@/components/shared/ui";

function canExecute(node: Device | Satellite, kind: Resource["kind"]) {
  if ("capabilities" in node) {
    return node.os === "linux" && node.capabilities[kind === "exit" ? "exit" : "gateway"];
  }
  return kind !== "exit" && !node.satellite && node.subnet_router && (node.os === "windows" || node.os === "linux");
}

function dnsAddress(backend: string) {
  return backend.replace(backend.includes(":") ? /\/128$/ : /\/32$/, "");
}

function ServiceEditor({ item, kind, node, close }: {
  item?: Resource; kind: Resource["kind"]; node?: Device | Satellite; close: () => void;
}) {
  const { data, can, delegated, applyChanges } = useBoard();
  const t = useText();
  const [id] = useState(() => item?.id ?? crypto.randomUUID());
  const networks = node && !item ? data.networks.filter(net => node.memberships.some(m => m.network === net.id)) : data.networks;
  const [network, setNetwork] = useState(item?.network ?? networks[0].id);
  const [executors, setExecutors] = useState(item?.executors ?? (node ? [node.id] : []));
  const subnets = data.resources.filter(r => r.kind === "subnet" && r.network === network && r.id !== id);
  const dns = kind === "dns";
  const writable = can("resources:write") && can("resources:deploy");
  const allow = writable && !item && !dns && can("policies:write") && can("policies:deploy") &&
    !delegated && !data.actor.resource_scopes.groups.length && !data.actor.resource_scopes.satellites.length;
  const [access, setAccess] = useState("none");
  const [prefix, setPrefix] = useState(item?.backend ?? "");
  const [mapped, setMapped] = useState(item?.mapped ?? "");
  const [includeGateway, setIncludeGateway] = useState(true);
  const sameNetwork = allow && access === "network";
  const gateway = sameNetwork && kind === "subnet" ? subnetGateway(data, {
    kind, network, executors, backend: prefix.trim(), mapped: mapped.trim(),
  }, network) : undefined;
  const candidates = [...data.satellites, ...data.devices]
    .filter(node => node.status === "active" && canExecute(node, kind) && node.memberships.some(member => member.network === network))
    .map(node => ({ id: node.id, name: dns ? deviceHostname(node) : node.name, badge: t("capabilities" in node ? "satellites" : "device") }));
  async function save(form: FormData) {
    const backend = value(form, "backend");
    const resource: Resource = {
      id, kind, network,
      name: value(form, "name"),
      executors,
      mapped: value(form, "mapped") || null,
      backend: dns && !backend.includes("/") ? backend + (backend.includes(":") ? "/128" : "/32") : backend || null,
      names: list(form, "names").map(name => name.toLowerCase()),
      alias_host: value(form, "alias_host") || null,
      dns_priority: Number(form.get("priority")),
      dns_subnets: form.getAll("dns_subnets").map(String),
      balance: kind === "subnet" ? value(form, "mode") as Resource["balance"] : "primary",
      mandatory: form.has("mandatory"),
    };
    const changes: Change[] = [{ action: "put_resource", resource }];
    if (sameNetwork) {
      changes.push({ action: "put_rule", rule: {
        id: Array.from(resource.name).slice(0, 24).join("") + " · " + id.slice(0, 8),
        network, target: { kind, id, ...(gateway && { include_gateway: includeGateway }) }, services: allTraffic,
        subjects: { users: [], devices: [], all_groups: [], any_groups: [], tags: [], systems: [], minimum_version: null, compliant: false },
        disabled: false, bidirectional: false, host: null, grade: "ordinary", lease_seconds: null, grace_seconds: 0,
        starts: null, expires: null, schedule: null, via: null,
      } });
    }
    await applyChanges(changes);
    close();
  }
  const title = dns ? t(item ? "editDns" : "addDns") : t(item ? "editResource" : "newResource");
  return <Modal title={title} close={close}>
    <ActionForm run={save} cancel={close} disabled={!writable} label={t("saveAndApply")}>
      <Label>{t(dns ? "nameserverName" : "routeName")}<Input name="name" defaultValue={item?.name} required /></Label>
      <Label>{t("policyNetwork")}
        <Select name="network" value={network} options={networks}
          onValueChange={id => { setNetwork(id); setExecutors(node && !item ? [node.id] : []); }} />
      </Label>
      {dns && <>
        <Label>{t("splitDnsZones")}
          <Input name="names" required defaultValue={item?.names.join(", ")} placeholder="home.lan, corp.internal" />
        </Label>
        <Label>{t("resolverAddress")}
          <Input required name="backend" defaultValue={dnsAddress(item?.backend ?? "")} placeholder="192.168.5.1" />
        </Label>
      </>}
      {!dns && <Label>{t("destinationPrefix")}
        {kind === "exit"
          ? <Input required name="mapped" defaultValue={item?.mapped ?? ""} placeholder="0.0.0.0/0" />
          : <Input required name="backend" value={prefix} onChange={event => setPrefix(event.target.value)} placeholder="192.168.5.0/24" />}
      </Label>}
      <OrderedDevices members={candidates} selected={executors} select={setExecutors}
        title={t("forwardingNodes")} placeholder={kind === "exit" ? t("selectLinuxSatellite") : t("selectGateway")} />
      {allow && <Label>{t("allowImmediately")}
        <Select name="allow" value={access} onValueChange={setAccess} options={[
          { id: "none", name: t("noAutomaticRule") }, { id: "network", name: t("sameNetworkDevices") },
        ]} />
      </Label>}
      {gateway && <GatewayAccess member={gateway} checked={includeGateway} change={setIncludeGateway} />}
      {sameNetwork && kind === "subnet" && !gateway && <small>{t("gatewayMappingHint")}</small>}
      <details className={layout.details}>
        <summary className={layout.summary}>{t(dns ? "advancedDns" : "advancedRoutes")}</summary>
        {kind !== "exit" && <Label>{t(dns ? "automaticMapping" : "natMapping")}
          <Input name="mapped" value={mapped} onChange={event => setMapped(event.target.value)} placeholder={t("automaticIfLeftBlank")} />
        </Label>}
        {dns && <Label>{t("priorityLowestFirst")}
          <Input type="number" name="priority" min="0" max="65535" defaultValue={item?.dns_priority ?? 0} />
        </Label>}
        {dns && subnets.length > 0 && <>
          <Checks key={network} name="dns_subnets" title={t("subnetsForDnsAnswers")}
            selected={network === item?.network ? item.dns_subnets : []} options={subnets.map(r => ({ id: r.id, name: `${r.name} · ${r.mapped}` }))} />
          <small>{t("dnsSubnetHint")}</small>
        </>}
        {kind === "subnet" && <>
          <Label>{t("gatewaySelection")}
            <Select name="mode" defaultValue={item?.balance ?? "client_target"} options={[
              { id: "client_target", name: t("clientAndDestination") }, { id: "primary", name: t("activeStandby") },
              { id: "connection", name: t("perConnection") },
            ]} />
          </Label>
          <small>{t("gatewayOrderHint")}</small>
          <Label>{t("aliases")}<Input name="names" defaultValue={item?.names.join(", ")} placeholder="nas.bj.mesh" /></Label>
          <Label>{t("lanAddressForAliases")}
            <Input name="alias_host" defaultValue={item?.alias_host ?? ""} placeholder="192.168.1.10" />
          </Label>
        </>}
        {kind === "exit" && <Label className="min-h-7.5">
          <Checkbox name="mandatory" defaultChecked={item?.mandatory} />
          {t("requireThisExit")}
        </Label>}
      </details>
    </ActionForm>
  </Modal>;
}

export function NodeServices({ node }: { node: Device | Satellite }) {
  const t = useText();
  const { data, can, applyChanges } = useBoard();
  const [editor, edit] = useState<Resource | "subnet" | "exit">();
  const items = data.resources.filter(item => item.kind !== "dns" && item.executors.includes(node.id));
  const writable = can("resources:write") && can("resources:deploy") && data.networks.length > 0;
  const create = writable && node.status === "active" &&
    node.memberships.some(m => data.networks.some(net => net.id === m.network));
  const subnet = create && canExecute(node, "subnet");
  const exit = create && canExecute(node, "exit");
  const [checked, check] = useState<string[]>([]);
  const selected = items.filter(item => checked.includes(item.id));
  const batch = writable && can("resources:admin");
  if (!items.length && !subnet && !exit) return null;
  return <div className="grid min-w-0 gap-3">
    <h3>{t("routes")}</h3>
    {batch && selected.length > 0 && <BatchActions entity="resources" rows={selected} actions={["delete"]} clear={() => check([])} />}
    {items.map(item => <div key={item.id} className={layout.row}>
      {batch && <Checkbox aria-label={t("batch.select", { name: item.name })} checked={checked.includes(item.id)}
        onCheckedChange={on => check(on ? [...checked, item.id] : checked.filter(id => id !== item.id))} />}
      <div className={layout.grow}>{item.name}<small>{item.kind === "exit" ? t("internetExit") : t("subnetRoute")} · {item.mapped}{item.backend && " → " + item.backend}</small></div>
      {writable && <Button size="sm" variant="outline" onClick={() => edit(item)}>{t("write")}</Button>}
      {writable && can("resources:admin") && <Action variant="ghost" size="icon" aria-label={t("deletePrefix") + item.name}
        run={() => applyChanges([{ action: "remove_resource", resource_id: item.id }])}>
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
  const { data, can, show, applyChanges } = useBoard();
  const t = useText();
  const [editor, edit] = useState<Resource | "subnet" | "exit">();
  const writable = can("resources:write") && can("resources:deploy") && data.networks.length > 0;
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
    {can("resources:write") && !can("resources:deploy") && <p className="mb-4 text-muted-foreground">{t("deployRequired")}</p>}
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
            {writable && can("resources:admin") && <Action variant="ghost" size="icon" aria-label={t("deletePrefix") + route.name}
              run={() => applyChanges([{ action: "remove_resource", resource_id: route.id }])}>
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
  const internalCanonical = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.mesh$/i;
  const shortLabel = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
  const active = new Set(data.scheduled_rules);
  const aliases = new Map<string, Set<string>>();
  for (const rule of data.rules) {
    const target = rule.target;
    if (target.kind !== "device" || rule.disabled || !active.has(rule.id)) continue;
    const key = target.device_id + ":" + target.network;
    const names = aliases.get(key) ?? new Set<string>();
    for (const name of target.names ?? []) if (!internalCanonical.test(name)) names.add(name);
    aliases.set(key, names);
  }
  return data.devices.filter(device => device.status === "active").flatMap(device =>
    device.memberships.map(member => {
      const key = device.id + ":" + member.network;
      const hostname = deviceHostname(device);
      const names = new Set<string>();
      if (shortLabel.test(hostname)) names.add(hostname.toLowerCase() + ".mesh");
      for (const name of aliases.get(key) ?? []) names.add(name);
      return {
        id: member.id, device: device.id, name: hostname, platform: isWireGuard(device) ? "WireGuard" : device.os,
        network: member.network, address: member.address, names: Array.from(names),
      };
    }));
}

export function Dns() {
  const t = useText();
  const { data, show, applyChanges, can, query, setQuery } = useBoard();
  const copy = useCopy();
  const [editor, edit] = useState<Resource | "new">();
  const writable = can("resources:write") && can("resources:deploy") && !!data.networks.length;
  const removable = writable && can("resources:admin");
  const upstreams = data.resources.filter(item => item.kind === "dns");
  const networks = new Map(data.networks.map(net => [net.id, net.name]));
  const devices = new Map([...data.devices, ...data.satellites].map(node => [node.id, deviceHostname(node)]));
  const aliases = deviceAliases(data);
  const readable = can("resources:read");
  const deviceCount = new Set(aliases.map(item => item.device)).size;
  const networkFilter = { label: t("network"), all: t("allNetworks"), options: data.networks,
    matches: (item: { network: string }, network: string) => item.network === network };
  const nameservers = <ListTable items={upstreams} empty={t("noMatchingResources")} searchLabel={t("findAResourceAddressOrName")}
    batch={removable && {
      label: item => item.name,
      toolbar: (rows, clear) => <BatchActions entity="resources" rows={rows} clear={clear} actions={["delete"]} />,
    }}
    search={item => [item.name, ...item.names, item.backend, ...item.executors.map(id => devices.get(id))].join(" ")}
    headers={[t("nameserverName"), t("splitDnsZones"), t("upstreamDns"), t("networkAndNodes"), t("actions")]}
    filters={[networkFilter]}>
    {(item, checkbox, checked) => <tr key={item.id} className={checked ? "bg-brand-soft" : ""}>
      {checkbox}
      <td><div className={layout.identity}>
        <span className={layout.iconTile}><Globe2 /></span><strong>{item.name}</strong>
      </div></td>
      <td><div className="flex flex-wrap gap-1">{item.names.map(name => <Badge key={name}>{name}</Badge>)}</div></td>
      <td><code>{dnsAddress(item.backend ?? "—")}</code></td>
      <td>{networks.get(item.network) ?? item.network} · {item.executors.map(id => devices.get(id) ?? id).join(", ")}</td>
      <td><div className="flex items-center gap-1">
        {writable && <Button variant="link" size="sm" onClick={() => edit(item)}>{t("write")}</Button>}
        {removable && <Action variant="ghost" size="icon" aria-label={t("deletePrefix") + item.name}
          run={() => applyChanges([{ action: "remove_resource", resource_id: item.id }])}>
          <Trash2 />
        </Action>}
      </div></td>
    </tr>}
  </ListTable>;
  const directory = <>
    <p className="mb-4 rounded-lg border bg-muted/25 p-4 text-secondary-foreground">{t("magicHint")}</p>
    <ListTable items={aliases} empty={t("noAliases")} searchLabel={t("findAlias")}
      search={item => [item.name, item.address, ...item.names].join(" ")}
      headers={[t("device"), t("internalDomain"), t("virtualIp"), t("network")]} filters={[networkFilter]}>
      {item => <tr key={item.id}>
        <td><strong>{item.name}</strong><small>{item.platform}</small></td>
        <td>{item.names.length ? item.names.map(name => <div key={name} className="flex items-center gap-2">
          <code>{name}</code>
          <Action size="icon" variant="ghost" aria-label={t("copy") + " " + name} run={() => copy(name)}><Copy /></Action>
        </div>) : "—"}</td>
        <td><code>{item.address}</code></td>
        <td>{networks.get(item.network) ?? item.network}</td>
      </tr>}
    </ListTable>
  </>;
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("dns")}</h1>
      {(writable || (!data.networks.length && can("networks:write", true) && can("networks:read"))) &&
        <Button className="ml-auto" onClick={() => data.networks.length ? edit("new") : show("networks")}>
          <Plus />{data.networks.length ? t("addDns") : t("createANetwork")}</Button>}
    </div>
    {can("resources:write") && !can("resources:deploy") && <p className="mb-4 text-muted-foreground">{t("deployRequired")}</p>}
    <Tabs label={t("dns")} initialTab={!readable || query.get("tab") === "mesh" ? "mesh" : "nameservers"}
      onChange={id => setQuery("tab", id === "mesh" ? id : "")} items={[
        ...(readable ? [{
          id: "nameservers", label: <>{t("nameservers")}<Badge className="ml-2">{upstreams.length}</Badge></>, content: nameservers,
        }] : []),
        { id: "mesh", label: <>{t("internalDomain")} (.mesh)<Badge className="ml-2">{deviceCount}</Badge></>, content: directory },
      ]} />
    {editor && <ServiceEditor kind="dns" item={editor === "new" ? undefined : editor} close={() => edit(undefined)} />}
  </>;
}
