import { useState, type ReactNode } from "react";
import {
  ArrowLeftRight, ChevronLeft, ChevronRight, Ellipsis, Globe, Plus, Router, Satellite as SatelliteIcon, Waypoints,
} from "lucide-react";
import { enrollmentUrls, type Capability, type DeployPlan, type Device, type Satellite } from "@/lib/api";
import { DeviceActions } from "@/components/shared/device-actions";
import { CopyValue } from "@/components/shared/auth";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Sheet } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table } from "@/components/ui/table";
import { Tabs } from "@/components/ui/tabs";
import { statusText } from "@/i18n";
import { ActionForm, dateTime, Empty, Modal, Query, useBoard, useText, value } from "@/components/shared/ui";

const capabilities = ["relay", "p2p", "gateway", "exit"] as const;
const protocols = ["udp", "tcp", "wss"] as const;
const defaults = { relay: true, p2p: true, gateway: false, exit: false };

export function Online({ node }: { node: Pick<Device, "status" | "online"> }) {
  const t = useText();
  const state = node.status === "active" ? (node.online ? "online" : "offline") : node.status;
  return <span className="inline-flex items-center gap-2 whitespace-nowrap">
    <span className={state === "online" ? "dot live" : "dot"} />{statusText(t, state)}
  </span>;
}

function Options({ initial, change, disabled }: {
  initial: Pick<Satellite, "capabilities" | "transports">;
  change: (next: Pick<Satellite, "capabilities" | "transports">) => void;
  disabled?: boolean;
}) {
  const t = useText();
  const features = [
    ["relay", ArrowLeftRight, t("relayCapability"), t("relayHint")],
    ["p2p", Waypoints, t("p2pAssistance"), t("helpPeersConnectDirectly")],
    ["gateway", Router, t("subnetGateway"), t("routeTrafficToAuthorizedSubnets")],
    ["exit", Globe, t("internetExit"), t("routeInternetTrafficForDevices")],
  ] as const;
  return <div className="fields">
    <div>
      {features.map(([key, Icon, label, hint]) => <div key={key} className="feature">
        <Icon /><div className="grow"><strong>{label}</strong><small>{hint}</small></div>
        <Switch aria-label={label} disabled={disabled} checked={initial.capabilities[key]}
          onCheckedChange={on => change({ ...initial, capabilities: { ...initial.capabilities, [key]: on } })} />
      </div>)}
    </div>
    <h3>{t("allowedProtocols")}</h3>
    <div className="row">
      {protocols.map(protocol => <label key={protocol} className="check">
        <Checkbox disabled={disabled} checked={initial.transports.includes(protocol)}
          onCheckedChange={on => change({ ...initial, transports: on
            ? [...initial.transports, protocol] : initial.transports.filter(item => item !== protocol) })} />
        {protocol.toUpperCase()}
      </label>)}
    </div>
    {!initial.transports.length && <small>{t("blockedTunnelsHint")}</small>}
  </div>;
}

export function DeploySatellite({ node, close }: { node?: Satellite; close: () => void }) {
  const { data, request, refresh, show, can } = useBoard();
  const t = useText();
  const [plan, setPlan] = useState<DeployPlan>();
  const urls = enrollmentUrls(data.endpoints);
  const [options, setOptions] = useState<Pick<Satellite, "capabilities" | "transports">>({
    capabilities: node?.capabilities ?? defaults, transports: node?.transports ?? data.settings.default_transports,
  });
  async function generate(form: FormData) {
    const result = await request<DeployPlan>("/satellites/deploy-plan", { body: {
      ...options, name: value(form, "name"), region: value(form, "region"), network: value(form, "network"),
      create_key: form.has("key"), server_url: value(form, "server"), grpc_url: value(form, "grpc"),
      listen: value(form, "listen"), advertise: value(form, "advertise") || undefined,
    } });
    setPlan(result);
    if (result.expires_at) await refresh();
  }
  return <Modal title={t("deploySatellite")} close={close} wide>
    {plan ? <>
      <p>{plan.expires_at ? t("keyExpiry", { time: dateTime(plan.expires_at) })
        : t("deploymentWithoutKey")}</p>
      <h3>Docker Compose YAML</h3><CopyValue text={plan.compose_yaml} />
      <h3>Linux CLI</h3><CopyValue text={plan.cli_command} />
    </> : !data.networks.length ? <Empty title={t("deploymentNeedsNetwork")}>
      {can("networks:read") && <Button onClick={() => { close(); show("networks"); }}>{t("network")}</Button>}
    </Empty> : <ActionForm label={t("generateDeploymentCommands")} cancel={close} run={generate}>
      <label>{t("network")}<select name="network" defaultValue={node?.memberships[0]?.network}>
        {data.networks.map(net => <option key={net.id} value={net.id}>{net.name}</option>)}
      </select></label>
      <div className="split">
        <label>{t("nodeName")}<input name="name" required defaultValue={node?.name} /></label>
        <label>{t("region")}<input name="region" defaultValue={node?.region} /></label>
        <label>{t("managementUrl")}<input type="url" required name="server" defaultValue={urls.server} /></label>
        <label>{t("controlUrl")}<input type="url" name="grpc" required defaultValue={urls.grpc} /></label>
        <label>{t("listenAddress")}<input name="listen" required defaultValue="0.0.0.0:31000" /></label>
        <label>{t("advertiseEndpoint")}<input name="advertise" placeholder="203.0.113.10:31000" /></label>
      </div>
      <Options initial={options} change={setOptions} />
      <label className="check"><input name="key" type="checkbox" defaultChecked />
        {t("issueNodeKey")}</label>
    </ActionForm>}
  </Modal>;
}

export function Promote({ device, close }: { device?: Device; close: () => void }) {
  const { data, request, refresh } = useBoard();
  const t = useText();
  const candidates = data.devices.filter(item => item.os === "linux" && item.status === "active" &&
    !item.satellite);
  const [options, setOptions] = useState<Pick<Satellite, "capabilities" | "transports">>({
    capabilities: defaults, transports: device?.transports ?? candidates[0]?.transports ?? [],
  });
  return <Modal title={t("promoteToSatellite")} close={close}>
    {!candidates.length ? <Empty title={t("promotionRequirements")} /> :
      <ActionForm label={t("promoteToSatellite")} cancel={close} run={async form => {
        await request(`/satellites/${value(form, "device")}/promote`, { body: { ...options, region: value(form, "region") } });
        await refresh();
        close();
      }}>
        <label>Linux<select name="device" defaultValue={device?.id} onChange={event =>
          setOptions({ ...options, transports: candidates[event.target.selectedIndex].transports })}>
          {(device ? [device] : candidates).map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select></label>
        <label>{t("region")}<input name="region" /></label>
        <Options initial={options} change={setOptions} />
      </ActionForm>}
  </Modal>;
}

function Details({ node, close }: { node: Satellite; close: () => void }) {
  const { request, refresh, can, canDeploy } = useBoard();
  const t = useText();
  const [region, setRegion] = useState(node.region);
  const [note, setNote] = useState(node.note);
  const [compliant, setCompliant] = useState(node.compliant);
  const [options, setOptions] = useState({ capabilities: node.capabilities, transports: node.transports });
  const [panel, open] = useState("");
  const writable = can("satellites:write");
  const path = `/satellites/${node.id}`;
  const overview = <div className="fields">
    <dl className="properties">
      <dt>{t("publicEndpoint")}</dt><dd>{node.endpoint || "—"}</dd>
      <dt>{t("virtualAddress")}</dt><dd>{node.memberships.map(m => m.address).join(", ")}</dd>
      <dt>{t("client")}</dt><dd>{node.os} · {node.version}</dd>
      <dt>{t("lastSeen")}</dt><dd>{dateTime(node.last_seen)}</dd>
    </dl>
    <label>{t("region")}<input readOnly={!writable} value={region} onChange={e => setRegion(e.target.value)} /></label>
    <label>{t("note")}<textarea readOnly={!writable} value={note} onChange={e => setNote(e.target.value)} /></label>
  </div>;
  const features = <>
    <Options initial={options} change={setOptions} disabled={!writable} />
    <label className="feature"><span className="grow">{t("compliantDevice")}</span>
      <Switch checked={compliant} onCheckedChange={setCompliant} disabled={!writable} /></label>
  </>;
  const operations = <div className="fields">
    <CopyValue text={node.id} />
    {!node.online && <p>{t("heartbeatMissing")}</p>}
    {canDeploy && <Button onClick={() => open("deploy")}>{t("generateDeploymentCommands")}</Button>}
    <DeviceActions device={node} close={close} />
    {can("satellites:admin") && <Button className="delete" onClick={() => open("demote")}>{t("demoteToDevice")}</Button>}
  </div>;
  const edit = (content: ReactNode) => <ActionForm label={writable ? t("saveChanges") : t("readOnly")}
    disabled={!writable} cancel={close} run={async () => {
      await request(path, { method: "PUT", body: { region, note, compliant, ...options } });
      await refresh();
      close();
    }}>{content}</ActionForm>;
  return <Sheet title={node.name} close={close}>
    <div className="row"><Online node={node} />{node.region}<code>{node.endpoint}</code></div>
    <Tabs label={node.name} items={[
      { id: "overview", label: t("overview"), content: edit(overview) },
      { id: "options", label: t("capabilitiesProtocols"), content: edit(features) },
      { id: "ops", label: t("operations"), content: operations },
    ]} />
    {panel === "deploy" && <DeploySatellite node={node} close={() => open("")} />}
    {panel === "demote" && <Modal title={t("demoteToDevice")} close={() => open("")}>
      <ActionForm danger label={t("confirmDemotion")} run={async () => {
        await request(path + "/demote", { method: "DELETE" });
        await refresh();
        close();
      }}>
        <p>{t("demotionWarning")}</p>
      </ActionForm>
    </Modal>}
  </Sheet>;
}

export function Satellites() {
  const { data, can, canDeploy, deploy } = useBoard();
  const t = useText();
  const [selected, select] = useState("");
  const [query, search] = useState("");
  const [role, setRole] = useState("");
  const [status, setStatus] = useState("");
  const [region, setRegion] = useState("");
  const [protocol, setProtocol] = useState("");
  const [page, setPage] = useState(1);
  const nodes = data.satellites;
  const current = nodes.find(node => node.id === selected);
  const filtered = nodes.filter(node =>
    (!role || node.capabilities[role as Capability]) &&
    (!status || (status === "online") === node.online) &&
    (!region || node.region === region) &&
    (!protocol || node.transports.some(item => item === protocol)) &&
    [node.name, node.region, node.endpoint, ...node.memberships.map(m => m.address)]
      .join(" ").toLowerCase().includes(query.trim().toLowerCase()));
  const pages = Math.max(1, Math.ceil(filtered.length / 10));
  const index = Math.min(page, pages);
  const counters = [
    [t("online"), `${data.summary.satellites_online} / ${nodes.length}`],
    [t("relay"), nodes.filter(n => n.capabilities.relay).length],
    ["P2P", nodes.filter(n => n.capabilities.p2p).length],
    [t("gatewaysExits"), nodes.filter(n => n.capabilities.gateway || n.capabilities.exit).length],
  ] as const;
  return <>
    <div className="page-title">
      <h1>{t("satellites")}</h1><Badge>{nodes.length}</Badge>
      <div className="row push">
        {can("satellites:write") && can("devices:read") && !data.actor.resource_scopes.satellites.length &&
          <Button onClick={() => select("promote")}><SatelliteIcon />{t("promoteLinuxDevice")}</Button>}
        {canDeploy && <Button className="primary" onClick={deploy}><Plus />{t("deploySatellite")}</Button>}
      </div>
    </div>
    <Card className="strip">{counters.map(([label, count]) => <div key={label}><small>{label}</small><strong>{count}</strong></div>)}</Card>
    <div className="toolbar filters" onChange={() => setPage(1)}>
      <Query label={t("searchNodesRegionsOrAddresses")} value={query} change={search} />
      <select aria-label={t("role")} value={role} onChange={e => setRole(e.target.value)}>
        <option value="">{t("allRoles")}</option>
        {capabilities.map(key => <option key={key} value={key}>{t(key)}</option>)}
      </select>
      <select aria-label={t("status")} value={status} onChange={e => setStatus(e.target.value)}>
        <option value="">{t("allStatuses")}</option>
        {["online", "offline"].map(key => <option key={key} value={key}>{statusText(t, key)}</option>)}
      </select>
      <select aria-label={t("region")} value={region} onChange={e => setRegion(e.target.value)}>
        <option value="">{t("allRegions")}</option>
        {Array.from(new Set(nodes.map(n => n.region).filter(Boolean))).map(item => <option key={item}>{item}</option>)}
      </select>
      <select aria-label={t("protocol")} value={protocol} onChange={e => setProtocol(e.target.value)}>
        <option value="">{t("allProtocols")}</option>
        {protocols.map(item => <option value={item} key={item}>{item.toUpperCase()}</option>)}
      </select>
    </div>
    <Table>
      <thead><tr>{[t("nodeRegion"), t("capabilities"), t("protocol"),
        t("publicEndpoint"), t("virtualAddress"), t("status"), t("actions")]
        .map(label => <th key={label}>{label}</th>)}</tr></thead>
      <tbody>{filtered.slice((index - 1) * 10, index * 10).map(node =>
        <tr key={node.id} onClick={() => select(node.id)} aria-selected={node.id === selected}>
          <td><strong>{node.name}</strong><small>{node.region || "—"}</small></td>
          <td><div className="flex flex-wrap gap-1">{capabilities.filter(key => node.capabilities[key])
            .map(key => <Badge key={key}>{t(key)}</Badge>)}</div></td>
          <td><code>{node.transports.join(" · ").toUpperCase() || "—"}</code></td>
          <td><code>{node.endpoint || "—"}</code></td>
          <td>{node.memberships.map(m => <code className="block" key={m.id}>{m.address}</code>)}</td>
          <td><Online node={node} /></td>
          <td><Button className="icon" aria-label={t("nodeDetails", { name: node.name })}><Ellipsis /></Button></td>
        </tr>)}</tbody>
    </Table>
    {!filtered.length && <Empty title={nodes.length ? t("noMatches") : t("addSatelliteHint")} />}
    <div className="row mt-4">
      <small>{t("pageCount", { page: index, total: filtered.length })}</small>
      <Button className="icon push" disabled={index === 1} aria-label={t("previousPage")} onClick={() => setPage(index - 1)}><ChevronLeft /></Button>
      {index} / {pages}
      <Button className="icon" disabled={index === pages} aria-label={t("nextPage")} onClick={() => setPage(index + 1)}><ChevronRight /></Button>
    </div>
    {current && <Details node={current} close={() => select("")} />}
    {selected === "promote" && <Promote close={() => select("")} />}
  </>;
}
