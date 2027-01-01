import * as layout from "@/components/shared/layout";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useState, type ReactNode } from "react";
import {
  ArrowLeftRight, Ellipsis, Globe, Plus, Router, Server, Waypoints,
} from "lucide-react";
import { deviceHostname, enrollmentUrls, protocols, type DeployPlan, type Device, type Satellite } from "@/lib/api";
import { NodeServices } from "./resources";
import { CertificateExpiry, DeviceActions, DeviceName, IdentityTags, VirtualAddresses } from "@/components/shared/device-actions";
import { CopyValue } from "@/components/shared/auth";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Sheet } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { ListTable } from "@/components/shared/list-table";
import { ProgressStrip, TelemetryChart } from "@/components/shared/charts";
import { Tabs } from "@/components/ui/tabs";
import { statusText } from "@/i18n";
import { ActionForm, dateTime, Empty, Modal, useBandwidth, type NodeTarget, useBoard, useText, value } from "@/components/shared/ui";

const capabilities = ["relay", "p2p", "gateway", "exit"] as const;
const defaults = { relay: true, p2p: true, gateway: false, exit: false };
const latencyFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

export function ClientVersion({ node }: { node: Pick<Device, "version" | "client_version" | "outdated"> }) {
  const { data } = useBoard();
  const t = useText();
  return <span className="inline-flex flex-wrap items-center gap-1.5 tabular-nums">
    <Badge translate="no" className={layout.tag}>{node.client_version ?? node.version}</Badge>
    {node.outdated === true && <Badge className="max-w-full bg-(--status-warn)/12 whitespace-normal text-foreground">
      ↑ {t("updateAvailable")} · {data.version}
    </Badge>}
  </span>;
}

export function EdgeVitals({ node }: { node: Satellite }) {
  const { data } = useBoard();
  const t = useText();
  const sample = data.telemetry?.satellites[node.id];
  if (!node.online || !sample?.online) return null;
  return <span className="inline-flex flex-wrap items-center gap-2 text-xs text-secondary-foreground tabular-nums empty:hidden">
    {sample.latency_ms !== null && <Badge className="rounded-full bg-ok/10 text-foreground" title={t("latency")}>
      {latencyFormat.format(sample.latency_ms)} ms
    </Badge>}
    {sample.load_pct !== null && <span className="inline-flex items-center gap-1.5" title={t("load")}>
      <span className="w-10"><ProgressStrip percent={sample.load_pct} /></span>
      {sample.load_pct}%
    </span>}
  </span>;
}

export function Online({ node }: { node: Pick<Device, "status" | "online"> }) {
  const t = useText();
  const state = node.status === "active" ? (node.online ? "online" : "offline") : node.status;
  return <span className="inline-flex items-center gap-2 whitespace-nowrap">
    <span aria-hidden="true" className={layout.statusDot(state === "online")} />{statusText(t, state)}
  </span>;
}

function Options({ initial, changeCapability, changeTransports, disabled }: {
  initial: Pick<Satellite, "capabilities" | "transports">;
  changeCapability: (key: keyof Satellite["capabilities"], on: boolean) => void;
  changeTransports: (next: Satellite["transports"]) => void;
  disabled?: boolean;
}) {
  const t = useText();
  const features = [
    ["relay", ArrowLeftRight, t("relayCapability"), t("relayHint")],
    ["p2p", Waypoints, t("p2pAssistance"), t("helpPeersConnectDirectly")],
    ["gateway", Router, t("subnetGateway"), t("routeTrafficToAuthorizedSubnets")],
    ["exit", Globe, t("internetExit"), t("routeInternetTrafficForDevices")],
  ] as const;
  return <div className={layout.fields}>
    <div>
      {features.map(([key, Icon, label, hint]) => <label key={key} className={layout.feature}>
        <Icon /><span className={layout.grow}><strong>{label}</strong><small id={key + "-hint"}>{hint}</small></span>
        <Switch name={key} aria-label={label} aria-describedby={key + "-hint"} disabled={disabled} checked={initial.capabilities[key]}
          onCheckedChange={on => changeCapability(key, on)} />
      </label>)}
    </div>
    <h3>{t("allowedProtocols")}</h3>
    <div className={layout.row}>
      {protocols.map(protocol => <Label key={protocol} className="min-h-7.5">
        <Checkbox name="transports" value={protocol} disabled={disabled} checked={initial.transports.includes(protocol)}
          onCheckedChange={on => changeTransports(protocols.filter(item =>
            item === protocol ? on : initial.transports.includes(item)))} />
        {protocol.toUpperCase()}
      </Label>)}
    </div>
    {!initial.transports.length && <small>{t("blockedTunnelsHint")}</small>}
  </div>;
}

export function DeploySatellite({ node, close }: { node?: Satellite; close: () => void }) {
  const { data, request, refresh, show, can } = useBoard();
  const t = useText();
  const [plan, setPlan] = useState<DeployPlan>();
  const ttl = data.settings.max_enrollment_key_ttl_secs;
  const urls = enrollmentUrls(data.endpoints);
  const [options, setOptions] = useState<Pick<Satellite, "capabilities" | "transports">>({
    capabilities: node?.capabilities ?? defaults,
    transports: protocols.filter(p => (node?.transports ?? data.settings.default_transports).includes(p)),
  });
  async function generate(form: FormData) {
    const result = await request<DeployPlan>("/satellites/deploy-plan", { body: {
      ...options, name: value(form, "name"), region: value(form, "region"), network: value(form, "network"),
      create_key: true, server_url: value(form, "server"), grpc_url: value(form, "grpc"),
      listen: value(form, "listen"), advertise: value(form, "advertise") || undefined,
    } });
    setPlan(result);
    await refresh();
  }
  return <Modal title={t("deploySatellite")} close={close} wide>
    {plan ? <>
      <p>{t("keyExpiry", { time: dateTime(plan.expires_at) })}</p>
      <h3>Docker Compose YAML</h3><CopyValue text={plan.compose_yaml} />
      <h3>Linux CLI</h3><CopyValue text={plan.cli_command} />
    </> : !data.networks.length ? <Empty title={t("deploymentNeedsNetwork")}>
      {can("networks:read") && <Button onClick={() => { close(); show("networks"); }}>{t("network")}</Button>}
    </Empty> : <ActionForm label={t("generateDeploymentCommands")} cancel={close} run={generate}>
      <Label>{t("network")}<Select name="network" defaultValue={node?.memberships[0]?.network} options={data.networks} /></Label>
      <div className={layout.split}>
        <Label>{t("nodeName")}<Input name="name" required defaultValue={node && deviceHostname(node)} /></Label>
        <Label>{t("region")}<Input name="region" defaultValue={node?.region} /></Label>
        <Label>{t("managementUrl")}<Input type="url" required name="server" defaultValue={urls.server} /></Label>
        <Label>{t("controlUrl")}<Input type="url" name="grpc" required defaultValue={urls.grpc} /></Label>
        <Label>{t("listenAddress")}<Input name="listen" required defaultValue="0.0.0.0:31000" /></Label>
        <Label>{t("advertiseEndpoint")}<Input name="advertise" placeholder="203.0.113.10:31000" /></Label>
      </div>
      <Options initial={options}
        changeCapability={(key, on) => setOptions({ ...options, capabilities: { ...options.capabilities, [key]: on } })}
        changeTransports={transports => setOptions({ ...options, transports })} />
      <p className="text-sm text-secondary-foreground">
        {t("satelliteKeyNote", { duration: ttl >= 3600 ? t("oneHour") : t("countSeconds", { count: ttl }) })}
      </p>
    </ActionForm>}
  </Modal>;
}

function EdgePanel({ node, close }: { node: Satellite; close: () => void }) {
  const { request, refresh, can, canDeploy, notify } = useBoard();
  const t = useText();
  const [draft, setDraft] = useState<Partial<Pick<Satellite, "region" | "note" | "compliant" | "transports">>>({});
  const [featuresDraft, setFeaturesDraft] = useState<Partial<Satellite["capabilities"]>>({});
  const options = {
    capabilities: { ...node.capabilities, ...featuresDraft },
    transports: draft.transports ?? node.transports,
  };
  const [endpoint, setEndpoint] = useState<string>();
  const [panel, open] = useState("");
  const writable = can("satellites:write");
  const gateway = options.capabilities.gateway || node.capabilities.gateway || !!node.wireguard_endpoint;
  const editEndpoint = gateway && can("satellites:admin");
  const endpointChanged = editEndpoint && endpoint !== undefined && endpoint.trim() !== (node.wireguard_endpoint ?? "");
  const publicKey = <div className="grid min-w-0 gap-2">
    <h3>{t("wireguardPublicKey")}</h3>
    {node.wireguard_public_key ? <CopyValue text={node.wireguard_public_key} /> : <small>{t("wireguardNotReported")}</small>}
  </div>;
  const bandwidth = useBandwidth(node, !writable);
  const path = `/satellites/${node.id}`;
  const overview = <div className={layout.fields}>
    <TelemetryChart className="grid gap-5" satelliteId={node.id} />
    <dl className={layout.properties}>
      <dt>{t("publicEndpoint")}</dt><dd>{node.endpoint || "—"}</dd>
      {(node.capabilities.gateway || node.wireguard_endpoint) && <>
        <dt>{t("wireguardEndpoint")}</dt><dd className="wrap-anywhere">{node.wireguard_endpoint || "—"}</dd>
      </>}
      <dt>{t("virtualAddress")}</dt><dd>{node.memberships.map(m => m.address).join(", ")}</dd>
      <dt>{t("client")}</dt><dd>{node.os} · <ClientVersion node={node} /></dd>
      <dt>{t("lastSeen")}</dt><dd>{dateTime(node.last_seen)}</dd>
      <CertificateExpiry device={node} />
      {!!node.qos_throttled && <><dt>{t("qosThrottled")}</dt><dd className="tabular-nums">{node.qos_throttled}</dd></>}
    </dl>
    {(node.capabilities.gateway || node.wireguard_endpoint) && publicKey}
    {bandwidth.fields}
    <Label>{t("region")}<Input name="region" readOnly={!writable} value={draft.region ?? node.region}
      onChange={e => setDraft({ ...draft, region: e.target.value })} /></Label>
    <Label>{t("note")}<Textarea name="note" spellCheck readOnly={!writable} value={draft.note ?? node.note}
      onChange={e => setDraft({ ...draft, note: e.target.value })} /></Label>
  </div>;
  const features = <>
    <Options initial={options} disabled={!writable}
      changeCapability={(key, on) => setFeaturesDraft({ ...featuresDraft, [key]: on })}
      changeTransports={transports => setDraft({ ...draft, transports })} />
    {gateway && <>
      <Label>{t("wireguardEndpoint")}
        <Input name="wireguard_endpoint" className="tabular-nums" readOnly={!editEndpoint}
          placeholder="wg.example.com:51820" value={endpoint ?? node.wireguard_endpoint ?? ""}
          onChange={event => setEndpoint(event.target.value)} />
      </Label>
      {publicKey}
    </>}
    <Label className={layout.feature}><span className={layout.grow}>{t("compliantDevice")}</span>
      <Switch name="compliant" checked={draft.compliant ?? node.compliant} disabled={!writable}
        onCheckedChange={compliant => setDraft({ ...draft, compliant })} /></Label>
  </>;
  const operations = <div className={layout.fields}>
    <DeviceName device={node} />
    <CopyValue text={node.id} />
    {!node.online && <p>{t("heartbeatMissing")}</p>}
    {canDeploy && <Button onClick={() => open("deploy")}>{t("generateDeploymentCommands")}</Button>}
    <DeviceActions device={node} close={close} />
    {can("satellites:admin") && <Button variant="outline" className="text-danger" onClick={() => open("demote")}>{t("demoteToDevice")}</Button>}
  </div>;
  async function saveNode() {
    await request(path, { method: "PUT", body: {
      ...(writable && { ...draft, ...bandwidth.limits }),
      ...(writable && Object.keys(featuresDraft).length > 0 && { capabilities: options.capabilities }),
      ...(endpointChanged && { wireguard_endpoint: endpoint.trim() || null }),
    } });
    await refresh();
    setDraft({});
    setFeaturesDraft({});
    setEndpoint(undefined);
    bandwidth.reset();
    open("");
    notify(t("deviceUpdated"));
  }
  const edit = (content: ReactNode, admin = false) => <ActionForm label={writable || admin ? t("saveChanges") : t("readOnly")}
    disabled={!writable && !(admin && endpointChanged)} cancel={close} run={async () => {
      if (node.transports.length > 0 && options.transports.length === 0) {
        open("block-tunnels");
        return;
      }
      await saveNode();
    }}>{content}</ActionForm>;
  return <Sheet title={node.name} close={close}>
    <div className={layout.row}><Online node={node} />{node.region}<code translate="no">{node.endpoint || "—"}</code></div>
    <Tabs label={node.name} items={[
      { id: "overview", label: t("overview"), content: edit(overview) },
      { id: "options", label: t("capabilitiesProtocols"), content: edit(features, editEndpoint) },
      { id: "routes", label: t("routes"), content: <div className={layout.fields}>
        <IdentityTags device={node} />
        <NodeServices node={node} />
      </div> },
      { id: "ops", label: t("operations"), content: operations },
    ]} />
    {panel === "deploy" && <DeploySatellite node={node} close={() => open("")} />}
    {panel === "block-tunnels" && <Modal title={t("blockAllTunnels")} close={() => open("")}>
      <ActionForm danger label={t("confirm")} cancel={() => open("")} run={saveNode}>
        <p>{node.name}</p>
        <p>{t("blockAllTunnelsConfirm")}</p>
      </ActionForm>
    </Modal>}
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

export function EdgeNodes({ initialId = "", clearTarget }: NodeTarget) {
  const { data, canDeploy, deploy } = useBoard();
  const t = useText();
  const [selected, select] = useState(initialId);
  const nodes = data.satellites;
  const current = nodes.find(node => node.id === selected);
  const counters = [
    [t("online"), `${data.summary.satellites_online} / ${nodes.length}`],
    [t("relay"), nodes.filter(n => n.capabilities.relay).length],
    ["P2P", nodes.filter(n => n.capabilities.p2p).length],
    [t("gatewaysExits"), nodes.filter(n => n.capabilities.gateway || n.capabilities.exit).length],
  ] as const;
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("satellites")}</h1><Badge>{nodes.length}</Badge>
      {canDeploy && <Button className="ml-auto" onClick={deploy}><Plus />{t("deploySatellite")}</Button>}
    </div>
    <div className="mb-4 flex flex-wrap gap-x-5 gap-y-1 text-sm text-secondary-foreground tabular-nums">
      {counters.map(([label, count]) => <span key={label}>{label} <strong>{count}</strong></span>)}
    </div>
    <ListTable items={nodes} empty={t("addSatelliteHint")} searchLabel={t("searchNodesRegionsOrAddresses")}
      search={node => [node.name, node.hostname, node.region, node.endpoint, ...node.memberships.map(m => m.address)].join(" ")}
      headers={[t("nodeRegion"), t("capabilities"), t("protocol"), t("publicEndpoint"),
        t("virtualAddress"), t("status"), t("actions")]}
      filters={[
        { label: t("role"), all: t("allRoles"), options: capabilities.map(id => ({ id, name: t(id) })),
          matches: (node, role) => capabilities.some(key => key === role && node.capabilities[key]) },
        { label: t("status"), all: t("allStatuses"),
          options: ["online", "offline"].map(id => ({ id, name: statusText(t, id) })),
          matches: (node, status) => node.online === (status === "online") },
        { label: t("region"), all: t("allRegions"),
          options: Array.from(new Set(nodes.map(n => n.region).filter(Boolean)), id => ({ id, name: id })),
          matches: (node, region) => node.region === region },
        { label: t("protocol"), all: t("allProtocols"), options: protocols.map(id => ({ id, name: id.toUpperCase() })),
          matches: (node, protocol) => node.transports.some(item => item === protocol) },
      ]}>
      {node => <tr key={node.id} onClick={() => select(node.id)} aria-selected={node.id === selected}>
        <td><div className={layout.identity + " min-w-44"}>
          <span className={layout.iconTile}><Server /></span>
          <div><strong translate="no">{node.name}</strong>
            <small className="mt-1">{node.region || "—"} · <ClientVersion node={node} /></small>
          </div>
        </div></td>
        <td><div className="flex flex-wrap gap-1">{capabilities.filter(key => node.capabilities[key])
          .map(key => <Badge className={layout.tag} key={key}>{t(key)}</Badge>)}</div></td>
        <td translate="no"><code>{protocols.filter(item => node.transports.includes(item)).join(" · ").toUpperCase() || "—"}</code></td>
        <td><code translate="no">{node.endpoint || "—"}</code></td>
        <td translate="no"><VirtualAddresses device={node} /></td>
        <td><div className="flex flex-col items-start gap-1"><Online node={node} /><EdgeVitals node={node} /></div></td>
        <td><Button variant="ghost" size="icon" onClick={event => { event.stopPropagation(); select(node.id); }}
          aria-label={t("nodeDetails", { name: node.name })}><Ellipsis /></Button></td>
      </tr>}
    </ListTable>
    {current && <EdgePanel key={current.id} node={current} close={() => {
      select("");
      if (initialId) clearTarget?.();
    }} />}
  </>;
}
