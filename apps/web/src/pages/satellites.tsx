import * as layout from "@/components/shared/layout";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useState, type ReactNode } from "react";
import {
  ArrowLeftRight, Ellipsis, Globe, Router, Waypoints,
} from "lucide-react";
import { enrollmentUrls, protocols, type DeployPlan, type Device, type Satellite } from "@/lib/api";
import { NodeServices } from "./resources";
import { DeviceActions, IdentityTags, VirtualAddresses } from "@/components/shared/device-actions";
import { CopyValue } from "@/components/shared/auth";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Sheet } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { ListTable } from "@/components/shared/list-table";
import { TelemetryChart } from "@/components/shared/charts";
import { Tabs } from "@/components/ui/tabs";
import { statusText } from "@/i18n";
import { ActionForm, dateTime, Empty, Modal, useBandwidth, useBoard, useText, value } from "@/components/shared/ui";

const capabilities = ["relay", "p2p", "gateway", "exit"] as const;
const defaults = { relay: true, p2p: true, gateway: false, exit: false };

export function Online({ node }: { node: Pick<Device, "status" | "online"> }) {
  const t = useText();
  const state = node.status === "active" ? (node.online ? "online" : "offline") : node.status;
  return <span className="inline-flex items-center gap-2 whitespace-nowrap">
    <span aria-hidden="true" className={layout.statusDot(state === "online")} />{statusText(t, state)}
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
  return <div className={layout.fields}>
    <div>
      {features.map(([key, Icon, label, hint]) => <label key={key} className={layout.feature}>
        <Icon /><span className={layout.grow}><strong>{label}</strong><small id={key + "-hint"}>{hint}</small></span>
        <Switch name={key} aria-label={label} aria-describedby={key + "-hint"} disabled={disabled} checked={initial.capabilities[key]}
          onCheckedChange={on => change({ ...initial, capabilities: { ...initial.capabilities, [key]: on } })} />
      </label>)}
    </div>
    <h3>{t("allowedProtocols")}</h3>
    <div className={layout.row}>
      {protocols.map(protocol => <Label key={protocol} className="min-h-7.5">
        <Checkbox name="transports" value={protocol} disabled={disabled} checked={initial.transports.includes(protocol)}
          onCheckedChange={on => change({ ...initial, transports: protocols.filter(item =>
            item === protocol ? on : initial.transports.includes(item)) })} />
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
        <Label>{t("nodeName")}<Input name="name" required defaultValue={node?.name} /></Label>
        <Label>{t("region")}<Input name="region" defaultValue={node?.region} /></Label>
        <Label>{t("managementUrl")}<Input type="url" required name="server" defaultValue={urls.server} /></Label>
        <Label>{t("controlUrl")}<Input type="url" name="grpc" required defaultValue={urls.grpc} /></Label>
        <Label>{t("listenAddress")}<Input name="listen" required defaultValue="0.0.0.0:31000" /></Label>
        <Label>{t("advertiseEndpoint")}<Input name="advertise" placeholder="203.0.113.10:31000" /></Label>
      </div>
      <Options initial={options} change={setOptions} />
      <p className="text-sm text-secondary-foreground">
        {t("satelliteKeyNote", { duration: ttl >= 3600 ? t("oneHour") : t("countSeconds", { count: ttl }) })}
      </p>
    </ActionForm>}
  </Modal>;
}

export function EdgePanel({ node, close }: { node: Satellite; close: () => void }) {
  const { request, refresh, can, canDeploy, notify } = useBoard();
  const t = useText();
  const [region, setRegion] = useState(node.region);
  const [note, setNote] = useState(node.note);
  const [compliant, setCompliant] = useState(node.compliant);
  const [options, setOptions] = useState({ capabilities: node.capabilities, transports: node.transports });
  const [panel, open] = useState("");
  const writable = can("satellites:write");
  const bandwidth = useBandwidth(node, !writable);
  const path = `/satellites/${node.id}`;
  const overview = <div className={layout.fields}>
    <TelemetryChart className="grid gap-5" satelliteId={node.id} />
    <dl className={layout.properties}>
      <dt>{t("publicEndpoint")}</dt><dd>{node.endpoint || "—"}</dd>
      <dt>{t("virtualAddress")}</dt><dd>{node.memberships.map(m => m.address).join(", ")}</dd>
      <dt>{t("client")}</dt><dd>{node.os} · {node.version}</dd>
      <dt>{t("lastSeen")}</dt><dd>{dateTime(node.last_seen)}</dd>
      {!!node.qos_throttled && <><dt>{t("qosThrottled")}</dt><dd className="tabular-nums">{node.qos_throttled}</dd></>}
    </dl>
    {bandwidth.fields}
    <Label>{t("region")}<Input name="region" readOnly={!writable} value={region} onChange={e => setRegion(e.target.value)} /></Label>
    <Label>{t("note")}<Textarea name="note" spellCheck readOnly={!writable} value={note} onChange={e => setNote(e.target.value)} /></Label>
  </div>;
  const features = <>
    <Options initial={options} change={setOptions} disabled={!writable} />
    <Label className={layout.feature}><span className={layout.grow}>{t("compliantDevice")}</span>
      <Switch name="compliant" checked={compliant} onCheckedChange={setCompliant} disabled={!writable} /></Label>
  </>;
  const operations = <div className={layout.fields}>
    <CopyValue text={node.id} />
    {!node.online && <p>{t("heartbeatMissing")}</p>}
    {canDeploy && <Button onClick={() => open("deploy")}>{t("generateDeploymentCommands")}</Button>}
    <DeviceActions device={node} close={close} />
    {can("satellites:admin") && <Button variant="outline" className="text-danger" onClick={() => open("demote")}>{t("demoteToDevice")}</Button>}
  </div>;
  async function saveNode() {
    await request(path, { method: "PUT", body: { region, note, compliant, ...options, ...bandwidth.limits } });
    await refresh();
    bandwidth.reset();
    open("");
    notify(t("deviceUpdated"));
  }
  const edit = (content: ReactNode) => <ActionForm label={writable ? t("saveChanges") : t("readOnly")}
    disabled={!writable} cancel={close} run={async () => {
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
      { id: "options", label: t("capabilitiesProtocols"), content: edit(features) },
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

export function EdgeNodes() {
  const { data } = useBoard();
  const t = useText();
  const [selected, select] = useState("");
  const nodes = data.satellites;
  const current = nodes.find(node => node.id === selected);
  const counters = [
    [t("online"), `${data.summary.satellites_online} / ${nodes.length}`],
    [t("relay"), nodes.filter(n => n.capabilities.relay).length],
    ["P2P", nodes.filter(n => n.capabilities.p2p).length],
    [t("gatewaysExits"), nodes.filter(n => n.capabilities.gateway || n.capabilities.exit).length],
  ] as const;
  return <>
    <div className="mb-4 flex flex-wrap gap-x-5 gap-y-1 text-sm text-secondary-foreground tabular-nums">
      {counters.map(([label, count]) => <span key={label}>{label} <strong>{count}</strong></span>)}
    </div>
    <ListTable items={nodes} empty={t("addSatelliteHint")} searchLabel={t("searchNodesRegionsOrAddresses")}
      search={node => [node.name, node.region, node.endpoint, ...node.memberships.map(m => m.address)].join(" ")}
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
        <td><strong translate="no">{node.name}</strong><small className="mt-0.5">{node.region || "—"}</small></td>
        <td><div className="flex flex-wrap gap-1">{capabilities.filter(key => node.capabilities[key])
          .map(key => <Badge key={key}>{t(key)}</Badge>)}</div></td>
        <td translate="no"><code>{protocols.filter(item => node.transports.includes(item)).join(" · ").toUpperCase() || "—"}</code></td>
        <td><code translate="no">{node.endpoint || "—"}</code></td>
        <td translate="no"><VirtualAddresses device={node} /></td>
        <td><Online node={node} /></td>
        <td><Button variant="ghost" size="icon" onClick={event => { event.stopPropagation(); select(node.id); }}
          aria-label={t("nodeDetails", { name: node.name })}><Ellipsis /></Button></td>
      </tr>}
    </ListTable>
    {current && <EdgePanel node={current} close={() => select("")} />}
  </>;
}
