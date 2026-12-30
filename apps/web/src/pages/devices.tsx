import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { BatchActions, ListTable } from "@/components/shared/list-table";
import { Badge } from "@/components/ui/badge";
import { Sheet } from "@/components/ui/sheet";
import { DeviceSummary } from "./dashboard";
import { NodeServices } from "./resources";
import { Explain } from "./policies";
import { Tabs } from "@/components/ui/tabs";
import { ClientVersion, EdgeNodes, EdgePanel, EdgeVitals, Online } from "./satellites";
import { receiptReason, statusText } from "@/i18n";
import { DropdownMenu } from "@/components/ui/dropdown";
import { useEffect, useState } from "react";
import {
  ChevronDown, CircleCheck, CircleX, Download, KeyRound, Laptop, Server, Network as NetworkIcon,
  Monitor, PanelsTopLeft, Plus, QrCode, RefreshCw, Shield, Smartphone, SquareTerminal, TabletSmartphone, TriangleAlert,
} from "lucide-react";
import { enrollmentUrls, isWireGuard, protocols, type Device, type DeviceDiagnostics, type Network, type Progress, type Satellite } from "@/lib/api";
import { Action, ActionForm, ActionSwitch, Alert, dateTime, errorText, Modal, useBandwidth, useBoard, useText, value } from "@/components/shared/ui";
import { CertificateExpiry, DeviceActions, DevicePosture, IdentityTags, Pending, VirtualAddresses } from "@/components/shared/device-actions";
import { CopyValue } from "@/components/shared/auth";
import { Qr } from "@/components/shared/qr";
import { ProvisionWireGuard, WireGuardDetails } from "@/components/shared/wireguard";

function ConnectClient({ close }: { close: () => void }) {
  const { data, request } = useBoard();
  const t = useText();
  const server = enrollmentUrls(data.endpoints).server;
  const link = `meshtern://connect?server=${encodeURIComponent(server)}`;
  return <Modal title={t("connectClient")} close={close}>
    <Qr value={link} label={t("scanClient")} />
    <div className="grid min-w-0 gap-3">
      <CopyValue text={server} label={t("copyServerUrl")} />
      <CopyValue text={link} label={t("copyClientLink")} />
    </div>
    {data.actor.role !== "support" && <div className={layout.row + " border-t pt-4"}>
      <small className={layout.grow}>{t("selfSignedCa")}</small>
      <Action run={() => request("/settings/ca.pem", { download: "ca.pem" })}>
        <Download />{t("downloadCa")}
      </Action>
    </div>}
  </Modal>;
}

function DiagnosticResults({ result }: { result: DeviceDiagnostics }) {
  const t = useText();
  const checks = {
    control: [t("controlConnection"), result.status === "active" ? t("heartbeatMissing") : t("inactiveNodeHint")],
    policy_sync: [t("policySync"), t("policySyncHint", { lag: result.sync_lag, pending: result.pending_deliveries })],
    transports: [t("tunnelProtocols"), t("transportsHint")],
    relay_fallback: [t("relayFallback"), t("relayFallbackHint")],
    compliance: [t("nodeCompliance"), t("complianceHint")],
  };
  const states = {
    ok: [CircleCheck, "text-ok", t("checkPassed")],
    warn: [TriangleAlert, "text-(--status-warn)", t("checkWarning")],
    fail: [CircleX, "text-danger", t("failed")],
  } as const;
  return <>
    <ul className="grid gap-2">
      {result.checks.map(check => {
        const [label, hint] = checks[check.id];
        const [Icon, color, status] = states[check.status];
        return <li key={check.id} className="flex items-start gap-2">
          <Icon aria-hidden="true" className={color + " mt-0.5"} />
          <div><span className="sr-only">{status} · </span>{label}
            {check.status !== "ok" && <small>{hint}</small>}
          </div>
        </li>;
      })}
    </ul>
    <dl className={layout.properties + " rounded-md bg-muted p-3 text-[13px] tabular-nums"}>
      <dt>{t("status")}</dt><dd><Online node={result} /></dd>
      <dt>{t("heartbeatAge")}</dt><dd>{result.last_seen_age_ms == null ? "—"
        : t("countSeconds", { count: Math.floor(result.last_seen_age_ms / 1000) })}</dd>
      <dt>{t("policySync")}</dt><dd>{result.target_rev ? `${result.applied_rev ?? "—"} / ${result.target_rev}` : "—"}</dd>
      <dt>{t("allowedProtocols")}</dt><dd>{result.transports.join(" · ").toUpperCase() || "—"}</dd>
      <dt>{t("observedEndpoint")}</dt><dd><code>{result.endpoint ?? "—"}</code></dd>
      <dt>{t("onlineRelays")}</dt><dd>{result.online_relays}</dd>
      <dt>{t("qosThrottled")}</dt><dd>{result.qos_throttled}</dd>
    </dl>
    {result.failed_deliveries.length > 0 && <div className="grid gap-2">
      <strong>{t("recentSyncFailures")}</strong>
      {result.failed_deliveries.map(item => <div key={`${item.operation_id}:${item.network_id ?? ""}`}>
        <code>#{item.rev}</code> · {receiptReason(t, item.reason)}
        <small className="tabular-nums">{dateTime(item.at)}</small>
      </div>)}
    </div>}
  </>;
}

function LiveDiagnostics({ id }: { id: string }) {
  const { request } = useBoard();
  const t = useText();
  const [run, setRun] = useState(0);
  const [result, setResult] = useState<DeviceDiagnostics>();
  const [error, setError] = useState("");
  const busy = !result && !error;
  useEffect(() => {
    const controller = new AbortController();
    setResult(undefined);
    setError("");
    request<DeviceDiagnostics>(`/devices/${id}/diagnostics`, { signal: controller.signal }).then(setResult).catch(failure => {
      if (!controller.signal.aborted) setError(errorText(t, failure));
    });
    return () => controller.abort();
  }, [request, id, run, t]);
  return <section aria-label={t("liveDiagnostics")} aria-busy={busy} className={layout.fields}>
    <div className={layout.row}>
      <h3>{t("liveDiagnostics")}</h3>
      <Button className="ml-auto" variant="outline" size="sm" disabled={busy} onClick={() => setRun(run + 1)}>
        <RefreshCw className={busy ? "motion-safe:animate-spin" : ""} />{t("rerunDiagnostics")}
      </Button>
    </div>
    <Alert message={error} />
    {result && <DiagnosticResults result={result} />}
  </section>;
}

function DevicePanel({ device, close }: { device: Device; close: () => void }) {
  const { data, request, can, track } = useBoard();
  const t = useText();
  const wireguard = isWireGuard(device);
  const writable = can("devices:write") && device.status === "active";
  const bandwidth = useBandwidth(device, !writable);
  const account = (id: string | null) => data.accounts.find(user => user.id === id)?.login ?? id ?? "—";
  const overview = <div className={layout.fields}>
    <CopyValue text={device.id} />
    <dl className={layout.properties}>
      <dt>{device.tags.some(tag => tag.startsWith("tag:")) ? t("registrant") : t("account")}</dt><dd>{account(device.owner)}</dd>
      {!wireguard && <>
        <dt>{t("os")}</dt><dd>{device.os}</dd>
        <dt>{t("client")}</dt><dd><ClientVersion node={device} /></dd>
        <dt>{t("keyVersion")}</dt><dd>{device.binding}</dd>
        <CertificateExpiry device={device} />
        <dt>{t("lastSeen")}</dt><dd>{dateTime(device.last_seen)}</dd>
      </>}
      <dt>{t("approvedBy")}</dt>
      <dd>{device.approver === "auto" ? t("automatic") : account(device.approver)}</dd>
      {!!device.qos_throttled && <><dt>{t("qosThrottled")}</dt><dd className="tabular-nums">{device.qos_throttled}</dd></>}
    </dl>
    {wireguard && device.status !== "revoked" && data.actor.role !== "support" && <WireGuardDetails device={device} />}
    <DeviceActions device={device} close={close} showPosture={false} showIdentity={false} />
  </div>;
  const config = <div className={layout.fields}>
    {writable ? <ActionForm label={t("saveLimits")} disabled={!bandwidth.edited} run={async () => {
      const result = await request<Progress>(`/devices/${device.id}/posture`, { method: "PUT", body: bandwidth.limits });
      await track(result, t("limitsSaved"));
      bandwidth.reset();
    }}>{bandwidth.fields}</ActionForm> : bandwidth.fields}
    {(device.os === "linux" || device.os === "windows") && <label className={layout.feature + " border-t"}>
      <span className={layout.grow}>
        <strong>{t("subnetRouter")}</strong>
        <small className="mt-1">{t("subnetRouterHint")}</small>
      </span>
      <ActionSwitch label={t("subnetRouter")} checked={device.subnet_router}
        disabled={!writable}
        run={async subnet_router => {
          const result = await request<Progress>(`/devices/${device.id}/posture`, { method: "PUT", body: { subnet_router } });
          await track(result, t("subnetUpdated"));
        }} />
    </label>}
    <NodeServices node={device} />
    <IdentityTags device={device} />
    <DevicePosture device={device} />
  </div>;
  const tabs = [
    { id: "overview", label: t("overview"), content: overview },
    { id: "config", label: t("configAndLimits"), content: config },
  ];
  const explain = can("policies:read") && device.memberships.length > 0;
  const liveDiagnostics = !wireguard && can("devices:read");
  if (liveDiagnostics || explain) {
    tabs.push({ id: "diagnostics", label: t("diagnostics"), content: <div className={layout.fields}>
      {liveDiagnostics && <LiveDiagnostics id={device.id} />}
      {explain && <section className={layout.fields + " border-t pt-4"} aria-label={t("staticPolicyCheck")}>
        <h3>{t("staticPolicyCheck")}</h3>
        <Explain key={data.policy_rev} source={device} />
      </section>}
    </div> });
  }
  return <Sheet title={device.name} close={close}>
    <div className={layout.row}>
      <Online node={device} />
      {wireguard ? <Badge className={layout.tag}>WireGuard</Badge>
        : <span className="text-sm text-secondary-foreground" translate="no">{device.os} · {device.client_version ?? device.version}</span>}
      {device.memberships[0] && <code className="ml-auto" translate="no">{device.memberships[0].address}</code>}
    </div>
    <Tabs label={device.name} items={tabs} />
  </Sheet>;
}

export function Devices({ initialTab, initialId }: { initialTab?: string; initialId?: string }) {
  const { data, can, canEnroll, enroll, canDeploy, deploy, show } = useBoard();
  const [connecting, setConnecting] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const t = useText();
  const filters = [{ id: "all", label: t("allDevices"), content: <DeviceTable initialId={initialId} /> }];
  if (can("satellites:read")) filters.push({ id: "edges", label: t("satellites"), content: <EdgeNodes /> });
  if (can("devices:read")) filters.push({
    id: "pending", label: t("pendingDevices") + " · " + data.pending.length, content: <Pending />,
  });
  const addItems = [
    { id: "connect", icon: QrCode, label: t("connectClient"), run: () => setConnecting(true) },
    ...(canEnroll ? [{ id: "enroll", icon: KeyRound, label: t("enrollDevices"), run: enroll }] : []),
    ...(can("devices:admin") ? [{ id: "wireguard", icon: Shield, label: t("wireguardClient"), run: () => setProvisioning(true) }] : []),
    ...(canDeploy ? [{ id: "deploy", icon: Server, label: t("deploySatellite"), run: deploy }] : []),
  ];
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("devices")}</h1><Badge>{data.summary.devices_total + data.summary.satellites_total}</Badge>
      <div className={layout.row + " ml-auto"}>
        {addItems.length === 1
          ? <Button onClick={addItems[0].run}><QrCode />{addItems[0].label}</Button>
          : <DropdownMenu variant="default" className="group" label={t("addDevice")}
            trigger={<><Plus />{t("addDevice")}<ChevronDown className="motion-safe:transition-transform motion-safe:duration-150 group-aria-expanded:rotate-180" /></>}>
            {addItems.map(({ id, icon: Icon, label, run }) =>
              <Button key={id} role="menuitem" tabIndex={-1} variant="ghost" onClick={run}><Icon />{label}</Button>)}
          </DropdownMenu>}
      </div>
    </div>
    {connecting && <ConnectClient close={() => setConnecting(false)} />}
    {provisioning && <ProvisionWireGuard close={() => setProvisioning(false)} />}
    <DeviceSummary />
    <Tabs items={filters} label={t("devices")} initialTab={initialTab === "devices" ? "all" : initialTab}
      onChange={tab => show(tab === "edges" || tab === "pending" ? tab : "devices")} />
  </>;
}

function PlatformIcon({ os }: { os: string }) {
  switch (os.toLowerCase()) {
    case "linux": return <SquareTerminal />;
    case "windows": return <PanelsTopLeft />;
    case "android": return <Smartphone />;
    case "darwin":
    case "macos": return <Monitor />;
    case "ios": return <TabletSmartphone />;
    default: return <Laptop />;
  }
}

function ProtocolBadges({ transports }: { transports: string[] }) {
  const visible = protocols.filter(protocol => transports.includes(protocol));
  if (!visible.length) return <>—</>;
  return <div className="flex flex-wrap gap-1.5">
    {visible.map((protocol, index) => <span key={protocol} className="rounded border bg-muted/50 px-1.5 py-0.5 font-mono text-[11px]">
      {index > 0 && <span className="sr-only"> · </span>}{protocol.toUpperCase()}
    </span>)}
  </div>;
}

function DeviceTable({ initialId = "" }: { initialId?: string }) {
  const { data, can } = useBoard();
  const t = useText();
  const [selected, select] = useState(initialId);
  const manage = can("devices:admin");
  const membership = can("networks:write") && data.networks.length > 0;
  const devices = [...data.devices.filter(device => !device.satellite), ...data.satellites];
  const current = devices.find(device => device.id === selected);
  const owners = new Map(data.accounts.map(account => [account.id, account.login]));
  return <>
    <ListTable items={devices} empty={t("emptyDeviceSearch")} searchLabel={t("findADeviceMemberOrAddress")}
      batch={can("devices:write") && (manage || membership) && {
        label: device => device.name,
        selectable: device => !("capabilities" in device) && device.status !== "revoked",
        toolbar: (rows, clear) => {
          const networks = membership ? data.networks : [];
          const member = (device: Device | Satellite, network: Network) => device.memberships.some(m => m.network === network.id);
          const join = networks.filter(net => rows.every(device => device.status === "active" && !member(device, net)));
          const leave = networks.filter(net => rows.every(device => member(device, net)));
          return <BatchActions entity="devices" rows={rows} clear={clear} join={join} leave={leave}
            actions={manage ? ["enable", "disable", "revoke"] : []} />;
        },
      }}
      search={device => [device.name, device.os, device.id, "owner" in device ? owners.get(device.owner) : device.region, ...device.tags,
        ...device.memberships.map(member => member.address)].join(" ")}
      headers={[t("device"), t("account"), t("virtualAddress"), t("protocol"), t("status"), t("actions")]}
      filters={[
        { label: t("status"), all: t("allStatuses"),
          options: ["online", "offline", "disabled", "revoked"].map(id => ({ id, name: statusText(t, id) })),
          matches: (device, state) => device.status === "active"
            ? (device.online ? "online" : "offline") === state : device.status === state },
        { label: t("os"), all: t("allSystems"),
          options: Array.from(new Set(devices.map(d => d.os)), id => ({ id, name: id })),
          matches: (device, os) => device.os === os },
        { label: t("network"), all: t("allNetworks"), options: data.networks,
          matches: (device, network) => device.memberships.some(m => m.network === network) },
        { label: t("protocol"), all: t("allProtocols"), options: protocols.map(id => ({ id, name: id.toUpperCase() })),
          matches: (device, protocol) => device.transports.some(item => item === protocol) },
      ]}>
      {(device, checkbox, checked) => <tr key={device.id} aria-selected={checked || selected === device.id}
        className="aria-[selected=false]:hover:bg-muted/50" onClick={() => select(device.id)}>
        {checkbox}
        <td><div className={layout.identity + " min-w-44"}>
          <span className={layout.iconTile}>
            {"capabilities" in device ? <Server aria-label={t("satellites")} />
              : isWireGuard(device) ? <Shield /> : <PlatformIcon os={device.os} />}
          </span>
          <div className="min-w-0"><strong translate="no">{device.name}</strong>
            <small className="mt-1">{isWireGuard(device) ? <Badge className={layout.tag}>WireGuard</Badge>
              : <>{device.os} · <ClientVersion node={device} /></>}</small>
            {device.subnet_router && <Badge className={layout.tag}>{t("subnetRouter")}</Badge>}
          </div>
        </div></td>
        <td>{"owner" in device
          ? device.tags.some(tag => tag.startsWith("tag:")) ? t("infrastructure") : owners.get(device.owner) ?? "—"
          : t("satellites")}
          {"region" in device && <small>{device.region}</small>}
          <small className="mt-1 flex flex-wrap gap-1 empty:hidden">{device.tags
            .filter(tag => "owner" in device || tag.startsWith("tag:"))
            .map(tag => <Badge className={layout.tag} key={tag}>{tag}</Badge>)}</small></td>
        <td translate="no"><VirtualAddresses device={device} /></td>
        <td translate="no"><ProtocolBadges transports={device.transports} /></td>
        <td><div className="flex flex-col items-start gap-1">
          <Online node={device} />{"capabilities" in device && <EdgeVitals node={device} />}
        </div></td>
        <td><Button variant="outline" size="sm" onClick={event => { event.stopPropagation(); select(device.id); }}>{t("details")}</Button></td>
      </tr>}
    </ListTable>
    {current && ("capabilities" in current
      ? <EdgePanel key={current.id} node={current} close={() => select("")} />
      : <DevicePanel key={current.id} device={current} close={() => select("")} />)}
  </>;
}

function NetworkPanel({ network, blockers, close }: { network?: Network; blockers?: string[]; close: () => void }) {
  const { data, refresh, request, track, can, notify } = useBoard();
  const t = useText();
  const [group, setGroup] = useState("");
  const [previous, changePool] = useState("");
  const old = network?.pools.find(pool => pool.cidr === previous);
  const admin = can("networks:write", !network);
  async function save(form: FormData) {
    const pool = { cidr: value(form, "cidr"), group: old?.group ?? group, expand: previous || null };
    if (network) await request(`/networks/${network.id}/pools`, { body: pool });
    if (!network) await request("/networks", { body: { name: value(form, "name"), pool, initial_policy: value(form, "initial_policy") || "deny" } });
    await refresh();
    notify(t(network ? "networkUpdated" : "networkCreated"));
    close();
  }
  return <Modal title={network?.name ?? t("newNetwork")} close={close}>
    {network && <>
      <CopyValue text={network.id} />
      {!!blockers?.length && <div className="grid gap-1 tabular-nums">
        <strong>{t("networkBlocked")}</strong>
        {blockers.map(item => <small key={item}>{item}</small>)}
      </div>}
      <div className={layout.records}>
        {network.pools.map(pool => <article className={layout.record} key={pool.cidr}>
          <code className={layout.grow}>{pool.cidr}</code><span>{pool.group || t("default")}</span>
          {admin && <Button variant="outline" size="sm" onClick={() => changePool(pool.cidr)}>{t("expand")}</Button>}
        </article>)}
      </div>
    </>}
    {admin && <ActionForm run={save} cancel={close} key={previous}
      label={!network ? t("createNetwork") : previous ? t("expand") : t("addPool")}>
      {!network && <Label>{t("networkName")}<Input required name="name" /></Label>}
      {!network && <Label>{t("initialPolicy")}
        <Select name="initial_policy" disabled={!can("policies:write", true) || !can("policies:deploy")} options={[
          { id: "deny", name: t("defaultDeny") }, { id: "self", name: t("self") }, { id: "mesh", name: t("mesh") },
        ]} />
      </Label>}
      <Label>{previous ? t("newPrefixMustContain") + previous : t("ipv4Pool")}
        <Input name="cidr" required placeholder="100.78.0.0/24" /></Label>
      {!previous && <Label>{t("allocateTo")}
        <Select name="group" value={group} onValueChange={setGroup} clearLabel={t("default")}
          options={data.groups.map(item => ({ id: item.name, name: item.name }))} />
      </Label>}
      {previous && <Button variant="link" size="sm" onClick={() => changePool("")}>
        {t("addASeparatePool")}</Button>}
    </ActionForm>}
    {can("networks:admin") && network && <details className={layout.details}>
      <summary className={layout.summary}>{t("approveAddressTransfer")}</summary>
      <ActionForm run={async form => {
        const result = await request<Progress>(`/networks/${network.id}/migrate`, {
          body: { address: value(form, "address"), previous: value(form, "old"), replacement: value(form, "new") },
        });
        close();
        if (result.required_executors) return track(result);
        await refresh();
      }} label={t("transferAddress")}>
        <Label>{t("previousDeviceId")}<Input name="old" required /></Label>
        <Label>{t("reservedAddress")}<Input name="address" required /></Label>
        <Label>{t("replacementDevice")}<Select name="new" required
          options={data.devices.filter(device => device.status === "active")} /></Label>
        <small>{t("transferRequirements")}</small>
      </ActionForm>
    </details>}
  </Modal>;
}

export function Networks({ initialId = "" }: { initialId?: string }) {
  const { data, can } = useBoard();
  const t = useText();
  const [selected, select] = useState(initialId);
  const counts = new Map<string, number>();
  for (const device of data.devices) {
    for (const member of device.memberships) counts.set(member.network, (counts.get(member.network) ?? 0) + 1);
  }
  const batch = can("networks:admin", true);
  const blockers = new Map<string, string[]>();
  if (batch) for (const net of data.networks) {
    const rules = data.rules.filter(rule => rule.network === net.id ||
      rule.target.kind === "device" && rule.target.network === net.id);
    const resources = data.resources.filter(resource => resource.network === net.id);
    const groups = data.groups.filter(group => group.policy.networks.includes(net.id));
    const credentials = data.credentials?.filter(key => !key.disabled && key.remaining > 0 &&
      key.expires > Date.now() && key.networks.includes(net.id));
    const scoped = data.accounts.some(account => account.scope.includes(net.id) || account.resource_scopes.networks.includes(net.id)) ||
      data.roles?.some(role => role.resource_scopes.networks.includes(net.id));
    const delegated = data.delegations?.some(grant => !grant.revoked && grant.expires > Date.now() && grant.scopes.includes(net.id));
    const dependencies = [
      counts.has(net.id) ? t("devices") + " · " + counts.get(net.id) : "",
      rules.length ? t("accessRules") + " · " + rules.map(rule => rule.id).join(", ") : "",
      resources.length ? t("resources") + " · " + resources.map(item => item.name).join(", ") : "",
      groups.length ? t("groups") + " · " + groups.map(group => group.name).join(", ") : "",
      credentials?.length ? t("enrollmentKeys") + " · " + credentials.length : "",
      scoped ? t("rbac") : "", delegated ? t("supportGrants") : "",
    ].filter(Boolean);
    if (dependencies.length) blockers.set(net.id, dependencies);
  }
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("networks")}</h1><Badge>{data.networks.length}</Badge>
      {can("networks:write", true) && <Button className="ml-auto" onClick={() => select("new")}>
        <Plus />{t("newNetwork")}</Button>}
    </div>
    <ListTable items={data.networks} searchLabel={t("findNetworks")} empty={t("noNetworks")}
      batch={batch && {
        label: net => net.name,
        selectable: net => !blockers.has(net.id),
        toolbar: (rows, clear) => <BatchActions entity="networks" rows={rows} clear={clear} actions={["delete"]} />,
      }}
      search={net => [net.name, net.id, ...net.pools.flatMap(pool => [pool.cidr, pool.group])].join(" ")}
      headers={[t("networkName"), t("addressPools"), t("devices"), t("actions")]}
      filters={[
        { label: t("groups"), all: t("allGroups"), options: data.groups.map(g => ({ id: g.name, name: g.name })),
          matches: (net, group) => net.pools.some(pool => pool.group === group) },
        { label: t("devices"), all: t("allNetworks"), options: [
          { id: "occupied", name: t("withDevices") }, { id: "empty", name: t("withoutDevices") },
        ], matches: (net, filter) => counts.has(net.id) === (filter === "occupied") },
      ]}>
      {(net, checkbox, checked) => <tr key={net.id} aria-selected={checked || selected === net.id} onClick={() => select(net.id)}>
        {checkbox}
        <td><strong className={layout.identity}><span className={layout.iconTile}><NetworkIcon /></span>{net.name}</strong></td>
        <td>{net.pools.map(pool => <div key={pool.cidr}><code>{pool.cidr}</code> {pool.group}</div>)}</td>
        <td>{counts.get(net.id) ?? 0}</td>
        <td><Button size="sm" variant="outline">{t("addressPools")}</Button></td>
      </tr>}
    </ListTable>
    {selected && <NetworkPanel blockers={blockers.get(selected)} network={data.networks.find(item => item.id === selected)} close={() => select("")} />}
  </>;
}
