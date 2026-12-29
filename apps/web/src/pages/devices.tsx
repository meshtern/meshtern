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
import { EdgeNodes, EdgePanel, Online } from "./satellites";
import { statusText } from "@/i18n";
import { useState } from "react";
import { Download, Laptop, Server, Network as NetworkIcon, Plus, QrCode } from "lucide-react";
import { enrollmentUrls, protocols, type Device, type Network, type Progress, type Satellite } from "@/lib/api";
import { Action, ActionForm, ActionSwitch, dateTime, Modal, useBandwidth, useBoard, useText, value } from "@/components/shared/ui";
import { DeviceActions, IdentityTags, Pending } from "@/components/shared/device-actions";
import { CopyValue } from "@/components/shared/auth";
import { Qr } from "@/components/shared/qr";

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
    {data.actor.role !== "support" && <div className="row border-t pt-4">
      <small className="grow">{t("selfSignedCa")}</small>
      <Action run={() => request("/settings/ca.pem", { download: "ca.pem" })}>
        <Download />{t("downloadCa")}
      </Action>
    </div>}
  </Modal>;
}

function DevicePanel({ device, close }: { device: Device; close: () => void }) {
  const { data, request, can, refresh, track } = useBoard();
  const t = useText();
  const writable = can("devices:write") && device.status === "active";
  const bandwidth = useBandwidth(device, !writable);
  const account = (id: string | null) => data.accounts.find(user => user.id === id)?.login ?? id ?? "—";
  return <Sheet title={device.name} close={close}>
    <CopyValue text={device.id} />
    <dl className="properties">
      <dt>{device.tags.some(tag => tag.startsWith("tag:")) ? t("registrant") : t("account")}</dt><dd>{account(device.owner)}</dd>
      <dt>{t("os")}</dt><dd>{device.os}</dd>
      <dt>{t("client")}</dt><dd>{device.version}</dd>
      <dt>{t("keyVersion")}</dt><dd>{device.binding}</dd>
      <dt>{t("lastSeen")}</dt><dd>{dateTime(device.last_seen)}</dd>
      <dt>{t("approvedBy")}</dt>
      <dd>{device.approver === "auto" ? t("automatic") : account(device.approver)}</dd>
      {!!device.qos_throttled && <><dt>{t("qosThrottled")}</dt><dd className="tabular-nums">{device.qos_throttled}</dd></>}
    </dl>
    {writable ? <ActionForm label={t("saveLimits")} disabled={!bandwidth.edited} run={async () => {
      const result = await request<Progress>(`/devices/${device.id}/posture`, { method: "PUT", body: bandwidth.limits });
      close();
      track(result);
    }}>{bandwidth.fields}</ActionForm> : bandwidth.fields}
    {(device.os === "linux" || device.os === "windows") && <label className="feature border-t">
      <span className="grow">
        <strong>{t("subnetRouter")}</strong>
        <small className="mt-1">{t("subnetRouterHint")}</small>
      </span>
      <ActionSwitch label={t("subnetRouter")} checked={device.subnet_router}
        disabled={!writable}
        run={async subnet_router => {
          await request(`/devices/${device.id}/posture`, { method: "PUT", body: { subnet_router } });
          await refresh();
        }} />
    </label>}
    <IdentityTags device={device} close={close} />
    <NodeServices node={device} />
    <DeviceActions device={device} close={close} />
    {can("policies:read") && !!device.memberships.length && <details>
      <summary>{t("checkAccess")}</summary>
      <Explain source={device} />
    </details>}
  </Sheet>;
}

export function Devices({ initialTab }: { initialTab?: string }) {
  const { data, can, canEnroll, enroll, canDeploy, deploy } = useBoard();
  const [connecting, setConnecting] = useState(false);
  const t = useText();
  const filters = [{ id: "all", label: t("allDevices"), content: <DeviceTable /> }];
  if (can("satellites:read")) filters.push({ id: "edges", label: t("satellites"), content: <EdgeNodes /> });
  if (can("devices:read")) filters.push({
    id: "pending", label: t("pendingDevices") + " · " + data.pending.length, content: <Pending />,
  });
  return <>
    <div className="page-title">
      <h1>{t("devices")}</h1><Badge>{data.summary.devices_total + data.summary.satellites_total}</Badge>
      <div className="row ml-auto">
        <Button variant="outline" onClick={() => setConnecting(true)}><QrCode />{t("connectClient")}</Button>
        {canEnroll && <Button variant="outline" onClick={enroll}><Plus />{t("enrollDevices")}</Button>}
        {canDeploy && <Button onClick={deploy}><Plus />{t("deploySatellite")}</Button>}
      </div>
    </div>
    {connecting && <ConnectClient close={() => setConnecting(false)} />}
    <DeviceSummary />
    <Tabs items={filters} label={t("devices")} initialTab={initialTab} />
  </>;
}

function DeviceTable() {
  const { data, can } = useBoard();
  const t = useText();
  const [selected, select] = useState("");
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
      {(device, checkbox, checked) => <tr key={device.id} aria-selected={checked || selected === device.id} onClick={() => select(device.id)}>
        {checkbox}
        <td><div className="flex items-center gap-2">
          {"capabilities" in device ? <Server aria-label={t("satellites")} /> : <Laptop className="text-muted-foreground" />}
          <div className="min-w-0" translate="no"><strong>{device.name}</strong><small className="mt-0.5">{device.os} · {device.version}</small></div>
          {device.subnet_router && <Badge>{t("subnetRouter")}</Badge>}
        </div></td>
        <td>{"owner" in device
          ? device.tags.some(tag => tag.startsWith("tag:")) ? t("infrastructure") : owners.get(device.owner) ?? "—"
          : t("satellites")}
          <small>{device.tags.filter(tag => "owner" in device || tag.startsWith("tag:")).join(", ")}</small></td>
        <td translate="no">{device.memberships.length ? device.memberships.map(m => <code className="block" key={m.id}>{m.address}</code>) : "—"}</td>
        <td translate="no"><code>{protocols.filter(p => device.transports.includes(p)).join(" · ").toUpperCase() || "—"}</code></td>
        <td><Online node={device} /></td>
        <td><Button variant="outline" size="sm">{t("details")}</Button></td>
      </tr>}
    </ListTable>
    {current && ("capabilities" in current
      ? <EdgePanel key={current.id} node={current} close={() => select("")} />
      : <DevicePanel key={current.id} device={current} close={() => select("")} />)}
  </>;
}

function NetworkPanel({ network, close }: { network?: Network; close: () => void }) {
  const { data, refresh, request, track, can } = useBoard();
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
    close();
  }
  return <Modal title={network?.name ?? t("newNetwork")} close={close}>
    {network && <>
      <CopyValue text={network.id} />
      <div className="records">
        {network.pools.map(pool => <article key={pool.cidr}>
          <code className="grow">{pool.cidr}</code><span>{pool.group || t("default")}</span>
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
    {can("networks:admin") && network && <details>
      <summary>{t("approveAddressTransfer")}</summary>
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

export function Networks() {
  const { data, can } = useBoard();
  const t = useText();
  const [selected, select] = useState("");
  const counts = new Map<string, number>();
  for (const device of data.devices) {
    for (const member of device.memberships) counts.set(member.network, (counts.get(member.network) ?? 0) + 1);
  }
  return <>
    <div className="page-title">
      <h1>{t("networks")}</h1><Badge>{data.networks.length}</Badge>
      {can("networks:write", true) && <Button className="ml-auto" onClick={() => select("new")}>
        <Plus />{t("newNetwork")}</Button>}
    </div>
    <ListTable items={data.networks} searchLabel={t("findNetworks")} empty={t("noNetworks")}
      batch={can("networks:admin", true) && {
        label: net => net.name,
        selectable: net => !counts.has(net.id) && !data.resources.some(resource => resource.network === net.id),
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
        <td><strong className="inline-flex items-center gap-2"><NetworkIcon className="text-muted-foreground" />{net.name}</strong></td>
        <td>{net.pools.map(pool => <div key={pool.cidr}><code>{pool.cidr}</code> {pool.group}</div>)}</td>
        <td>{counts.get(net.id) ?? 0}</td>
        <td><Button size="sm" variant="outline">{t("addressPools")}</Button></td>
      </tr>}
    </ListTable>
    {selected && <NetworkPanel network={data.networks.find(item => item.id === selected)} close={() => select("")} />}
  </>;
}
