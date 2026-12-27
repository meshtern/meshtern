import { Sheet } from "@/components/ui/sheet";
import { Online, Promote } from "./satellites";
import { statusText } from "@/i18n";
import { useState } from "react";
import { Check, Laptop, Network as NetworkIcon, Plus, X } from "lucide-react";
import type { Device, Network, Progress } from "@/lib/api";
import { Action, ActionForm, dateTime, Empty, Modal, Query, useBoard, useText, value } from "@/components/shared/ui";
import { DeviceActions } from "@/components/shared/device-actions";
import { CopyValue } from "@/components/shared/auth";

function DevicePanel({ device, close }: { device: Device; close: () => void }) {
  const { data, request, can } = useBoard();
  const t = useText();
  const [result, setResult] = useState<{ allowed: boolean; sources: Record<string, number | null> }>();
  const account = (id: string | null) => data.accounts.find(user => user.id === id)?.login ?? id ?? "—";
  return <Sheet title={device.name} close={close}>
    <CopyValue text={device.id} />
    <dl className="properties">
      <dt>{t("account")}</dt><dd>{account(device.owner)}</dd>
      <dt>{t("os")}</dt><dd>{device.os}</dd>
      <dt>{t("client")}</dt><dd>{device.version}</dd>
      <dt>{t("keyVersion")}</dt><dd>{device.binding}</dd>
      <dt>{t("lastSeen")}</dt><dd>{dateTime(device.last_seen)}</dd>
      <dt>{t("approvedBy")}</dt>
      <dd>{device.approver === "auto" ? t("automatic") : account(device.approver)}</dd>
    </dl>
    <DeviceActions device={device} close={close} />
    {can("policies:read") && !!device.memberships.length && data.resources.length > 0 && <details>
      <summary>{t("checkAccess")}</summary>
      <ActionForm label={t("check")} run={async form => {
        setResult(undefined);
        const query = new URLSearchParams({ device: device.id, network: value(form, "network"),
          resource: value(form, "resource"), protocol: value(form, "protocol"), port: value(form, "port") });
        setResult(await request<NonNullable<typeof result>>(`/access/explain?${query}`));
      }}>
        <div className="split" onChange={() => setResult(undefined)}>
          <label>{t("sourceNetwork")}<select name="network">
            {device.memberships.map(member => <option key={member.id} value={member.network}>
              {data.networks.find(net => net.id === member.network)?.name}
            </option>)}
          </select></label>
          <label>{t("destination")}<select name="resource">
            {data.resources.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select></label>
          <label>{t("protocol")}<select name="protocol">
            {["tcp", "udp", "icmp", "icmpv6"].map(protocol => <option key={protocol} value={protocol}>{protocol.toUpperCase()}</option>)}
          </select></label>
          <label>{t("portOrType")}<input type="number" name="port" min={0} max={65535} defaultValue={443} required /></label>
        </div>
      </ActionForm>
      {result && <div role="status">
        {result.allowed ? t("allowed") : t("denied")}
        {Object.entries(result.sources).map(([rule, expires]) => <div key={rule}>
          {rule} · {expires === null ? t("noExpiry") : t("expires") + " " + dateTime(expires)}
        </div>)}
      </div>}
    </details>}
  </Sheet>;
}

export function Pending({ compact = false }: { compact?: boolean }) {
  const { data, request, refresh, can } = useBoard();
  const t = useText();
  return (
      <div className="records">
        {data.pending.map(item => <article key={item.id}>
          <div className="grow"><strong>{item.name}</strong><small>{item.os} · {statusText(t, item.kind)}</small>
            {!compact && <small>SHA-256 · {item.fingerprint}</small>}</div>
          <span className="grow">{data.accounts.find(user => user.id === item.owner)?.login}</span>
          <span className="grow">{item.networks.map(id => data.networks.find(net => net.id === id)?.name).join(", ")}</span>
          {data.accounts.find(user => user.id === item.owner)?.can_enroll &&
            <Action run={async () => {
              await request(`/enrollments/${encodeURIComponent(item.id)}/approve`, { method: "POST" });
              await refresh();
            }}><Check />{t("approve")}</Action>}
          {can("devices:admin", true) && <Action run={async () => {
            await request(`/enrollments/${encodeURIComponent(item.id)}`, { method: "DELETE" });
            await refresh();
          }}><X />{t("reject")}</Action>}
        </article>)}
      </div>
  );
}

export function Devices() {
  const { data, can, canEnroll, enroll } = useBoard();
  const t = useText();
  const [query, search] = useState("");
  const [selected, select] = useState("");
  const [promoting, promote] = useState<Device>();
  const current = data.devices.find(device => device.id === selected);
  const found = data.devices.filter(device => !device.satellite &&
    [device.name, device.os, device.id, ...device.tags, ...device.memberships.map(member => member.address),
      data.accounts.find(user => user.id === device.owner)?.login].join(" ").toLowerCase().includes(query.toLowerCase().trim()));
  return <>
    <div className="page-title">
      <h1>{t("devices")}</h1>
      {canEnroll && <button className="primary push" onClick={enroll}>
        <Plus />{t("enrollDevices")}</button>}
    </div>
    {data.pending.length > 0 && <><h2>{t("pendingRequests")}</h2><Pending /></>}
    <Query value={query} change={search} label={t("findADeviceMemberOrAddress")} />
    <div className="records">
      {found.map(device => <article key={device.id}>
        <Laptop /><div className="grow"><strong>{device.name}</strong><small>{device.os} · {device.version}</small></div>
        <div className="grow">{data.accounts.find(user => user.id === device.owner)?.login}
          <small>{device.tags.join(", ")}</small></div>
        <div className="grow">{device.memberships.map(member => <div key={member.id}>{member.address}</div>)}</div>
        <Online node={device} />
        {device.os === "linux" && device.status === "active" && can("satellites:write") &&
          !data.actor.resource_scopes.satellites.length && <button onClick={() => promote(device)}>{t("promoteToSatellite")}</button>}
        <button onClick={() => select(device.id)}>{t("details")}</button>
      </article>)}
      {!found.length && <Empty title={t("emptyDeviceSearch")} />}
    </div>
    {promoting && <Promote device={promoting} close={() => promote(undefined)} />}
    {current && <DevicePanel key={current.id} device={current} close={() => select("")} />}
  </>;
}

function NetworkPanel({ network, close }: { network?: Network; close: () => void }) {
  const { data, refresh, request, track, can } = useBoard();
  const t = useText();
  const [previous, changePool] = useState("");
  const old = network?.pools.find(pool => pool.cidr === previous);
  const admin = can("networks:write", !network);
  async function save(form: FormData) {
    const pool = { cidr: value(form, "cidr"), group: old?.group ?? value(form, "group"), expand: previous || null };
    if (network) await request(`/networks/${network.id}/pools`, { body: pool });
    if (!network) await request("/networks", { body: { name: value(form, "name"), pool } });
    await refresh();
    close();
  }
  return <Modal title={network?.name ?? t("newNetwork")} close={close}>
    {network && <>
      <CopyValue text={network.id} />
      <div className="records">
        {network.pools.map(pool => <article key={pool.cidr}>
          <code className="grow">{pool.cidr}</code><span>{pool.group || t("default")}</span>
          {admin && <button onClick={() => changePool(pool.cidr)}>{t("expand")}</button>}
        </article>)}
      </div>
    </>}
    {admin && <ActionForm run={save} cancel={close} key={previous}
      label={!network ? t("createNetwork") : previous ? t("expand") : t("addPool")}>
      {!network && <label>{t("networkName")}<input required name="name" /></label>}
      <label>{previous ? t("newPrefixMustContain") + previous : t("ipv4Pool")}
        <input name="cidr" required placeholder="100.78.0.0/24" /></label>
      {!previous && <label>{t("allocateTo")}
        <select name="group"><option value="">{t("default")}</option>
          {data.groups.map(group => <option key={group.name}>{group.name}</option>)}
        </select>
      </label>}
      {previous && <button type="button" className="link" onClick={() => changePool("")}>
        {t("addASeparatePool")}</button>}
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
        <label>{t("previousDeviceId")}<input name="old" required /></label>
        <label>{t("reservedAddress")}<input name="address" required /></label>
        <label>{t("replacementDevice")}<select name="new" required>
          {data.devices.filter(device => device.status === "active").map(device =>
            <option key={device.id} value={device.id}>{device.name}</option>)}
        </select></label>
        <small>{t("transferRequirements")}</small>
      </ActionForm>
    </details>}
  </Modal>;
}

export function Networks() {
  const { data, can } = useBoard();
  const t = useText();
  const [selected, select] = useState("");
  return <>
    <div className="page-title">
      <h1>{t("networks")}</h1>
      {can("networks:write", true) && <button className="primary push" onClick={() => select("new")}>
        <Plus />{t("newNetwork")}</button>}
    </div>
    <div className="records">
      {data.networks.map(net => <article key={net.id}>
        <NetworkIcon /><strong className="grow">{net.name}</strong>
        <div className="grow">{net.pools.map(pool => <div key={pool.cidr}>{pool.cidr} {pool.group}</div>)}</div>
        <div className="grow">{data.devices.filter(d => d.memberships.some(m => m.network === net.id)).length}
          {t("deviceCountSuffix")}</div>
        <button onClick={() => select(net.id)}>{t("addressPools")}</button>
      </article>)}
      {!data.networks.length && <Empty title={t("noNetworks")} />}
    </div>
    {selected && <NetworkPanel network={data.networks.find(item => item.id === selected)} close={() => select("")} />}
  </>;
}
