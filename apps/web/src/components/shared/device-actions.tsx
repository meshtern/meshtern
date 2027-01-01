import * as layout from "./layout";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useEffect, useId, useRef, useState } from "react";
import { Check, Copy, X } from "lucide-react";
import { useCopy } from "./auth";
import { statusText } from "@/i18n";
import { deviceHostname, Failure, isWireGuard, protocols, type Device, type Progress, type Satellite } from "@/lib/api";
import { Action, ActionForm, Empty, changedProtocols, dateTime, list, Modal, useBoard, useText, value, type Text } from "./ui";

const identityPattern = /^tag:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function VirtualAddresses({ device, aliases }: {
  device: Device | Satellite; aliases?: Map<string, Set<string>>;
}) {
  const copy = useCopy();
  const [copied, setCopied] = useState("");
  const timer = useRef<number>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  return device.memberships.length ? device.memberships.map(member => {
    const done = copied === member.id;
    const names = aliases?.get(member.network);
    return <div key={member.id}>
      {names?.size ? <span className="block text-[13px] font-medium">{Array.from(names).join(", ")}</span> : null}
      <Action className="group my-0.5 flex h-auto items-center gap-1.5 bg-primary/5 py-1 text-foreground tabular-nums hover:bg-primary/10 has-[>svg]:px-2" variant="ghost"
        onClick={event => event.stopPropagation()} run={async () => {
          await copy(member.address);
          setCopied(member.id);
          clearTimeout(timer.current);
          timer.current = window.setTimeout(() => setCopied(""), 1400);
        }}>
        <code>{member.address}</code>
        {done
          ? <Check className="size-3.5 text-ok motion-safe:animate-[check-pop_.14s_cubic-bezier(.22,1,.36,1)]" />
          : <Copy className="size-3 opacity-60 motion-safe:transition-opacity motion-safe:duration-150 group-hover:opacity-100 group-focus-visible:opacity-100" />}
      </Action>
    </div>;
  }) : "—";
}

export function DeviceName({ device }: { device: Device | Satellite }) {
  const { request, refresh, notify } = useBoard();
  const t = useText();
  const id = useId();
  const [draft, setDraft] = useState<string>();
  const hostname = deviceHostname(device);
  const original = device.name !== hostname && <small>{t("originalHostname")} · <span translate="no">{hostname}</span></small>;
  if (device.can_rename !== true) return original;
  const name = (draft ?? device.name).trim();
  const invalid = !/^[^\p{Cc}]{1,120}$/u.test(name);
  return <div className="grid min-w-0 gap-1.5">
    <ActionForm inline label={t("saveName")} disabled={invalid || name === device.name} run={async () => {
      await request(`/devices/${device.id}`, { method: "PUT", body: { name } });
      await refresh();
      setDraft(undefined);
      notify(t("deviceUpdated"));
    }}>
      <div className="grid gap-2">
        <div className="flex flex-wrap items-center justify-between gap-1">
          <Label htmlFor={id}>{t("deviceDisplayName")}</Label>
          {device.name !== hostname && <Button variant="link" size="sm" className="h-auto p-0" disabled={name === hostname}
            onClick={() => setDraft(hostname)}>{t("useHostname")}</Button>}
        </div>
        <Input id={id} name="name" required value={draft ?? device.name}
          aria-invalid={invalid} aria-describedby={invalid ? id + "-error" : undefined}
          onChange={event => setDraft(event.currentTarget.value)} />
      </div>
    </ActionForm>
    {invalid && <small id={id + "-error"} role="alert" className="text-danger-text">{t("deviceNameLimit")}</small>}
    {original}
  </div>;
}

export function IdentityTags({ device }: { device: Device | Satellite }) {
  const { can, request, track } = useBoard();
  const t = useText();
  const tags = device.tags.filter(tag => tag.startsWith("tag:"));
  const writable = device.status === "active" && can("devices:admin", true) && can("devices:write") &&
    (!("capabilities" in device) || can("satellites:write"));
  if (!writable) return <p>{t("identityTags")} · {tags.join(", ") || "—"}</p>;
  return <details className={layout.details}>
    <summary className={layout.summary}>{t("identityTags")} · {tags.join(", ") || "—"}</summary>
    <ActionForm label={t("saveTags")} run={async form => {
      const selected = list(form, "identity");
      if (!selected.every(tag => identityPattern.test(tag))) throw new Failure(400, "INVALID_TAG");
      const result = await request<Progress>(`/devices/${device.id}/posture`, {
        method: "PUT", body: { tags: [...device.tags.filter(tag => !tag.startsWith("tag:")), ...selected] },
      });
      await track(result, t("tagsSaved"));
    }}>
      <Label>{t("identityTags")}<Input key={tags.join(",")} name="identity" defaultValue={tags.join(", ")} placeholder="tag:nas, tag:office" /></Label>
      <small>{t("identityHint")}</small>
    </ActionForm>
  </details>;
}

export function DevicePosture({ device }: { device: Device }) {
  const { request, track, can } = useBoard();
  const t = useText();
  const [pending, setPending] = useState<{ compliant: boolean; transports: Device["transports"] } | null>(null);
  if (device.status !== "active" || !can("devices:write")) return null;
  const wireguard = isWireGuard(device);
  async function commit(body: { compliant: boolean; transports?: Device["transports"] }) {
    const result = await request<Progress>(`/devices/${device.id}/posture`, { method: "PUT", body });
    setPending(null);
    await track(result, t("deviceUpdated"));
  }
  return <>
    <details className={layout.details}>
      <summary className={layout.summary}>{t(wireguard ? "nodeCompliance" : "tunnelProtocolsAndCompliance")}</summary>
      <ActionForm label={t("updateDevice")} run={async form => {
        const transports = wireguard ? undefined : changedProtocols(form, device.transports);
        const body = { compliant: form.has("compliant"), transports };
        if (device.transports.length > 0 && transports && transports.length === 0) {
          setPending({ compliant: body.compliant, transports });
          return;
        }
        await commit(body);
      }}>
        {!wireguard && <fieldset>
          <legend>{t("allowedTunnelProtocols")}</legend>
          <div className={layout.row}>
            {protocols.map(protocol => <Label key={protocol} className="min-h-7.5">
              <Checkbox name="transports" value={protocol} defaultChecked={device.transports.includes(protocol)} />
              {protocol.toUpperCase()}
            </Label>)}
          </div>
          <small>{t("clearAllToBlockDataTunnelsOn")}</small>
        </fieldset>}
        <Label className="min-h-7.5"><Checkbox name="compliant" defaultChecked={!!device.compliant} />
          {t("compliantDevice")}</Label>
      </ActionForm>
    </details>
    {pending && <Modal title={t("blockAllTunnels")} close={() => setPending(null)}>
      <ActionForm danger label={t("confirm")} cancel={() => setPending(null)} run={() => commit(pending)}>
        <p>{device.name}</p>
        <p>{t("blockAllTunnelsConfirm")}</p>
      </ActionForm>
    </Modal>}
  </>;
}

export function certificateLifetime(t: Text, days: number) {
  if (days < 0) return t("expired");
  if (days === 0) return t("lessThanOneDay");
  return t(days === 1 ? "oneDayLeft" : "daysLeft", { count: days });
}

export function CertificateExpiry({ device }: { device: Device | Satellite }) {
  const t = useText();
  if (device.cert_not_after == null) return null;
  const days = Math.floor((device.cert_not_after - Date.now()) / 86_400_000);
  return <>
    <dt>{t("certificateExpiry")}</dt>
    <dd className="flex flex-wrap items-center gap-1.5 tabular-nums">
      <span className={days < 30 ? "text-[color-mix(in_srgb,var(--status-warn)_65%,var(--text-primary))]" : "text-secondary-foreground"}>
        {dateTime(device.cert_not_after)} · {certificateLifetime(t, days)}
      </span>
      {device.rotate_requested && <Badge>{t("rotationQueued")}</Badge>}
    </dd>
  </>;
}

export function useRotateCertificate() {
  const { request, refresh, notify } = useBoard();
  const t = useText();
  return async (id: string) => {
    await request(`/devices/${id}/rotate`, { method: "POST" });
    await refresh();
    notify(t("rotationQueued"));
  };
}

export function DeviceActions({ device, close, showPosture = true, showIdentity = true }: {
  device: Device | Satellite; close: () => void; showPosture?: boolean; showIdentity?: boolean;
}) {
  const { data, request, track, can } = useBoard();
  const t = useText();
  const [action, choose] = useState("");
  const rotate = useRotateCertificate();
  const [nonce] = useState(() => crypto.randomUUID());
  const satellite = "capabilities" in device;
  const admin = can("devices:admin") && (!satellite || can("satellites:admin"));
  const active = device.status === "active";
  const changeNetwork = !isWireGuard(device) && can("networks:write");
  const available = data.networks.filter(net => !device.memberships.some(item => item.network === net.id));
  const commands: Record<string, string> = {
    rotate: t("rotateCertificate"),
    disabled: satellite ? t("disableSatellite") : t("disableDevice"),
    active: satellite ? t("enableSatellite") : t("enableDevice"),
    revoked: t("revokeIdentity"), deleted: satellite ? t("deleteSatellite") : t("deleteDevice"),
  };
  async function update(route: string, body: unknown, method: "PUT" | "DELETE" = "PUT") {
    const result = await request<Progress>(route, { method, body });
    choose("");
    await track(result, t("deviceUpdated"));
  }
  return <>
    <div className={layout.records}>
      {device.memberships.map(item => <article className={layout.record} key={item.id}>
        <strong className={layout.grow}>{data.networks.find(net => net.id === item.network)?.name}</strong>
        <code>{item.address}</code>
        {changeNetwork && <Button variant="ghost" size="sm" className="text-danger hover:text-danger" onClick={() => choose(item.network)}>
          {t("removeFromNetwork")}
        </Button>}
      </article>)}
    </div>
    {active && <>
      {changeNetwork && !!available.length && <details className={layout.details}>
        <summary className={layout.summary}>{t("joinAnotherNetwork")}</summary>
        <ActionForm key={device.memberships.length} label={t("join")} run={form =>
          update(`/networks/${value(form, "network")}/members/${device.id}`, { address: value(form, "address") || null })}>
          <Label>{t("network")}<Select name="network" options={available} /></Label>
          <Label>{t("virtualAddress")}
            <Input name="address" placeholder={t("automaticAssignment")} /></Label>
        </ActionForm>
      </details>}
      {!satellite && showPosture && <DevicePosture device={device} />}
    </>}
    {!satellite && showIdentity && <>
      <h3 className="border-t pt-4">{t("identityActions")}</h3>
      <IdentityTags device={device} />
    </>}
    {admin && <div className={layout.row}>
      {active && !isWireGuard(device) && <Button variant="outline" disabled={device.rotate_requested} onClick={() => choose("rotate")}>
        {device.rotate_requested ? t("rotationQueued") : commands.rotate}
      </Button>}
      {device.status !== "revoked" && <>
        <Button variant="outline" onClick={() => choose(active ? "disabled" : "active")}>{active ? commands.disabled : commands.active}</Button>
        <Button variant="outline" className="text-danger" onClick={() => choose("revoked")}>{commands.revoked}</Button>
      </>}
      <Button variant="outline" className="text-danger" onClick={() => choose("deleted")}>{commands.deleted}</Button>
    </div>}
    {action && <Modal title={commands[action] ?? t("removeFromNetwork")} close={() => choose("")}>
      <ActionForm label={t("confirm")} danger={action !== "active" && action !== "rotate"} cancel={() => choose("")} run={async () => {
        if (action === "rotate") {
          await rotate(device.id);
          choose("");
          return;
        }
        if (action === "revoked") {
          await track(await request<Progress>(`/devices/${device.id}/revoke`, { method: "POST", key: nonce }), t("identityRevoked"));
          close();
          return;
        }
        if (!commands[action]) return update(`/networks/${action}/members/${device.id}`, undefined, "DELETE");
        await update(`/devices/${device.id}/status`, { status: action });
        if (action === "deleted") close();
      }}>
        <p>{device.name} · {commands[action] ?? data.networks.find(net => net.id === action)?.name}</p>
        {action === "rotate" && <p>{t("rotateCertificateHint")}</p>}
        {["revoked", "deleted"].includes(action) &&
          <p>{t("permanentRevocationWarning")}</p>}
      </ActionForm>
    </Modal>}
  </>;
}

export function Pending({ compact = false }: { compact?: boolean }) {
  const { data, request, refresh, can, notify, show } = useBoard();
  const t = useText();
  if (!data.pending.length) return <Empty title={t("noDevicesAwaitingApproval")}>
    <small className="max-w-md">{t("pendingApprovalHint")}</small>
    {can("members:read") && <Button variant="link" size="sm" onClick={() => show("people")}>{t("openMembers")}</Button>}
  </Empty>;
  return <div className={layout.records}>
    {data.pending.slice(0, compact ? 5 : undefined).map(item => {
      const owner = data.accounts.find(user => user.id === item.owner);
      const networks = item.networks.map(id => data.networks.find(net => net.id === id)?.name).join(", ");
      return <article className={layout.record} key={item.id}>
        <div className={layout.grow}>
          <strong>{item.name}</strong>
          <small>{item.os} · {statusText(t, item.kind)}</small>
          {!compact && <small>SHA-256 · {item.fingerprint}</small>}
        </div>
        <div className={layout.grow}>{owner?.login}<small>{networks}</small></div>
        <div className="flex items-center gap-1">
          {owner?.can_enroll && <Action size="sm" run={async () => {
            await request(`/enrollments/${encodeURIComponent(item.id)}/approve`, { method: "POST" });
            await refresh();
            notify(t("deviceApproved"));
          }}><Check />{t("approve")}</Action>}
          {owner?.can_enroll && <Action size="sm" variant="ghost" className="hover:text-danger" run={async () => {
            await request(`/enrollments/${encodeURIComponent(item.id)}`, { method: "DELETE" });
            await refresh();
            notify(t("deviceRejected"));
          }}><X />{t("reject")}</Action>}
        </div>
      </article>;
    })}
  </div>;
}
