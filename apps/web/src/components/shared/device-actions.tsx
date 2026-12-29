import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useState } from "react";
import { Check, X } from "lucide-react";
import { statusText } from "@/i18n";
import { Failure, protocols, type Device, type Progress, type Satellite } from "@/lib/api";
import { Action, ActionForm, Empty, changedProtocols, list, Modal, useBoard, useText, value } from "./ui";

const identityPattern = /^tag:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function IdentityTags({ device, close }: { device: Device | Satellite; close: () => void }) {
  const { can, request, track } = useBoard();
  const t = useText();
  const tags = device.tags.filter(tag => tag.startsWith("tag:"));
  const writable = device.status === "active" && can("devices:admin", true) && can("devices:write") &&
    (!("capabilities" in device) || can("satellites:write"));
  if (!writable) return <p>{t("identityTags")} · {tags.join(", ") || "—"}</p>;
  return <details>
    <summary>{t("identityTags")} · {tags.join(", ") || "—"}</summary>
    <ActionForm label={t("saveTags")} run={async form => {
      const selected = list(form, "identity");
      if (!selected.every(tag => identityPattern.test(tag))) throw new Failure(400, "INVALID_TAG");
      const result = await request<Progress>(`/devices/${device.id}/posture`, {
        method: "PUT", body: { tags: [...device.tags.filter(tag => !tag.startsWith("tag:")), ...selected] },
      });
      close();
      track(result);
    }}>
      <Label>{t("identityTags")}<Input name="identity" defaultValue={tags.join(", ")} placeholder="tag:nas, tag:office" /></Label>
      <small>{t("identityHint")}</small>
    </ActionForm>
  </details>;
}

export function DeviceActions({ device, close }: { device: Device | Satellite; close: () => void }) {
  const { data, request, track, refresh, can } = useBoard();
  const t = useText();
  const [action, choose] = useState("");
  const [nonce] = useState(() => crypto.randomUUID());
  const satellite = "capabilities" in device;
  const admin = can("devices:admin") && (!satellite || can("satellites:admin"));
  const active = device.status === "active";
  const available = data.networks.filter(net => !device.memberships.some(item => item.network === net.id));
  const commands: Record<string, string> = {
    disabled: satellite ? t("disableSatellite") : t("disableDevice"),
    active: satellite ? t("enableSatellite") : t("enableDevice"),
    revoked: t("revokeIdentity"), deleted: satellite ? t("deleteSatellite") : t("deleteDevice"),
  };
  async function update(route: string, body: unknown, method: "PUT" | "DELETE" = "PUT") {
    const result = await request<Progress>(route, { method, body });
    if (result.required_executors) {
      close();
      track(result);
      return;
    }
    await refresh();
    choose("");
  }
  return <>
    <div className="records">
      {device.memberships.map(item => <article key={item.id}>
        <strong className="grow">{data.networks.find(net => net.id === item.network)?.name}</strong>
        <code>{item.address}</code>
        {can("networks:write") && <Button variant="ghost" size="sm" className="text-danger hover:text-danger" onClick={() => choose(item.network)}>
          {t("removeFromNetwork")}
        </Button>}
      </article>)}
    </div>
    {active && <>
      {can("networks:write") && !!available.length && <details>
        <summary>{t("joinAnotherNetwork")}</summary>
        <ActionForm label={t("join")} run={form =>
          update(`/networks/${value(form, "network")}/members/${device.id}`, { address: value(form, "address") || null })}>
          <Label>{t("network")}<Select name="network" options={available} /></Label>
          <Label>{t("virtualAddress")}
            <Input name="address" placeholder={t("automaticAssignment")} /></Label>
        </ActionForm>
      </details>}
      {!satellite && can("devices:write") && <details>
        <summary>{t("tunnelProtocolsAndCompliance")}</summary>
        <ActionForm label={t("updateDevice")} run={form =>
          update(`/devices/${device.id}/posture`, {
            compliant: form.has("compliant"),
            transports: changedProtocols(form, device.transports),
          })}>
          <fieldset>
            <legend>{t("allowedTunnelProtocols")}</legend>
            <div className="row">
              {protocols.map(protocol => <Label key={protocol} className="check">
                <Checkbox name="transports" value={protocol} defaultChecked={device.transports.includes(protocol)} />
                {protocol.toUpperCase()}
              </Label>)}
            </div>
            <small>{t("clearAllToBlockDataTunnelsOn")}</small>
          </fieldset>
          <Label className="check"><Checkbox name="compliant" defaultChecked={!!device.compliant} />
            {t("compliantDevice")}</Label>
        </ActionForm>
      </details>}
    </>}
    {admin && <div className="row">
      {device.status !== "revoked" && <>
        <Button variant="outline" onClick={() => choose(active ? "disabled" : "active")}>{active ? commands.disabled : commands.active}</Button>
        <Button variant="outline" className="text-danger" onClick={() => choose("revoked")}>{commands.revoked}</Button>
      </>}
      <Button variant="outline" className="text-danger" onClick={() => choose("deleted")}>{commands.deleted}</Button>
    </div>}
    {action && <Modal title={commands[action] ?? t("removeFromNetwork")} close={() => choose("")}>
      <ActionForm label={t("confirm")} danger={action !== "active"} cancel={() => choose("")} run={async () => {
        if (action === "revoked") {
          track(await request<Progress>(`/devices/${device.id}/revoke`, { method: "POST", key: nonce }));
          close();
          return;
        }
        if (!commands[action]) return update(`/networks/${action}/members/${device.id}`, undefined, "DELETE");
        await update(`/devices/${device.id}/status`, { status: action });
        close();
      }}>
        <p>{device.name} · {commands[action] ?? data.networks.find(net => net.id === action)?.name}</p>
        {["revoked", "deleted"].includes(action) &&
          <p>{t("permanentRevocationWarning")}</p>}
      </ActionForm>
    </Modal>}
  </>;
}

export function Pending({ compact = false }: { compact?: boolean }) {
  const { data, request, refresh, can } = useBoard();
  const t = useText();
  if (!data.pending.length) return <Empty title={t("noDevicesAwaitingApproval")} />;
  return <div className="records">
    {data.pending.slice(0, compact ? 5 : undefined).map(item => {
      const owner = data.accounts.find(user => user.id === item.owner);
      const networks = item.networks.map(id => data.networks.find(net => net.id === id)?.name).join(", ");
      return <article key={item.id}>
        <div className="grow">
          <strong>{item.name}</strong>
          <small>{item.os} · {statusText(t, item.kind)}</small>
          {!compact && <small>SHA-256 · {item.fingerprint}</small>}
        </div>
        <div className="grow">{owner?.login}<small>{networks}</small></div>
        <div className="flex items-center gap-1">
          {owner?.can_enroll && <Action size="sm" run={async () => {
            await request(`/enrollments/${encodeURIComponent(item.id)}/approve`, { method: "POST" });
            await refresh();
          }}><Check />{t("approve")}</Action>}
          {can("devices:admin", true) && <Action size="sm" variant="ghost" className="hover:text-danger" run={async () => {
            await request(`/enrollments/${encodeURIComponent(item.id)}`, { method: "DELETE" });
            await refresh();
          }}><X />{t("reject")}</Action>}
        </div>
      </article>;
    })}
  </div>;
}
