import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useState } from "react";
import { protocols, type Device, type Progress, type Satellite } from "@/lib/api";
import { ActionForm, changedProtocols, list, Modal, useBoard, useText, value } from "./ui";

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
        <summary>{t("tunnelProtocolsTagsAndCompliance")}</summary>
        <ActionForm label={t("updateDevice")} run={form =>
          update(`/devices/${device.id}/posture`, {
            tags: list(form, "tags"), compliant: form.has("compliant"), transports: changedProtocols(form, device.transports),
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
          <Label>{t("deviceTags")}<Input name="tags" defaultValue={device.tags.join(", ")} placeholder="office, managed" /></Label>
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
