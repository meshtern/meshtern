import { useState } from "react";
import type { Device, Progress, Satellite } from "@/lib/api";
import { ActionForm, list, Modal, useBoard, useText, value } from "./ui";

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
        {can("networks:write") && <button className="link delete" onClick={() => choose(item.network)}>
          {t("removeFromNetwork")}
        </button>}
      </article>)}
    </div>
    {active && <>
      {can("networks:write") && !!available.length && <details>
        <summary>{t("joinAnotherNetwork")}</summary>
        <ActionForm label={t("join")} run={form =>
          update(`/networks/${value(form, "network")}/members/${device.id}`, { address: value(form, "address") || null })}>
          <label>{t("network")}<select name="network">
            {available.map(net => <option key={net.id} value={net.id}>{net.name}</option>)}
          </select></label>
          <label>{t("virtualAddress")}
            <input name="address" placeholder={t("automaticAssignment")} /></label>
        </ActionForm>
      </details>}
      {!satellite && can("devices:write") && <details>
        <summary>{t("tunnelProtocolsTagsAndCompliance")}</summary>
        <ActionForm label={t("updateDevice")} run={form => update(`/devices/${device.id}/posture`,
          { tags: list(form, "tags"), compliant: form.has("compliant"), transports: form.getAll("transport") })}>
          <fieldset>
            <legend>{t("allowedTunnelProtocols")}</legend>
            <div className="row">
              {(["udp", "tcp", "wss"] as const).map(protocol => <label key={protocol} className="check">
                <input type="checkbox" name="transport" value={protocol} defaultChecked={device.transports.includes(protocol)} />
                {protocol.toUpperCase()}
              </label>)}
            </div>
            <small>{t("clearAllToBlockDataTunnelsOn")}</small>
          </fieldset>
          <label>{t("deviceTags")}<input name="tags" defaultValue={device.tags.join(", ")} placeholder="office, managed" /></label>
          <label className="check"><input type="checkbox" name="compliant" defaultChecked={!!device.compliant} />
            {t("compliantDevice")}</label>
        </ActionForm>
      </details>}
    </>}
    {admin && <div className="row">
      {device.status !== "revoked" && <>
        <button onClick={() => choose(active ? "disabled" : "active")}>{active ? commands.disabled : commands.active}</button>
        <button className="delete" onClick={() => choose("revoked")}>{commands.revoked}</button>
      </>}
      <button className="delete" onClick={() => choose("deleted")}>{commands.deleted}</button>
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
