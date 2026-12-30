import { useEffect, useState } from "react";
import { Copy, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { statusText } from "@/i18n";
import { downloadBlob, type Device, type WireGuardPeer, type WireGuardProvision } from "@/lib/api";
import { CopyValue, useCopy } from "./auth";
import * as layout from "./layout";
import { Qr } from "./qr";
import { Action, ActionForm, Alert, dateTime, errorText, Modal, useBoard, useText, value } from "./ui";

function OneTimeConfig({ result }: { result: WireGuardProvision }) {
  const t = useText();
  const copy = useCopy();
  const filename = (result.name.replace(/[^a-zA-Z0-9_=+.-]+/g, "-").replace(/^[.-]+/, "").slice(0, 15) || "wireguard") + ".conf";
  return <>
    <p className="text-sm text-pretty">{t(result.private_key_included ? "wireguardOnce" : "wireguardTemplate")}</p>
    <Qr value={result.config} label={t("wireguardQr")} overflow={t("wireguardQrOverflow")} />
    <div className={layout.row + " justify-center"}>
      <Button onClick={() => downloadBlob(new Blob([result.config], { type: "text/plain" }), filename)}>
        <Download />{t("wireguardDownload")}
      </Button>
      <Action run={() => copy(result.config)}><Copy />{t("wireguardCopy")}</Action>
    </div>
    <details className={layout.details}>
      <summary className={layout.summary}>{t("wireguardPreview")}</summary>
      <pre translate="no" className="max-h-60 overflow-auto overscroll-contain rounded-md bg-muted p-3 text-xs">{result.config}</pre>
    </details>
  </>;
}

export function ProvisionWireGuard({ close, peer }: { close: () => void; peer?: WireGuardPeer }) {
  const { data, refresh, request } = useBoard();
  const t = useText();
  const [result, setResult] = useState<WireGuardProvision>();
  const [network, setNetwork] = useState(data.networks[0]?.id ?? "");
  const owners = data.accounts.filter(account => account.active && account.can_enroll);
  const gateways = data.satellites.filter(node => node.status === "active" && node.capabilities.gateway &&
    node.wireguard_endpoint && node.wireguard_public_key && node.memberships.some(member => member.network === network));
  async function submit(form: FormData) {
    const public_key = value(form, "public_key") || undefined;
    const provision = peer
      ? await request<WireGuardProvision>(`/devices/${peer.device_id}/wireguard/rotate`, { body: { public_key } })
      : await request<WireGuardProvision>("/wireguard/peers", { body: {
        name: value(form, "name"), owner: value(form, "owner"), network, gateway: value(form, "gateway"), public_key,
      } });
    setResult(provision);
    await refresh();
  }
  if (result) return <Modal title={t("wireguardConfig", { name: result.name })} close={close}>
    <OneTimeConfig result={result} />
  </Modal>;
  return <Modal title={t(peer ? "wireguardRotate" : "wireguardClient")} close={close}>
    <ActionForm run={submit} cancel={close} danger={!!peer} label={t(peer ? "confirm" : "wireguardCreate")}
      disabled={!peer && (!owners.length || !gateways.length)}>
      {peer ? <p>{t("wireguardRotateHint", { name: peer.name })}</p> : <>
        <Label>{t("deviceName")}<Input name="name" required /></Label>
        <Label>{t("deviceOwner")}<Select name="owner" required disabled={!owners.length}
          options={owners.map(account => ({ id: account.id, name: account.login }))} /></Label>
        {!owners.length && <small>{t("wireguardNoOwner")}</small>}
        <Label>{t("network")}<Select name="network" required options={data.networks} disabled={!data.networks.length}
          value={network} onValueChange={setNetwork} /></Label>
        <Label>{t("gateway")}<Select name="gateway" key={network} required options={gateways} disabled={!gateways.length} /></Label>
        {!gateways.length && <small>{t("wireguardGatewayRequired")}</small>}
      </>}
      <Label>{t("wireguardPublicKey")}
        <Input name="public_key" placeholder={t("wireguardGenerate")} />
      </Label>
    </ActionForm>
  </Modal>;
}

export function WireGuardDetails({ device }: { device: Device }) {
  const { can, request, refresh, notify } = useBoard();
  const t = useText();
  const path = `/devices/${device.id}/wireguard`;
  const [peer, setPeer] = useState<WireGuardPeer>();
  const [error, setError] = useState("");
  const [action, setAction] = useState<"rotate" | "revoke">();
  const close = () => setAction(undefined);
  useEffect(() => {
    const controller = new AbortController();
    request<WireGuardPeer>(path, { signal: controller.signal }).then(next => {
      if (controller.signal.aborted) return;
      setPeer(next);
      setError("");
    }).catch(failure => {
      if (!controller.signal.aborted) setError(errorText(t, failure));
    });
    return () => controller.abort();
  }, [request, path, device, t]);
  return <section aria-label={t("wireguardClient")} aria-busy={!peer && !error} className={layout.fields}>
    <Alert message={error} />
    {peer && <>
      <dl className={layout.properties}>
        <dt>{t("gateway")}</dt><dd>{peer.gateway_name}</dd>
        <dt>{t("wireguardEndpoint")}</dt><dd className="wrap-anywhere">{peer.endpoint || "—"}</dd>
        <dt>{t("wireguardAllowedIps")}</dt><dd className="max-h-32 overflow-auto">{peer.allowed_ips.join(", ")}</dd>
        <dt>{t("wireguardRotated")}</dt><dd>{dateTime(peer.rotated_at)}</dd>
        <dt>{t("status")}</dt><dd>{peer.revoked_at ? t("revoked") + " · " + dateTime(peer.revoked_at) : statusText(t, device.status)}</dd>
      </dl>
      <div className="grid min-w-0 gap-2">
        <h3>{t("wireguardPublicKey")}</h3>
        <CopyValue key={peer.public_key} text={peer.public_key} />
      </div>
      {can("devices:admin") && device.status !== "revoked" && <div className={layout.row}>
        <Button variant="outline" onClick={() => setAction("rotate")}>{t("wireguardRotate")}</Button>
        {!peer.revoked_at && <Button variant="outline" className="text-danger" onClick={() => setAction("revoke")}>
          {t("wireguardRevoke")}
        </Button>}
      </div>}
      {action === "rotate" && <ProvisionWireGuard peer={peer} close={close} />}
      {action === "revoke" && <Modal title={t("wireguardRevoke")} close={close}>
        <ActionForm danger label={t("confirm")} cancel={close} run={async () => {
          await request(path, { method: "DELETE" });
          close();
          await refresh();
          notify(t("wireguardRevoked"));
        }}>
          <p>{t("wireguardRevokeHint", { name: peer.name })}</p>
        </ActionForm>
      </Modal>}
    </>}
  </section>;
}
