import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useEffect, useState } from "react";
import { Activity, BellRing, Plus } from "lucide-react";
import type { MetricsConfig, Webhook, WebhookTestResult } from "@/lib/api";
import { CopyValue } from "@/components/shared/auth";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  Action, ActionForm, Alert, Checks, dateTime, errorText, Modal, useBoard, useText, value, type Text,
} from "@/components/shared/ui";
import { MaintenanceHeading } from "./settings-maintenance";

function useMaintenanceData<T>(path: string) {
  const { request } = useBoard();
  const t = useText();
  const [result, setResult] = useState<T>();
  const [error, setError] = useState<unknown>();
  const [attempt, setAttempt] = useState(0);
  const reload = () => {
    setError(undefined);
    setResult(undefined);
    setAttempt(current => current + 1);
  };
  useEffect(() => {
    const controller = new AbortController();
    request<T>(path, { signal: controller.signal }).then(response => {
      if (controller.signal.aborted) return;
      setResult(response);
    }).catch(failure => { if (!controller.signal.aborted) setError(failure); });
    return () => controller.abort();
  }, [path, request, attempt]);
  const feedback = error ? <div className={layout.row}>
    <Alert message={errorText(t, error)} />
    <Button variant="outline" onClick={reload}>{t("retry")}</Button>
  </div> : !result && <p role="status">{t("connecting")}</p>;
  return { result, feedback, reload, setResult };
}

function webhookOptions(t: Text) {
  const formats: Record<Webhook["format"], string> = {
    generic: t("webhookGeneric"), feishu: t("webhookFeishu"), dingtalk: t("webhookDingTalk"),
    telegram: "Telegram", bark: "Bark", gotify: "Gotify",
  };
  const events: Record<Webhook["events"][number], string> = {
    "satellite.offline": t("webhookOffline"), "device.pending": t("webhookPending"),
    "cert.renew_failed": t("webhookRenewFailed"), "auth.failed_burst": t("webhookFailedBurst"),
    "device.revoked": t("webhookRevoked"),
  };
  return { formats, events };
}

function deliveryError(t: Text, error: string | null) {
  switch (error) {
    case "blocked address": return t("webhookBlocked");
    case "DNS failure": return t("webhookDns");
    case "timeout": return t("webhookTimeout");
    case "HTTP error": return t("webhookRejected");
    default: return t("webhookTransport");
  }
}

function WebhookEditor({ hook, close, saved }: { hook?: Webhook; close: () => void; saved: () => void }) {
  const { request } = useBoard();
  const t = useText();
  const { formats, events } = webhookOptions(t);
  const [clearSecret, setClearSecret] = useState(false);
  return <Modal title={t(hook ? "editWebhook" : "addWebhook")} close={close}>
    <ActionForm label={t("saveChanges")} cancel={close} run={async form => {
      await request(hook ? `/webhooks/${hook.id}` : "/webhooks", {
        method: hook ? "PUT" : "POST",
        body: {
          name: value(form, "name"), url: value(form, "url"), format: value(form, "format"),
          events: form.getAll("events"), enabled: form.has("enabled"),
          secret: clearSecret ? "" : form.get("secret") || undefined,
        },
      });
      saved();
    }}>
      <div className={layout.split}>
        <Label>{t("webhookName")}<Input name="name" defaultValue={hook?.name} required maxLength={120} /></Label>
        <Label>{t("webhookFormat")}<Select name="format" defaultValue={hook?.format}
          options={Object.entries(formats).map(([id, name]) => ({ id, name }))} /></Label>
      </div>
      <Label>{t("webhookUrl")}<Input type="url" name="url" autoComplete="off" placeholder="https://"
        defaultValue={hook?.url ?? ""} required maxLength={512} /></Label>
      <div className="[&>fieldset]:max-h-none">
        <Checks title={t("webhookEvents")} name="events" selected={hook?.events}
          options={Object.entries(events).map(([id, name]) => ({ id, name }))} />
      </div>
      <Label>{t("webhookSecret")}
        <Input type="password" name="secret" autoComplete="new-password" disabled={clearSecret}
          maxLength={4096} placeholder={hook?.has_secret ? t("webhookKeepSecret") : undefined} />
      </Label>
      {hook?.has_secret && <Label>
        <Checkbox checked={clearSecret} onCheckedChange={checked => setClearSecret(checked === true)} />
        {t("webhookClearSecret")}
      </Label>}
      <Label className="flex-row items-center justify-between">{t("enabled")}
        <Switch name="enabled" defaultChecked={hook?.enabled ?? true} />
      </Label>
    </ActionForm>
  </Modal>;
}

function WebhookAlerts() {
  const { can, request, notify } = useBoard();
  const t = useText();
  const admin = can("settings:admin", true);
  const { formats, events } = webhookOptions(t);
  const { result, feedback, reload } = useMaintenanceData<{ webhooks: Webhook[] }>("/webhooks");
  const [panel, open] = useState<{ action: "edit"; hook?: Webhook } | { action: "delete"; hook: Webhook }>();
  const close = () => open(undefined);
  const saved = () => {
    close();
    notify(t("changesSaved"));
    reload();
  };
  async function testDelivery(hook: Webhook) {
    const { ok, status, error } = await request<WebhookTestResult>(`/webhooks/${hook.id}/test`, { method: "POST" });
    const message = ok ? t("webhookTestSent") : deliveryError(t, error);
    notify(status ? `${message} · HTTP ${status}` : message, { kind: ok ? "success" : "error" });
    reload();
  }
  return <Card aria-label={t("webhookAlerts")} className="space-y-3 sm:p-6">
    <div className={layout.row + " justify-between"}>
      <MaintenanceHeading icon={BellRing} title={t("webhookAlerts")} />
      {admin && result && <Button variant="outline" onClick={() => open({ action: "edit" })}>
        <Plus />{t("addWebhook")}
      </Button>}
    </div>
    {feedback}
    {result?.webhooks.length === 0 && <small>{t("noWebhooks")}</small>}
    <div className={layout.records}>
      {result?.webhooks.map(hook => <article key={hook.id} className={layout.record + " grid grid-cols-1 gap-2"}>
        <div className={layout.grow + " space-y-1"}>
          <div className={layout.row}>
            <strong translate="no">{hook.name}</strong>
            <Badge>{formats[hook.format]}</Badge>
            <Badge>{t(hook.enabled ? "enabled" : "disabled")}</Badge>
          </div>
          <small>{hook.events.map(event => events[event]).join(" · ")}</small>
          {hook.last_sent_at !== null && <small className="tabular-nums">
            {t("webhookLastDelivery")} · {dateTime(hook.last_sent_at)}
            {hook.last_status !== null && ` · HTTP ${hook.last_status}`}
            {hook.last_error && <span className="text-danger"> · {deliveryError(t, hook.last_error)}</span>}
          </small>}
        </div>
        {admin && <div className="flex flex-wrap gap-1">
          <Action size="sm" run={() => testDelivery(hook)}>{t("testWebhook")}</Action>
          <Button size="sm" variant="ghost" onClick={() => open({ action: "edit", hook })}>{t("editWebhook")}</Button>
          <Button size="sm" variant="ghost" className="text-danger" onClick={() => open({ action: "delete", hook })}>
            {t("delete")}
          </Button>
        </div>}
      </article>)}
    </div>
    {admin && panel?.action === "edit" && <WebhookEditor hook={panel.hook} close={close} saved={saved} />}
    {admin && panel?.action === "delete" && <Modal title={t("deleteWebhook")} close={close}>
      <ActionForm danger label={t("delete")} cancel={close} run={async () => {
        await request(`/webhooks/${panel.hook.id}`, { method: "DELETE" });
        saved();
      }}>
        <p className="wrap-anywhere">{t("deleteWebhookHint", { name: panel.hook.name })}</p>
      </ActionForm>
    </Modal>}
  </Card>;
}

function MetricsCard() {
  const { request, can, notify } = useBoard();
  const t = useText();
  const admin = can("settings:admin", true);
  const { result, feedback, reload, setResult } = useMaintenanceData<MetricsConfig>("/settings/metrics");
  const [confirm, setConfirm] = useState<"rotate" | "revoke">();
  const close = () => setConfirm(undefined);
  const issue = async () => {
    setResult(await request<MetricsConfig>("/settings/metrics/token", { method: "POST" }));
    close();
  };
  const revoke = async () => {
    await request("/settings/metrics/token", { method: "DELETE" });
    close();
    reload();
    notify(t("metricsRevoked"));
  };
  const target = location.hostname + ":" + (location.port || (location.protocol === "https:" ? "443" : "80"));
  return <Card aria-label={t("metricsTitle")} className="space-y-3 sm:p-6">
    <div className={layout.row}>
      <MaintenanceHeading icon={Activity} title={t("metricsTitle")} />
      {result && <Badge>{t(result.enabled ? "enabled" : "disabled")}</Badge>}
      {admin && result && <div className={layout.row + " sm:ml-auto"}>
        {result.enabled ? <>
          <Button variant="outline" onClick={() => setConfirm("rotate")}>{t("rotateToken")}</Button>
          <Button variant="ghost" className="text-danger" onClick={() => setConfirm("revoke")}>{t("revokeToken")}</Button>
        </> : <Action run={issue}>{t("generateToken")}</Action>}
      </div>}
    </div>
    {feedback}
    {admin && result?.token && <div className="grid min-w-0 grid-cols-1 gap-2" key={result.token}>
      <div className={layout.row}>
        <p className={layout.grow}>{t("metricsTokenHint")}</p>
        <Button variant="outline" size="sm" onClick={() => setResult({ enabled: result.enabled })}>{t("hide")}</Button>
      </div>
      <CopyValue text={result.token} />
      <strong translate="no" className="mt-2">prometheus.yml</strong>
      <CopyValue text={`scrape_configs:
  - job_name: meshtern
    scheme: ${location.protocol.slice(0, -1)}
    metrics_path: /metrics
    authorization: { credentials: "${result.token}" }
    static_configs:
      - targets: ["${target}"]`} />
    </div>}
    {admin && confirm && <Modal title={t(confirm === "rotate" ? "rotateToken" : "revokeToken")} close={close}>
      <ActionForm danger label={t(confirm === "rotate" ? "rotateToken" : "revokeToken")}
        cancel={close} run={confirm === "rotate" ? issue : revoke}>
        <p>{t(confirm === "rotate" ? "rotateTokenHint" : "revokeTokenHint")}</p>
      </ActionForm>
    </Modal>}
  </Card>;
}

export function Alerts() {
  return <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
    <WebhookAlerts />
    <MetricsCard />
  </div>;
}
