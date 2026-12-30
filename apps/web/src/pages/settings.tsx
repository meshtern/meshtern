import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useEffect, useState, type ReactNode } from "react";
import { Activity, BellRing, Building2, Fingerprint, Network, LockKeyhole, Clock3, Copy, DatabaseBackup, Download, KeyRound, Plus, ShieldCheck, type LucideIcon } from "lucide-react";
import {
  protocols, type CertMeta, type CertificateStatus, type Settings as ApiSettings,
  type MetricsConfig, type Webhook, type WebhookTestResult,
} from "@/lib/api";
import { AppearanceControls } from "@/components/shared/appearance";
import { CopyValue, useCopy } from "@/components/shared/auth";
import { certificateLifetime, useRotateCertificate } from "@/components/shared/device-actions";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import * as Tabs from "@radix-ui/react-tabs";
import { approvalOptions } from "./groups";
import {
  Action, ActionForm, ActionSwitch, Alert, changedProtocols, Checks, dateTime, Empty, errorText, list, localDate, Modal,
  time, useBoard, useText, value, type Text,
} from "@/components/shared/ui";

export { AuditLog } from "./audit";

type Settings = ApiSettings & { audit_retention_days: number };

function Provider({ close, reload }: { close: () => void; reload: () => Promise<void> }) {
  const { data, request } = useBoard();
  const t = useText();
  const endpoints = ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "redirect_uri"] as const;
  return <Modal title={t("configureSingleSignOn")} close={close} wide>
    <ActionForm label={t("saveOidcSettings")} cancel={close} run={async form => {
      const urls = Object.fromEntries(endpoints.map(name => [name, value(form, name)]));
      const mapping = data.groups.map((group, index) => [value(form, "claim" + index), group.name])
        .filter(([claim]) => claim);
      await request("/provider", { method: "PUT", body: {
        ...urls, client_id: value(form, "client"), client_secret: value(form, "secret") || null,
        ca: value(form, "ca") || null, group_mapping: Object.fromEntries(mapping),
      } });
      await reload();
      close();
    }}>
      {endpoints.map(name => <Label key={name}>{t(name)}
        <Input type="url" name={name} required placeholder="https://"
          defaultValue={name === "redirect_uri" ? location.origin + "/oidc/callback" : ""} />
      </Label>)}
      <div className={layout.split}>
        <Label>{t("clientId")}<Input name="client" required /></Label>
        <Label>{t("clientSecret")}<Input name="secret" type="password" autoComplete="off" /></Label>
      </div>
      <Label>{t("customCaOptional")}<Textarea name="ca" placeholder="PEM" /></Label>
      {data.groups.length > 0 && <details className={layout.details}>
        <summary className={layout.summary}>{t("externalGroupMappings")}</summary>
        {data.groups.map((group, index) => <Label key={group.name}>{group.name}
          <Input name={"claim" + index} placeholder={t("groupNameAtProvider")} />
        </Label>)}
      </details>}
      <small>{t("oidcReplacementNotice")}</small>
    </ActionForm>
  </Modal>;
}

function SupportGrants() {
  const { data, request, refresh, can } = useBoard();
  const t = useText();
  const [panel, open] = useState("");
  const [created, setCreated] = useState("");
  const close = () => open("");
  const admin = can("settings:admin", true);
  return <>
    {data.delegations && <>
      <div className={layout.row + " mt-6 mb-4"}>
        <h2 className="m-0">{t("supportGrants")}</h2>
        {admin && <Button className="ml-auto" onClick={() => open("delegate")}>
          <Plus />{t("grantAccess")}</Button>}
      </div>
      {created && <div data-slot="notice" className={layout.notice}>{t("delegationId")}<CopyValue text={created} /></div>}
      <div className={layout.records}>
        {data.delegations.map(item => {
          const active = !item.revoked && item.expires > Date.now();
          return <article className={layout.record} key={item.id}>
            <Clock3 />
            <div className={layout.grow}><strong>{item.scopes.map(id =>
              data.networks.find(net => net.id === id)?.name ?? id).join(", ")}</strong>
              <small>{item.id}</small>
            </div>
            <div className={layout.grow}>{t("operator")}{item.operator.slice(0, 12)}…
              <small>{dateTime(item.expires)}</small>
            </div>
            {active && admin && <Action run={async () => {
              await request(`/delegations/${item.id}`, { method: "DELETE" });
              if (created === item.id) setCreated("");
              await refresh();
            }}>{t("revokeAccess")}</Action>}
            {!active && <span>{item.revoked ? t("revoked") : t("expired")}</span>}
          </article>;
        })}
        {!data.delegations.length && <Empty title={t("noSupportGrants")} />}
      </div>
    </>}
    {panel === "delegate" && <Modal title={t("grantSupportAccess")} close={close}>
      <ActionForm run={async form => {
        const grant = await request<{ id: string }>("/delegations", { body: {
          operator: value(form, "operator"), scopes: form.getAll("scope"), expires: time(form, "expires"),
        } });
        setCreated(grant.id);
        close();
        await refresh();
      }} label={t("confirmGrant")} cancel={close}>
        <Label>{t("platformOperatorId")}<Input required name="operator" /></Label>
        <Checks title={t("networkScope")} name="scope" options={data.networks} />
        <Checks title={t("groupScope")} name="scope"
          options={data.groups.map(item => ({ id: item.name, name: item.name }))} />
        <Label>{t("expiration")}<Input type="datetime-local" name="expires" required
          defaultValue={localDate(Date.now() + 3600000)} /></Label>
      </ActionForm>
    </Modal>}
  </>;
}

function SettingsForm({ title, description, children, run }: {
  title: string; description: string; children: ReactNode; run: (form: FormData) => Promise<void>;
}) {
  const { can } = useBoard();
  const t = useText();
  const writable = can("settings:write", true);
  return <Card className="w-full overflow-hidden p-0 max-sm:p-0
    [&_form>[role=alert]]:mx-4 [&_form>[role=alert]]:mt-0 sm:[&_form>[role=alert]]:mx-6">
    <header className="space-y-1 border-b px-4 py-5 sm:px-6">
      <h2 className="m-0">{title}</h2>
      <p className="text-sm text-secondary-foreground">{description}</p>
    </header>
    <ActionForm disabled={!writable} label={writable ? t("saveChanges") : t("readOnly")}
      footerClassName="mt-0 border-t bg-muted/50 px-4 py-3.5 sm:px-6" run={run}>
      <fieldset disabled={!writable} className="divide-y px-4 sm:px-6
        [&_[data-slot=select-trigger]]:w-52 [&_[data-slot=select-trigger]]:max-w-full [&_input[type=number]]:w-28
        [&_input:not([type=number])]:max-w-md [&_textarea]:max-w-md">
        {children}
      </fieldset>
    </ActionForm>
  </Card>;
}

function Setting({ children }: { children: ReactNode }) {
  return <Label className="flex-row flex-wrap items-center justify-between gap-x-6 gap-y-2 py-3 sm:grid sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)] sm:[&>:is(input,button,textarea)]:justify-self-end
    has-[textarea]:items-start has-[textarea]:py-4 has-[[role=switch]]:flex-nowrap has-[[role=switch]]:py-4
    [&_small]:mt-1 [&_small]:font-normal">{children}</Label>;
}

function CaptchaPolicy({ config }: { config: Settings }) {
  const t = useText();
  const [mode, setMode] = useState<string>(config.captcha_mode);
  useEffect(() => setMode(config.captcha_mode), [config.captcha_mode]);
  return <>
    <Setting>{t("captchaPolicy")}
      <Select name="captcha_mode" value={mode} onValueChange={setMode}
        options={[
          { id: "off", name: t("captchaOff") }, { id: "on_failure", name: t("captchaOnFailure") },
          { id: "always", name: t("captchaAlways") },
        ]} />
    </Setting>
    {mode === "on_failure" && <Setting>{t("captchaThreshold")}
      <Input type="number" name="captcha_threshold" min={1} max={20} required defaultValue={config.captcha_threshold} />
    </Setting>}
  </>;
}

function RemainingDays({ days }: { days: number }) {
  const t = useText();
  return <Badge className={days < 30 ? "bg-(--status-warn)/15 text-foreground" : undefined}>
    {certificateLifetime(t, days)}
  </Badge>;
}

function MaintenanceHeading({ icon: Icon, title }: { icon: LucideIcon; title: string }) {
  return <h2 className="m-0 flex items-center gap-2.5">
    <span className={layout.iconTile}><Icon /></span>{title}
  </h2>;
}

function CertificateCard({ title, icon, cert, children, action }: {
  title: string; icon: LucideIcon; cert: CertMeta; children: ReactNode; action: ReactNode;
}) {
  const t = useText();
  const copy = useCopy();
  return <Card aria-label={title} className="space-y-3 tabular-nums sm:p-6">
    <div className={layout.row + " justify-between"}>
      <MaintenanceHeading icon={icon} title={title} />
      {action}
    </div>
    <div className="flex items-center gap-2 text-secondary-foreground">
      <span className="shrink-0">SHA-256</span>
      <code translate="no" className="min-w-0 truncate" title={cert.fingerprint}>{cert.fingerprint}</code>
      <Action variant="ghost" size="sm" aria-label={t("copyFingerprint")} run={() => copy(cert.fingerprint)}>
        <Copy />{t("copy")}
      </Action>
    </div>
    <div className={layout.row}>
      <span className="text-secondary-foreground">{t("expires")}</span>
      <time dateTime={new Date(cert.not_after).toISOString()}>{dateTime(cert.not_after)}</time>
      <RemainingDays days={cert.days_remaining} />
    </div>
    {children}
  </Card>;
}

type MaintenanceProps = { config: Settings; save: (changes: Partial<Settings>) => Promise<void> };

function Certificates({ config, save }: MaintenanceProps) {
  const { data, request, refresh, can, notify } = useBoard();
  const t = useText();
  const rotate = useRotateCertificate();
  const [certs, setCerts] = useState<CertificateStatus>();
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [editing, edit] = useState(false);
  const reload = () => {
    setError("");
    setAttempt(value => value + 1);
  };
  useEffect(() => {
    const controller = new AbortController();
    request<CertificateStatus>("/settings/certificates", { signal: controller.signal }).then(status => {
      if (controller.signal.aborted) return;
      setCerts(status);
      setError("");
    }).catch(failure => { if (!controller.signal.aborted) setError(errorText(t, failure)); });
    return () => controller.abort();
  }, [request, t, data.summary.expiring_certs, attempt]);

  const failure = error && <div className={layout.row + " col-span-full"}>
    <Alert message={error} />
    <Button variant="outline" onClick={reload}>{t("retry")}</Button>
  </div>;
  if (!certs) return failure || <p className="col-span-full" role="status">{t("connecting")}</p>;
  const admin = can("settings:admin", true);
  const close = () => edit(false);
  return <>
    {failure}
    <CertificateCard title={t("caCertificate")} icon={ShieldCheck} cert={certs.ca} action={
      <Action run={() => request("/settings/ca.pem", { download: "meshtern-ca.pem" })}>
        <Download />{t("downloadCa")}
      </Action>
    }>
      <small>{t("caCertificateHint")}</small>
    </CertificateCard>
    <CertificateCard title={t("serverCertificate")} icon={KeyRound} cert={certs.server} action={
      admin && <Button variant="outline" onClick={() => edit(true)}>{t("editServerSans")}</Button>
    }>
      <div className={layout.row} translate="no">
        <span className="text-secondary-foreground">SAN</span>
        {certs.server.sans.map(host => <Badge className="max-w-full wrap-anywhere whitespace-normal" key={host}>{host}</Badge>)}
      </div>
    </CertificateCard>
    {certs.expiring_devices.length > 0 && <Card className="col-span-full sm:p-6">
      <h2 className="m-0">{t("expiringDeviceCerts")}</h2>
      <div className={layout.compactRecords}>
        {certs.expiring_devices.map(device => <article key={device.id} className={layout.record}>
          <span className={layout.grow}>{device.name}</span>
          <RemainingDays days={device.days_remaining} />
          {device.rotate_requested ? <Badge>{t("rotationQueued")}</Badge> :
            can("devices:admin") && (!device.satellite || can("satellites:admin")) && <Action size="sm" run={async () => {
              await rotate(device.id);
              reload();
            }}>{t("rotateNow")}</Action>}
        </article>)}
      </div>
    </Card>}
    <Card className={layout.row + " justify-between sm:px-6 last:col-span-full"}>
      <strong>{t("autoRotateCerts")}</strong>
      <ActionSwitch label={t("autoRotateCerts")} checked={config.auto_rotate_certs}
        disabled={!can("settings:write", true)} run={auto_rotate_certs => save({ auto_rotate_certs })} />
    </Card>
    {editing && admin && <Modal title={t("editServerSans")} close={close}>
      <ActionForm label={t("reissueCertificate")} cancel={close} run={async form => {
        await request<CertMeta>("/settings/certificates/server/reissue", { body: { hosts: list(form, "hosts") } });
        close();
        reload();
        notify(t("certificateReissued"));
        await refresh();
      }}>
        <Label>{t("sanHosts")}
          <Textarea name="hosts" required rows={5} defaultValue={certs.server.sans.join("\n")} />
        </Label>
        <small>{t("reissueHint")}</small>
      </ActionForm>
    </Modal>}
  </>;
}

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
      <p>{t("metricsTokenHint")}</p>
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

function Maintenance({ config, save }: MaintenanceProps) {
  const { data, request, can } = useBoard();
  const t = useText();
  const admin = can("settings:admin", true);
  return <div className="space-y-4">
    <Card className="flex flex-wrap items-center justify-between gap-3 py-4 sm:px-6
      [&>[data-slot=copy]]:items-center [&>[data-slot=copy]]:bg-muted/50 [&>[data-slot=copy]]:p-1 [&>[data-slot=copy]]:pl-3">
      <div className="flex flex-wrap items-center gap-x-8 gap-y-2">
        <span className="text-secondary-foreground">{t("systemVersion")} <strong translate="no" className="ml-2 text-foreground">MeshTern {config.version}</strong></span>
        <span className="text-secondary-foreground">{t("revision")}<strong className="ml-2 text-foreground">{data.policy_rev}</strong></span>
      </div>
      <CopyValue text={data.actor.tenant} />
    </Card>
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
      <Certificates config={config} save={save} />
      {admin && <Card className={layout.row + " sm:p-6"}>
        <span className={layout.iconTile}><DatabaseBackup /></span>
        <div className={layout.grow}><strong>{t("onlineBackup")}</strong><small>meshtern-backup.db</small></div>
        <Action run={() => request("/settings/backup", { method: "POST", download: "meshtern-backup.db" })}>
          <Download />{t("downloadBackup")}
        </Action>
      </Card>}
    </div>
    <SupportGrants />
  </div>;
}

export function OrganizationSettings() {
  const { request, refresh, can, notify, query, setQuery } = useBoard();
  const t = useText();
  const [desktop, setDesktop] = useState(() => matchMedia("(min-width: 64rem)").matches);
  useEffect(() => {
    const media = matchMedia("(min-width: 64rem)");
    const update = () => setDesktop(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  const [config, setConfig] = useState<Settings>();
  const [error, setError] = useState("");
  const [provider, configure] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    request<Settings>("/settings", { signal: controller.signal }).then(setConfig)
      .catch(failure => { if (!controller.signal.aborted) setError(errorText(t, failure)); });
    return () => controller.abort();
  }, [request, t]);

  const heading = <div className={layout.pageTitle}><h1>{t("settings")}</h1></div>;
  if (!config) return <div>
    {heading}{error ? <Alert message={error} /> : <p role="status">{t("connecting")}</p>}
  </div>;
  const save = async (changes: Partial<Settings>) => {
    const body = Object.fromEntries(Object.entries(changes).filter(([key, value]) =>
      value !== config[key as keyof Settings]));
    const next = await request<Settings>("/settings", { method: "PUT", body });
    setConfig(next);
    await refresh();
    notify(t("settingsSaved"));
  };
  const general = <SettingsForm title={t("organizationInfo")} description={t("publicAddressHint")} run={form => save({
    organization: value(form, "organization"),
    public_url: value(form, "public_url") || null,
    public_grpc: value(form, "public_grpc") || null,
    default_language: value(form, "default_language") as Settings["default_language"],
    default_timezone: value(form, "default_timezone"),
  })}>
    <Setting>{t("organizationName")}
      <Input name="organization" required defaultValue={config.organization} />
    </Setting>
    <Setting>{t("publicUrl")}
      <Input type="url" name="public_url" defaultValue={config.public_url ?? ""} placeholder="https://console.example.com" />
    </Setting>
    <Setting>{t("publicGrpc")}
      <Input type="url" name="public_grpc" defaultValue={config.public_grpc ?? ""} placeholder="https://control.example.com:3002" />
    </Setting>
    <Setting>{t("defaultLanguage")}
      <Select name="default_language" defaultValue={config.default_language} options={[
        { id: "zh-CN", name: "简体中文" }, { id: "en-US", name: "English" },
      ]} />
    </Setting>
    <Setting>{t("defaultTimezone")}
      <Input name="default_timezone" required defaultValue={config.default_timezone}
        list="timezones" placeholder="Asia/Shanghai" />
    </Setting>
    <datalist id="timezones">
      <option value="UTC" />
      {Intl.supportedValuesOf("timeZone").map(zone => <option key={zone} value={zone} />)}
    </datalist>
  </SettingsForm>;

  const security = <SettingsForm title={t("signInPolicy")} description={t("signInPolicyHint")} run={form => save({
    captcha_mode: value(form, "captcha_mode") as Settings["captcha_mode"],
    captcha_threshold: form.has("captcha_threshold") ? Number(form.get("captcha_threshold")) : undefined,
    require_admin_mfa: form.has("require_admin_mfa"),
    min_password_len: Number(form.get("min_password_len")),
    session_ttl_hours: Number(form.get("session_ttl_hours")),
    login_rate_per_min: Number(form.get("login_rate_per_min")),
    audit_retention_days: Number(form.get("audit_retention_days")),
    trusted_proxies: list(form, "trusted_proxies").join(","),
  })}>
    <CaptchaPolicy config={config} />
    <Setting>{t("loginRatePerMin")}
      <Input type="number" name="login_rate_per_min" min={5} max={300} required defaultValue={config.login_rate_per_min} />
    </Setting>
    <Setting>
      <span>{t("enforceAdminMfa")}<small id="mfa-hint">{t("adminMfaHint")}</small></span>
      <Switch name="require_admin_mfa" aria-label={t("enforceAdminMfa")} aria-describedby="mfa-hint" defaultChecked={config.require_admin_mfa} />
    </Setting>
    <Setting>{t("passwordMinimum")}
      <Input type="number" name="min_password_len" min={8} max={128} required defaultValue={config.min_password_len} />
    </Setting>
    <Setting>{t("sessionHours")}
      <Input type="number" name="session_ttl_hours" min={1} max={720} required defaultValue={config.session_ttl_hours} />
    </Setting>
    <Setting>
      <span>{t("auditV2.retention")}<small id="retention-hint">{t("auditV2.retentionHint")}</small></span>
      <Input type="number" name="audit_retention_days" min={7} max={3650} required
        aria-describedby="retention-hint" defaultValue={config.audit_retention_days} />
    </Setting>
    <Setting>{t("trustedProxies")}
      <Textarea name="trusted_proxies" defaultValue={config.trusted_proxies.split(",").join("\n")}
        placeholder={"192.0.2.10\n198.51.100.0/24"} className="font-mono text-[13px]" />
    </Setting>
  </SettingsForm>;

  const network = <SettingsForm title={t("networkAccess")} description={t("networkDefaultsHint")} run={form => save({
    default_transports: changedProtocols(form, config.default_transports),
    default_approval: value(form, "approval") as Settings["default_approval"],
    max_lease_secs: Number(form.get("max_lease_secs")),
    max_enrollment_key_ttl_secs: Number(form.get("max_enrollment_key_ttl_secs")),
  })}>
    <fieldset className="flex flex-wrap items-center justify-between gap-2 py-4">
      <legend className="float-left mr-4 font-medium">{t("defaultProtocols")}</legend>
      <div className="flex gap-6" translate="no">{protocols.map(protocol => <Label key={protocol}>
        <Checkbox name="transports" value={protocol} defaultChecked={config.default_transports.includes(protocol)} />
        {protocol.toUpperCase()}
      </Label>)}</div>
    </fieldset>
    <Setting>{t("defaultApproval")}
      <Select name="approval" defaultValue={config.default_approval} options={approvalOptions(t)} />
    </Setting>
    <Setting>{t("maxLeaseSeconds")}
      <Input type="number" name="max_lease_secs" min={1} max={2592000} required defaultValue={config.max_lease_secs} />
    </Setting>
    <Setting>{t("maxEnrollmentKeySeconds")}
      <Input type="number" name="max_enrollment_key_ttl_secs" min={300} max={2592000} required
        defaultValue={config.max_enrollment_key_ttl_secs} />
    </Setting>
  </SettingsForm>;

  const enabled = config.oidc_configured && config.oidc_enabled;
  const identity = <Card className="overflow-hidden p-0 max-sm:p-0">
    <div className={layout.row + " p-4 sm:p-6"}>
      <h2 className="m-0">{t("useSingleSignOn")}</h2>
      <Badge>{!config.oidc_configured ? t("notConfigured") : enabled ? t("enabled") : t("disabled")}</Badge>
      <div className="ml-auto">
        <ActionSwitch label={t("enableOidc")} checked={enabled}
          disabled={!config.oidc_configured || !can("settings:write", true)}
          run={oidc_enabled => save({ oidc_enabled })} />
      </div>
    </div>
    {can("settings:admin", true) && <div className={layout.row + " border-t bg-muted/50 px-4 py-3.5 sm:px-6"}>
      <span className={layout.grow}>{t("providerAndMappings")}</span>
      <Button onClick={() => configure(true)}>{t("configureSso")}</Button>
    </div>}
    {provider && <Provider close={() => configure(false)} reload={async () => {
      setConfig(await request<Settings>("/settings"));
      await refresh();
      notify(t("settingsSaved"));
    }} />}
  </Card>;

  const sections = [
    { id: "general", label: t("general"), icon: Building2, content: <>{general}<AppearanceControls /></> },
    { id: "security", label: t("securityAndLogin"), icon: LockKeyhole, content: security },
    { id: "network", label: t("networkDefaults"), icon: Network, content: network },
    { id: "identity", label: t("identityProvider"), icon: Fingerprint, content: identity },
    { id: "certificates", label: t("certificatesAndOperations"), icon: ShieldCheck, content: <Maintenance config={config} save={save} /> },
    { id: "alerts", label: t("alertsAndMonitoring"), icon: BellRing, content:
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
        <WebhookAlerts />
        <MetricsCard />
      </div> },
  ];
  const active = sections.find(section => section.id === query.get("tab")) ?? sections[0];
  return <>
    {heading}
    <Tabs.Root orientation={desktop ? "vertical" : "horizontal"} value={active.id}
      onValueChange={id => setQuery("tab", id === "general" ? "" : id)}
      className="items-start lg:grid lg:grid-cols-[224px_minmax(0,1fr)] lg:gap-8">
      <Tabs.List aria-label={t("settings")} className="mb-5 flex gap-1 overflow-x-auto overscroll-x-contain border-b pb-2 lg:sticky lg:top-20 lg:flex-col lg:border-none">
        {sections.map(({ id, label, icon: Icon }) => <Tabs.Trigger key={id} value={id}
          className="flex min-h-10 shrink-0 items-center gap-2.5 rounded-lg px-3 text-left font-medium text-secondary-foreground
            hover:bg-muted focus-visible:outline-offset-[-2px] data-[state=active]:bg-sidebar-active data-[state=active]:text-brand max-lg:whitespace-nowrap">
          <Icon />{label}
        </Tabs.Trigger>)}
      </Tabs.List>
      {sections.map(section => <Tabs.Content key={section.id} value={section.id}
        className="w-full min-w-0 rounded-lg focus-visible:outline-offset-2">{section.content}</Tabs.Content>)}
    </Tabs.Root>
  </>;
}
