import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useEffect, useState, type ReactNode } from "react";
import { BellRing, Building2, Fingerprint, Network, LockKeyhole, ShieldCheck } from "lucide-react";
import { protocols, type Settings } from "@/lib/api";
import { AppearanceControls } from "@/components/shared/appearance";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import * as Tabs from "@radix-ui/react-tabs";
import { approvalOptions } from "./groups";
import { Alerts } from "./settings-alerts";
import { Maintenance } from "./settings-maintenance";
import {
  ActionForm, ActionSwitch, Alert, changedProtocols, errorText, list, Modal, useBoard, useText, value,
} from "@/components/shared/ui";

export { AuditLog } from "./audit";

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

function SettingsForm({ title, description, children, run, writable: allowed }: {
  writable?: boolean;
  title: string; description: string; children: ReactNode; run: (form: FormData) => Promise<void>;
}) {
  const { can } = useBoard();
  const t = useText();
  const writable = allowed ?? can("settings:write", true);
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

function CaptchaPolicy({ config, disabled }: { config: Settings; disabled: boolean }) {
  const t = useText();
  const [mode, setMode] = useState<string>(config.captcha_mode);
  return <>
    <Setting>{t("captchaPolicy")}
      <Select name="captcha_mode" disabled={disabled} value={mode} onValueChange={setMode}
        options={[
          { id: "off", name: t("captchaOff") }, { id: "on_failure", name: t("captchaOnFailure") },
          { id: "always", name: t("captchaAlways") },
        ]} />
    </Setting>
    {mode === "on_failure" && <Setting>{t("captchaThreshold")}
      <Input type="number" name="captcha_threshold" disabled={disabled} min={1} max={20} required defaultValue={config.captcha_threshold} />
    </Setting>}
  </>;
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
  const general = <SettingsForm key={config.updated_at} title={t("organizationInfo")} description={t("publicAddressHint")} run={form => save({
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

  const admin = can("settings:admin", true);
  const write = can("settings:write", true);
  const retention = admin || can("audit:admin", true);
  const security = <SettingsForm key={config.updated_at} title={t("signInPolicy")} description={t("signInPolicyHint")}
    writable={write && retention} run={form => save({
      audit_retention_days: Number(form.get("audit_retention_days")),
      ...(admin && {
        captcha_mode: value(form, "captcha_mode") as Settings["captcha_mode"],
        captcha_threshold: form.has("captcha_threshold") ? Number(form.get("captcha_threshold")) : undefined,
        require_admin_mfa: form.has("require_admin_mfa"),
        min_password_len: Number(form.get("min_password_len")),
        session_ttl_hours: Number(form.get("session_ttl_hours")),
        login_rate_per_min: Number(form.get("login_rate_per_min")),
        trusted_proxies: list(form, "trusted_proxies").join(","),
      }),
    })}>
    <CaptchaPolicy config={config} disabled={!admin} />
    <Setting>{t("loginRatePerMin")}
      <Input type="number" name="login_rate_per_min" disabled={!admin} min={5} max={300} required defaultValue={config.login_rate_per_min} />
    </Setting>
    <Setting>
      <span>{t("enforceAdminMfa")}<small id="mfa-hint">{t("adminMfaHint")}</small></span>
      <Switch name="require_admin_mfa" disabled={!admin} aria-label={t("enforceAdminMfa")} aria-describedby="mfa-hint" defaultChecked={config.require_admin_mfa} />
    </Setting>
    <Setting>{t("passwordMinimum")}
      <Input type="number" name="min_password_len" disabled={!admin} min={8} max={128} required defaultValue={config.min_password_len} />
    </Setting>
    <Setting>{t("sessionHours")}
      <Input type="number" name="session_ttl_hours" disabled={!admin} min={1} max={720} required defaultValue={config.session_ttl_hours} />
    </Setting>
    <Setting>
      <span>{t("auditV2.retention")}<small id="retention-hint">{t("auditV2.retentionHint")}</small></span>
      <Input type="number" name="audit_retention_days" disabled={!retention} min={7} max={3650} required
        aria-describedby="retention-hint" defaultValue={config.audit_retention_days} />
    </Setting>
    <Setting>{t("trustedProxies")}
      <Textarea name="trusted_proxies" disabled={!admin} defaultValue={config.trusted_proxies.split(",").join("\n")}
        placeholder={"192.0.2.10\n198.51.100.0/24"} className="font-mono text-[13px]" />
    </Setting>
  </SettingsForm>;

  const network = <SettingsForm key={config.updated_at} title={t("networkAccess")} description={t("networkDefaultsHint")} run={form => save({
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
          disabled={!config.oidc_configured || !write || !admin}
          run={oidc_enabled => save({ oidc_enabled })} />
      </div>
    </div>
    {admin && <div className={layout.row + " border-t bg-muted/50 px-4 py-3.5 sm:px-6"}>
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
    { id: "alerts", label: t("alertsAndMonitoring"), icon: BellRing, content: <Alerts /> },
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
