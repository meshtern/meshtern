import * as layout from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useEffect, useState, type ReactNode } from "react";
import { Clock3, Copy, DatabaseBackup, Download, KeyRound, Plus, ShieldCheck, type LucideIcon } from "lucide-react";
import type { CertMeta, CertificateStatus, Settings } from "@/lib/api";
import { CopyValue, useCopy } from "@/components/shared/auth";
import { certificateLifetime, useRotateCertificate } from "@/components/shared/device-actions";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import {
  Action, ActionForm, ActionSwitch, Alert, Checks, dateTime, Empty, errorText, list, localDate, Modal,
  time, useBoard, useText, value,
} from "@/components/shared/ui";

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

function RemainingDays({ days }: { days: number }) {
  const t = useText();
  return <Badge className={days < 30 ? "bg-(--status-warn)/15 text-foreground" : undefined}>
    {certificateLifetime(t, days)}
  </Badge>;
}

export function MaintenanceHeading({ icon: Icon, title }: { icon: LucideIcon; title: string }) {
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
        disabled={!admin || !can("settings:write", true)} run={auto_rotate_certs => save({ auto_rotate_certs })} />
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

export function Maintenance({ config, save }: MaintenanceProps) {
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
