import { useEffect, useState } from "react";
import { ArrowUpRight, CircleCheck, Waypoints, Laptop, Plus, Satellite, ShieldCheck, UserPlus, X } from "lucide-react";
import type { Delivery, Progress } from "@/lib/api";
import { Action, Alert, dateTime, Empty, errorText, useBoard, useText } from "@/components/shared/ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { TelemetryChart } from "@/components/shared/charts";
import { Online } from "./satellites";
import { Pending } from "./devices";

const countFormat = new Intl.NumberFormat();
const rateFormat = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 });

export function Dashboard() {
  const { data, can, show, request, track, deploy, enroll, newPolicy, canDeploy, canEnroll, delegated } = useBoard();
  const t = useText();
  const [recent, setRecent] = useState<Delivery[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    request<Delivery[]>("/operations", { signal: controller.signal }).then(items => {
      setRecent(items.slice(0, 5));
      setError("");
    }).catch(failure => { if (!controller.signal.aborted) setError(errorText(t, failure)); });
    return () => controller.abort();
  }, [request, data.policy_rev, t]);
  const s = data.summary;
  const preference = `onboarding.dismissed.${data.actor.tenant}.${data.actor.id}`;
  const [dismissed, dismiss] = useState(() => localStorage.getItem(preference) === "1");
  const activeDevices = data.devices.filter(device => !device.satellite && device.status === "active").length;
  const canWrite = can("policies:write") || delegated;
  const steps = [
    [Satellite, s.satellites_online ? t("networkReady") : t("deploySatellite"), s.satellites_online > 0,
      canDeploy || can("satellites:read"), canDeploy ? deploy : () => show("satellites")],
    [Laptop, t("enrollDevices"), activeDevices >= 2,
      canEnroll || can("devices:read"), canEnroll ? enroll : () => show("devices")],
    [ShieldCheck, t("allowServiceAccess"), s.rules_total > 0,
      canWrite || can("policies:read"), canWrite ? newPolicy : () => show("policies")],
  ] as const;
  const onboarding = !dismissed && steps.some(([, , done, available]) => available && !done);
  const metrics = [
    [Satellite, t("onlineSatellites"), s.satellites_online, s.satellites_total, "satellites:read"],
    [Laptop, t("onlineDevices"), s.devices_online, s.devices_total, "devices:read"],
    [ShieldCheck, t("policies"), s.rules_total, null, "policies:read"],
  ] as const;
  return <>
    <div className="page-title">
      <h1>{t("dashboard")}</h1>
      {!onboarding && <div className="row push">
        {canWrite && <Button variant="outline" onClick={newPolicy}><ShieldCheck />{t("newPolicy")}</Button>}
        {canEnroll && <Button variant="outline" onClick={enroll}><UserPlus />{t("enrollDevice")}</Button>}
        {canDeploy && <Button onClick={deploy}><Plus />{t("deploySatellite")}</Button>}
      </div>}
    </div>
    {onboarding && <Card className="mb-4 flex items-start gap-2 p-3 sm:items-center" aria-label={t("gettingStarted")}>
      <ol className="m-0 flex flex-1 list-none flex-wrap gap-2 p-0">
        {steps.map(([Icon, label, done, available, run]) => <li key={label} className="grow">
          <Button variant="ghost" className="w-full justify-start" disabled={!available} onClick={run}>
            {done ? <CircleCheck aria-label={t("complete")} /> : <Icon />}{label}
            {available && !done && <ArrowUpRight className="text-muted-foreground" />}
          </Button>
        </li>)}
      </ol>
      <Button variant="ghost" size="icon" aria-label={t("dismissOnboarding")} onClick={() => {
        localStorage.setItem(preference, "1");
        dismiss(true);
      }}><X /></Button>
    </Card>}
    <div className="metrics">
      {metrics.map(([Icon, label, count, total, permission]) => can(permission) &&
        <Card key={permission + label}>
          <div className="row">{label}<Icon className="push text-muted-foreground" /></div>
          <strong className="text-3xl">{countFormat.format(count)}</strong>
          {total !== null && <span className="ml-1 text-base text-secondary-foreground"> / {countFormat.format(total)}</span>}
        </Card>)}
      {data.telemetry && <Card>
        <div className="row">{t("directRate")}<Waypoints className="push text-muted-foreground" /></div>
        <strong className="text-3xl">{rateFormat.format(data.telemetry.fleet.p2p_ratio)}</strong>
      </Card>}
    </div>
    {data.telemetry && <Card className="mb-4"><TelemetryChart className="grid gap-6 xl:grid-cols-2" /></Card>}
    {!s.networks_total && can("networks:read") && can("networks:write", true) &&
      <div className="notice">{t("firstNetworkHint")}
        <Button className="push" onClick={() => show("networks")}>{t("createANetwork")}<ArrowUpRight /></Button>
      </div>}
    <div className="operations">
      {can("devices:read") && <Card>
        <h2>{t("pendingEnrollments")} · {s.pending_enrollments}
          <Button variant="link" size="sm" className="ml-auto" onClick={() => show("devices")}>{t("devices")}<ArrowUpRight /></Button>
        </h2>
        {data.pending.length ? <Pending compact /> : <Empty title={t("noDevicesAwaitingApproval")} />}
      </Card>}
      {can("satellites:read") && <Card>
        <h2>{t("coreSatelliteStatus")}
          <Button variant="link" size="sm" className="ml-auto" onClick={() => show("satellites")}>{t("satellites")}<ArrowUpRight /></Button>
        </h2>
        <div className="records">
          {data.satellites.slice(0, 5).map(node => <article key={node.id}>
            <Satellite /><strong className="grow">{node.name}</strong>
            <small>{node.region}</small><Online node={node} />
          </article>)}
          {!data.satellites.length && <Empty title={t("noSatellitesYet")} />}
        </div>
      </Card>
      }
    </div>
    <Card className="recent">
      <h2>{t("recentDeliveries")}</h2>
      <Alert message={error} />
      <div className="records">
        {recent.map(item => <Action key={item.id} variant="ghost" className="h-auto justify-start gap-3 whitespace-normal" run={async () =>
          track(await request<Progress>(`/operations/${item.id}`))}>
          <ShieldCheck />{t("revision")}{item.rev}
          <small><time dateTime={new Date(item.accepted).toISOString()}>{dateTime(item.accepted)}</time></small><ArrowUpRight />
        </Action>)}
        {!recent.length && !error && <Empty title={t("noDeliveries")} />}
      </div>
    </Card>
  </>;
}
