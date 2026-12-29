import { useEffect, useState } from "react";
import { ArrowUpRight, Laptop, Plus, Server, ShieldCheck, UserPlus, Waypoints, X } from "lucide-react";
import type { Delivery, Progress } from "@/lib/api";
import { Action, Alert, dateTime, Empty, errorText, useBoard, useText } from "@/components/shared/ui";
import { Pending } from "@/components/shared/device-actions";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { TelemetryChart } from "@/components/shared/charts";
import { Online } from "./satellites";

const countFormat = new Intl.NumberFormat();
const rateFormat = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 });

export function RecentDeliveries({ limit }: { limit?: number }) {
  const { request, showSync, data } = useBoard();
  const t = useText();
  const [recent, setRecent] = useState<Delivery[]>();
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    request<Delivery[]>("/operations", { signal: controller.signal }).then(items => {
      setRecent(items.slice(0, limit));
      setError("");
    }).catch(failure => { if (!controller.signal.aborted) setError(errorText(t, failure)); });
    return () => controller.abort();
  }, [request, data.policy_rev, limit, t]);
  return <>
    <Alert message={error} />
    <div className="records" aria-busy={!recent && !error}>
      {recent?.map(item => <Action key={item.id} variant="ghost" run={async () =>
        showSync(await request<Progress>(`/operations/${item.id}`))}>
        <ShieldCheck />{t("revision")}{item.rev}
        <small><time dateTime={new Date(item.accepted).toISOString()}>{dateTime(item.accepted)}</time></small><ArrowUpRight />
      </Action>)}
      {recent?.length === 0 && !error && <Empty title={t("noDeliveries")} />}
    </div>
  </>;
}

export function Dashboard() {
  const { data, can, show, deploy, enroll, newPolicy, canDeploy, canEnroll, delegated } = useBoard();
  const t = useText();
  const s = data.summary;
  const metrics = [
    [Laptop, t("onlineDevices"), can("devices:read") && countFormat.format(s.devices_online), s.devices_total, "devices"],
    [Server, t("onlineSatellites"), can("satellites:read") && countFormat.format(s.satellites_online), s.satellites_total, "edges"],
    [ShieldCheck, t("accessRules"), can("policies:read") && countFormat.format(s.rules_total), null, "policies"],
    [Waypoints, t("directRate"), data.telemetry && rateFormat.format(data.telemetry.fleet.p2p_ratio), null, "devices"],
  ] as const;
  return <>
    <div className="page-title">
      <h1>{t("dashboard")}</h1>
      <div className="row push">
        {(can("policies:write") || delegated) && <Button variant="outline" onClick={newPolicy}><ShieldCheck />{t("newPolicy")}</Button>}
        {canEnroll && <Button variant="outline" onClick={enroll}><UserPlus />{t("enrollDevices")}</Button>}
        {canDeploy && <Button onClick={deploy}><Plus />{t("deploySatellite")}</Button>}
      </div>
    </div>
    <div className="mb-4 grid gap-3 tabular-nums max-lg:grid-cols-2 lg:auto-cols-fr lg:grid-flow-col lg:gap-4">
      {metrics.map(([Icon, label, value, total, destination]) => value &&
        <button key={label} type="button" onClick={() => show(destination)}
          className="card flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-5 text-left shadow-xs motion-safe:transition-[transform,background-color,border-color,box-shadow] motion-safe:duration-150 only:col-span-full hover:border-border-hover hover:bg-muted hover:shadow-sm motion-safe:hover:-translate-y-0.5 active:translate-y-0 active:scale-[0.99] active:bg-secondary max-sm:p-3">
          <span className="flex w-full items-center justify-between gap-1 text-sm font-medium">
            {label}<Icon className="size-5 shrink-0 text-secondary-foreground" />
          </span>
          <span className="mt-auto">
            <strong className="text-3xl tracking-tight max-sm:text-2xl">{value}</strong>
            {total !== null && <span className="ml-1 text-base text-secondary-foreground"> / {countFormat.format(total)}</span>}
          </span>
        </button>)}
    </div>
    {data.telemetry && <Card className="mb-4">
      <TelemetryChart className="grid gap-6 xl:grid-cols-2" />
    </Card>}
    <div className="mb-4 grid gap-4 lg:auto-cols-fr lg:grid-flow-col empty:hidden">
      {can("devices:read") && <Card>
        <div className="row">
          <h2>{t("pendingEnrollments")} · {s.pending_enrollments}</h2>
          <Button variant="link" size="sm" className="ml-auto px-0" onClick={() => show("pending")}>{t("viewAll")}<ArrowUpRight /></Button>
        </div>
        <Pending compact />
      </Card>}
      {can("satellites:read") && <Card>
        <div className="row">
          <h2>{t("edgeNodeStatus")}</h2>
          <Button variant="link" size="sm" className="ml-auto px-0" onClick={() => show("edges")}>{t("viewAll")}<ArrowUpRight /></Button>
        </div>
        <div className="records">
          {data.satellites.slice(0, 5).map(node => <article key={node.id}>
            <Server /><strong className="grow">{node.name}</strong>
            <small>{node.region}</small><Online node={node} />
          </article>)}
          {!data.satellites.length && <Empty title={t("noEdgeNodes")} />}
        </div>
      </Card>}
    </div>
    <Card>
      <h2>{t("recentChanges")}</h2>
      <RecentDeliveries limit={5} />
    </Card>
  </>;
}

export function DeviceSummary() {
  const { data, can, show, newPolicy, delegated } = useBoard();
  const t = useText();
  const s = data.summary;
  const preference = `onboarding.dismissed.${data.actor.tenant}.${data.actor.id}`;
  const [dismissed, dismiss] = useState(() => localStorage.getItem(preference) === "1");
  const onboarding = !dismissed && s.networks_total > 0 && !s.satellites_online && (can("policies:write") || delegated);
  return <>
    {!s.networks_total && can("networks:read") && can("networks:write", true) &&
      <div className="notice">{t("firstNetworkHint")}
        <Button variant="outline" className="push" onClick={() => show("networks")}>{t("createANetwork")}<ArrowUpRight /></Button>
      </div>}
    {onboarding && <Card className="mb-4 flex items-start gap-2 p-3 sm:items-center" aria-label={t("gettingStarted")}>
      <small className="grow">{t("gettingStartedHint")}</small>
      <Button variant="ghost" size="sm" onClick={newPolicy}><ShieldCheck />{t("allowServiceAccess")}</Button>
      <Button variant="ghost" size="icon" aria-label={t("dismissOnboarding")} onClick={() => {
        localStorage.setItem(preference, "1");
        dismiss(true);
      }}><X /></Button>
    </Card>}
  </>;
}
