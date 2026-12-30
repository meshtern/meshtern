import * as layout from "@/components/shared/layout";
import { useEffect, useState } from "react";
import { ArrowUpRight, Laptop, Lightbulb, Plus, Server, ShieldCheck, UserPlus, Waypoints, X } from "lucide-react";
import type { Delivery, OperationSummary, Progress } from "@/lib/api";
import { Action, Alert, dateTime, Empty, errorText, useBoard, useText, type Text } from "@/components/shared/ui";
import { Badge } from "@/components/ui/badge";
import { Pending } from "@/components/shared/device-actions";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { cn } from "@/components/ui/cn";
import { ProgressStrip, TelemetryChart } from "@/components/shared/charts";
import { EdgeVitals, Online } from "./satellites";

const countFormat = new Intl.NumberFormat();
const rateFormat = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 });
const shortTime = new Intl.DateTimeFormat(undefined, { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" });

function changeDescription(t: Text, summary?: OperationSummary) {
  if (!summary) return t("policyUpdate");
  const changes = [
    [summary.added_rules, "addedItems", "oneRule", "ruleCount"],
    [summary.updated_rules, "updatedItems", "oneRule", "ruleCount"],
    [summary.removed_rules, "removedItems", "oneRule", "ruleCount"],
    [summary.added_resources, "addedItems", "oneResource", "resourceCount"],
    [summary.updated_resources, "updatedItems", "oneResource", "resourceCount"],
    [summary.removed_resources, "removedItems", "oneResource", "resourceCount"],
  ] as const;
  const descriptions = changes.flatMap(([count, action, single, plural]) =>
    count ? [t(action, { items: t(count === 1 ? single : plural, { count }) })] : []);
  if (!descriptions.length) {
    const kinds = {
      policy: "policyUpdate", other: "policyUpdate", revoke: "deviceRevocation",
      device: "deviceUpdated", network: "networkChange", group: "groupChange",
    } as const;
    descriptions.push(t(kinds[summary.kind]));
  }
  return [...descriptions, ...summary.labels].join(" · ");
}

function SyncBadge({ item }: { item: Delivery }) {
  const t = useText();
  if (item.state === "failed" || item.failed_executors) return <Badge className="bg-danger/10 text-danger-text">
    {item.failed_executors ? t("syncFailedCount", { count: item.failed_executors }) : t("failed")}
  </Badge>;
  if (item.state === "no_targets" || item.required_executors === 0) return <Badge>{t("inEffect")}</Badge>;
  if (!item.state) return null;
  const complete = item.state === "applied";
  return <Badge className={complete ? "bg-ok/10 text-foreground" : "bg-(--status-warn)/10 text-foreground"}>
    {t(complete ? "synced" : "syncing")}
    {item.required_executors != null && item.applied_executors != null && ` ${item.applied_executors}/${item.required_executors}`}
  </Badge>;
}

export function RecentDeliveries({ limit, split }: { limit?: number; split?: boolean }) {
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
  }, [request, data, limit, t]);
  return <>
    <Alert message={error} />
    <div className={cn(layout.records, split && "lg:grid-cols-2 lg:gap-x-6 lg:[&>*:nth-child(2)]:border-t-0")}
      aria-busy={!recent && !error}>
      {recent?.map(item => {
        const description = changeDescription(t, item.summary);
        return <Action key={item.id} variant="ghost" className="h-auto min-w-0 justify-start py-2.5 text-left tabular-nums has-[>svg]:px-1.5"
          run={async () => showSync(await request<Progress>(`/operations/${item.id}`))}>
          <span className="grid min-w-0 flex-1 gap-0.5">
            <span className="truncate text-foreground" title={description}>{description}</span>
            <small className="flex items-center gap-2 font-normal">
              {item.actor_login && <span className="truncate" translate="no">{item.actor_login}</span>}
              <code className="text-xs text-muted-foreground">#{item.rev}</code>
            </small>
          </span>
          <span className="grid justify-items-end gap-0.5">
            <SyncBadge item={item} />
            <time className="text-xs font-normal" title={dateTime(item.accepted)} dateTime={new Date(item.accepted).toISOString()}>
              {shortTime.format(item.accepted)}
            </time>
          </span>
          <ArrowUpRight className="size-3.5" />
        </Action>;
      })}
      {recent?.length === 0 && !error && <Empty title={t("noDeliveries")} />}
    </div>
  </>;
}

export function Dashboard() {
  const { data, can, show, deploy, enroll, newPolicy, canDeploy, canEnroll, delegated } = useBoard();
  const t = useText();
  const s = data.summary;
  const expiring = s.expiring_certs ?? 0;
  const outdated = s.outdated_devices ?? 0;
  const showEdges = can("satellites:read");
  const showPending = can("devices:read") && s.pending_enrollments > 0;
  const splitHistory = showEdges && showPending;
  const history = <Card className={splitHistory ? "col-span-full" : undefined}>
    <h2 className="m-0">{t("recentChanges")}</h2>
    <RecentDeliveries limit={5} split={splitHistory} />
  </Card>;
  const metrics = [
    { Icon: Laptop, label: t("onlineDevices"), destination: "devices", tint: "bg-brand-soft text-brand",
      value: can("devices:read") && countFormat.format(s.devices_online), total: s.devices_total,
      ratio: s.devices_total && s.devices_online / s.devices_total },
    { Icon: Server, label: t("onlineSatellites"), destination: "edges", tint: "bg-muted text-secondary-foreground",
      value: can("satellites:read") && countFormat.format(s.satellites_online), total: s.satellites_total,
      ratio: s.satellites_total && s.satellites_online / s.satellites_total },
    { Icon: ShieldCheck, label: t("accessRules"), destination: "policies", tint: "bg-brand-soft text-brand",
      value: can("policies:read") && countFormat.format(s.rules_total), total: undefined, ratio: undefined },
    { Icon: Waypoints, label: t("directRate"), destination: can("devices:read") ? "devices" : "edges", tint: "bg-brand-soft text-brand",
      value: data.telemetry && rateFormat.format(data.telemetry.fleet.p2p_ratio), total: undefined, ratio: data.telemetry?.fleet.p2p_ratio },
  ] as const;
  return <>
    <div className={layout.pageTitle}>
      <h1>{t("dashboard")}</h1>
      <div className={layout.row + " ml-auto"}>
        {(can("policies:write") || delegated) && <Button variant="outline" onClick={newPolicy}><ShieldCheck />{t("newPolicy")}</Button>}
        {canEnroll && <Button variant="outline" onClick={enroll}><UserPlus />{t("enrollDevices")}</Button>}
        {canDeploy && <Button onClick={deploy}><Plus />{t("deploySatellite")}</Button>}
      </div>
    </div>
    {expiring > 0 && can("settings:read", true) && <div role="status"
      className="mb-4 flex items-center justify-between gap-2 rounded-md bg-(--status-warn)/10 px-4 py-1.5 tabular-nums">
      {t(expiring === 1 ? "oneExpiringCert" : "expiringCerts", { count: expiring })}
      <Button variant="link" size="sm" onClick={() => show("settings")}>{t("settings")}<ArrowUpRight /></Button>
    </div>}
    {outdated > 0 && <div role="status"
      className="mb-4 flex items-center justify-between gap-2 rounded-md bg-(--status-warn)/10 px-4 py-1.5 tabular-nums">
      {t(outdated === 1 ? "oneOutdatedDevice" : "outdatedDevices", { count: outdated, version: data.version })}
      <div className={layout.row}>
        {can("devices:read") && data.devices.some(node => !node.satellite && node.outdated) &&
          <Button variant="link" size="sm" onClick={() => show("devices")}>{t("devices")}<ArrowUpRight /></Button>}
        {showEdges && data.satellites.some(node => node.outdated) &&
          <Button variant="link" size="sm" onClick={() => show("edges")}>{t("satellites")}<ArrowUpRight /></Button>}
      </div>
    </div>}
    <div className="mb-5 grid gap-4 tabular-nums max-lg:grid-cols-2 lg:auto-cols-fr lg:grid-flow-col">
      {metrics.map(({ Icon, label, value, total, destination, tint, ratio }) => value &&
        <div key={label} className="relative grid min-w-0 only:col-span-full motion-safe:transition-transform motion-safe:hover:-translate-y-0.5 active:scale-[0.99]">
          <button type="button" onClick={() => show(destination)} data-slot="card"
            className="flex min-w-0 flex-col gap-2 rounded-lg border bg-card px-5 pt-4 pb-8 text-left shadow-xs motion-safe:transition-colors hover:border-primary/45 hover:bg-brand-soft/40 active:bg-muted max-sm:px-3">
            <span className="flex w-full items-center justify-between gap-2 font-medium wrap-anywhere max-sm:flex-col-reverse max-sm:items-start">
              {label}<span className={cn("grid size-9 shrink-0 place-items-center rounded-lg", tint)}><Icon className="size-5" /></span>
            </span>
            <span className="mt-auto wrap-anywhere">
              <strong className="text-3xl tracking-tight max-sm:text-2xl">{value}</strong>
              {total !== undefined && <span className="ml-1 text-base text-secondary-foreground"> / {countFormat.format(total)}</span>}
            </span>
          </button>
          {ratio !== undefined && <div className="pointer-events-none absolute inset-x-5 bottom-4 h-1 rounded-full bg-muted max-sm:inset-x-3">
            <ProgressStrip percent={ratio * 100} />
          </div>}
        </div>)}
    </div>
    <div className={cn("grid grid-cols-1 items-start gap-5 lg:grid-cols-2", data.telemetry && "xl:grid-cols-12")}>
      {data.telemetry && <Card className="col-span-full xl:col-span-8">
        <TelemetryChart className="grid gap-4 lg:max-xl:grid-cols-2 lg:max-xl:gap-6 xl:[&>section+section]:border-t xl:[&>section+section]:pt-4" />
      </Card>}
      <div className={cn("contents", data.telemetry && "xl:col-span-4 xl:grid xl:grid-cols-1 xl:gap-5")}>
        {showEdges && <Card>
          <div className={layout.row}>
            <h2 className="m-0">{t("edgeNodeStatus")}</h2>
            <Button variant="link" size="sm" className="ml-auto px-0" onClick={() => show("edges")}>{t("viewAll")}<ArrowUpRight /></Button>
          </div>
          <div className={layout.records}>
            {data.satellites.slice(0, 5).map(node => <article className={layout.record} key={node.id}>
              <span className={layout.iconTile}><Server /></span>
              <div className={layout.grow}><strong>{node.name}</strong><small>{node.region}</small></div>
              <div className="ml-auto flex flex-col items-end gap-1"><Online node={node} /><EdgeVitals node={node} /></div>
            </article>)}
            {!data.satellites.length && <Empty title={t("noEdgeNodes")} />}
          </div>
        </Card>}
        {showPending && <Card>
          <div className={layout.row}>
            <h2 className="m-0">{t("pendingEnrollments")} · {s.pending_enrollments}</h2>
            <Button variant="link" size="sm" className="ml-auto px-0" onClick={() => show("pending")}>{t("viewAll")}<ArrowUpRight /></Button>
          </div>
          <Pending compact />
        </Card>}
        {!splitHistory && history}
      </div>
      {splitHistory && history}
    </div>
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
      <div data-slot="notice" className={layout.notice}>{t("firstNetworkHint")}
        <Button variant="outline" className="ml-auto" onClick={() => show("networks")}>{t("createANetwork")}<ArrowUpRight /></Button>
      </div>}
    {onboarding && <Card className="mb-4 grid grid-cols-[minmax(0,1fr)_auto] items-start gap-2 border-dashed bg-muted/40 p-3 shadow-none sm:flex sm:items-center" aria-label={t("gettingStarted")}>
      <small className={layout.grow + " flex items-center gap-2.5"}><Lightbulb className="text-ok" />{t("gettingStartedHint")}</small>
      <Button variant="ghost" size="sm" className="col-span-full justify-self-start" onClick={newPolicy}><ShieldCheck />{t("allowServiceAccess")}</Button>
      <Button variant="ghost" size="icon" className="col-start-2 row-start-1" aria-label={t("dismissOnboarding")} onClick={() => {
        localStorage.setItem(preference, "1");
        dismiss(true);
      }}><X /></Button>
    </Card>}
  </>;
}
