import * as layout from "@/components/shared/layout";
import { useEffect, useState } from "react";
import { Download, RefreshCw } from "lucide-react";
import { Action, Alert, dateTime, Empty, errorText, Query, useBoard, useText } from "@/components/shared/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Sheet } from "@/components/ui/sheet";
import { Table } from "@/components/ui/table";
import { zh, type MessageKey } from "@/i18n/zh-CN";
import type { Audit } from "@/lib/api";

interface AuditEvent extends Audit {
  actor_login: string | null;
  result: "ok" | "denied" | "failed";
  source_ip: string;
  detail: Record<string, unknown>;
}

const eventPrefix = "auditV2.event.";
const eventKeys = Object.keys(zh).filter((key): key is Extract<MessageKey, `auditV2.event.${string}`> =>
  key.startsWith(eventPrefix));
const durations = { "24h": 1, "7d": 7, "30d": 30 } as const;
const initial = { q: "", actor: "", action: "", result: "", source_ip: "", range: "all" };
const pageSize = 50;

export function AuditLog() {
  const { request } = useBoard();
  const t = useText();
  const [filters, setFilters] = useState(initial);
  const [asOf, setAsOf] = useState(Date.now);
  const update = (field: keyof typeof filters, value: string) => {
    setFilters({ ...filters, [field]: value });
    if (field === "range") setAsOf(Date.now());
  };
  const query = new URLSearchParams();
  for (const field of ["q", "actor", "action", "result", "source_ip"] as const) {
    const value = filters[field].trim();
    if (value) query.set(field, value);
  }
  const ranges = (["24h", "7d", "30d"] as const).map(id => ({ id, name: t(`auditV2.${id}`) }));
  const range = ranges.find(item => item.id === filters.range);
  if (range) query.set("from_ms", String(asOf - durations[range.id] * 86_400_000));
  const actions = eventKeys.map(key => ({ id: key.slice(eventPrefix.length), name: t(key) }));
  const results = (["ok", "denied", "failed"] as const).map(id => ({ id, name: t(`auditV2.${id}`) }));

  return <>
    <div className={layout.pageTitle}>
      <h1 className="mr-auto">{t("audit")}</h1>
      <Button variant="outline" size="icon" aria-label={t("refresh")} onClick={() => setAsOf(Date.now())}>
        <RefreshCw />
      </Button>
      {(["csv", "json"] as const).map(format => <Action key={format} title={t("auditV2.exportHint")}
        run={() => request(`/audit/export?format=${format}&${query}`, { download: `audit.${format}` })}>
        <Download />{t(`auditV2.${format}`)}
      </Action>)}
    </div>
    <div data-slot="toolbar" className={layout.toolbar + " rounded-lg border bg-card p-3 shadow-xs"}>
      <Query label={t("auditV2.search")} value={filters.q} change={text => update("q", text)} />
      <Select className="w-auto max-w-[min(100%,16rem)]" aria-label={t("timeRange")} value={filters.range}
        options={[{ id: "all", name: t("auditV2.all") }, ...ranges]} onValueChange={v => update("range", v)} />
      <Select className="w-auto max-w-full sm:max-w-64" aria-label={t("auditV2.action")}
        clearLabel={t("auditV2.actions")} options={actions} value={filters.action} onValueChange={v => update("action", v)} />
      <Select className="w-auto max-w-[min(100%,16rem)]" aria-label={t("auditV2.result")} clearLabel={t("auditV2.results")}
        options={results} value={filters.result} onValueChange={v => update("result", v)} />
      <Input className="w-40" type="search" aria-label={t("auditV2.actor")} placeholder={t("auditV2.actorHint")}
        value={filters.actor} onChange={e => update("actor", e.target.value)} />
      <Input className="w-40 tabular-nums" type="search" aria-label={t("auditV2.ip")} placeholder={t("auditV2.ip")}
        value={filters.source_ip} onChange={e => update("source_ip", e.target.value)} />
      <Button variant="ghost" onClick={() => setFilters(initial)}>{t("reset")}</Button>
    </div>
    <AuditTable key={asOf} query={query.toString()}
      labels={new Map(actions.map(item => [item.id, item.name]))} />
  </>;
}

function AuditTable({ query, labels }: { query: string; labels: Map<string, string> }) {
  const { request } = useBoard();
  const t = useText();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [cursor, setCursor] = useState<{ query: string; before?: number }>({ query });
  const [more, setMore] = useState(false);
  const [selected, select] = useState<AuditEvent>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>();
  if (cursor.query !== query) setCursor({ query });
  useEffect(() => {
    setLoading(true);
    setError(undefined);
    if (!cursor.before) {
      setEvents([]);
      setMore(false);
    }
    const controller = new AbortController();
    const params = new URLSearchParams(query);
    params.set("limit", String(pageSize));
    if (cursor.before) params.set("before_id", String(cursor.before));
    const timer = window.setTimeout(() => {
      request<AuditEvent[]>(`/audit?${params}`, { signal: controller.signal }).then(page => {
        if (controller.signal.aborted) return;
        setEvents(previous => cursor.before ? [...previous, ...page] : page);
        setMore(page.length === pageSize);
        setLoading(false);
      }).catch(failure => {
        if (controller.signal.aborted) return;
        setError(failure);
        setLoading(false);
      });
    }, query && !cursor.before ? 200 : 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [request, query, cursor]);

  return <>
    <Alert message={error ? errorText(t, error) : ""} />
    <Table aria-label={t("audit")} aria-busy={loading}>
      <thead><tr>
        {(["time", "actor", "action", "object", "result", "ip"] as const).map(key =>
          <th key={key} scope="col">{t(`auditV2.${key}`)}</th>)}
      </tr></thead>
      <tbody>
        {events.map(event => <tr key={event.id} aria-selected={selected === event} onClick={() => select(event)}>
          <td className="whitespace-nowrap">{dateTime(event.at_ms)}</td>
          <td className="max-w-52 wrap-anywhere">{event.actor_login ?? event.actor}</td>
          <td>
            <Button variant="link" className="h-auto p-0 text-left whitespace-normal" aria-haspopup="dialog">
              {labels.get(event.action) ?? event.action}
            </Button>
            {labels.has(event.action) && <small translate="no" className="block text-muted-foreground">{event.action}</small>}
          </td>
          <td className="max-w-64 wrap-anywhere"><code>{event.object}</code></td>
          <td>{t(`auditV2.${event.result}`)}</td>
          <td className="max-w-52 wrap-anywhere">{event.source_ip || "—"}</td>
        </tr>)}
        {!events.length && !error && <tr><td colSpan={6}>
          {loading ? <span role="status">{t("connecting")}</span> : <Empty title={t("auditV2.noEvents")} />}
        </td></tr>}
      </tbody>
    </Table>
    <div className="mt-4 flex justify-end gap-2">
      {more && <Button variant="outline" disabled={loading} onClick={() => {
        setCursor({ query, before: events[events.length - 1].id });
      }}>{t("loadOlderEvents")}</Button>}
    </div>
    {selected && <Sheet title={labels.get(selected.action) ?? selected.action} close={() => select(undefined)}>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-3 text-sm tabular-nums">
        {[
          [t("auditV2.eventId"), selected.id],
          [t("auditV2.time"), dateTime(selected.at_ms)],
          [t("auditV2.actor"), selected.actor_login ?? selected.actor],
          [t("auditV2.actorId"), selected.actor],
          [t("auditV2.action"), selected.action],
          [t("auditV2.object"), selected.object],
          [t("auditV2.result"), t(`auditV2.${selected.result}`)],
          [t("auditV2.ip"), selected.source_ip || "—"],
        ].map(([label, value]) => <div key={label} className="contents">
          <dt className="text-secondary-foreground">{label}</dt>
          <dd className="wrap-anywhere">{value}</dd>
        </div>)}
      </dl>
      {("before" in selected.detail ? ["before", "after"] as const : ["detail"] as const).map(key =>
        <section key={key} className="min-w-0 space-y-2">
          <h3 className="text-sm font-medium">{key === "detail" ? t("details") : t(`auditV2.${key}`)}</h3>
          <pre translate="no" className="rounded-md bg-muted p-3 font-mono text-xs leading-5 wrap-anywhere whitespace-pre-wrap">
            {JSON.stringify(key === "detail" ? selected.detail : selected.detail[key], null, 2)}
          </pre>
        </section>)}
    </Sheet>}
  </>;
}
