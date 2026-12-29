import * as layout from "./layout";
import { Sheet } from "@/components/ui/sheet";
import { Button } from "@/components/ui/button";
import { receiptReason, statusText } from "@/i18n";
import { useEffect, useState } from "react";
import { CircleCheck, Clock3, RefreshCcw } from "lucide-react";
import { deviceLabel, deviceTargets, type Change, type Preview, type Progress, type Request, serviceText } from "@/lib/api";
import { Action, ActionForm, Alert, dateTime, Empty, errorText, Modal, Query, useBoard, useText } from "./ui";

export interface Review {
  changes: Change[];
  title: string;
  inspect: boolean;
  stale?: boolean;
  result: Preview;
  key: string;
  applied?: () => void;
}

export function submitReview(request: Request, review: Review) {
  const revision = review.result.base_policy_rev;
  return request<Progress>("/policy/changes", {
    key: review.key, revision, body: { base_policy_rev: revision, changes: review.changes },
  });
}

export function ReviewDialog({ review, close }: { review: Review; close: () => void }) {
  const { data, submit, preview } = useBoard();
  const t = useText();
  const { result, inspect, changes } = review;
  const outdated = review.stale || result.base_policy_rev !== data.policy_rev;
  const [tab, setTab] = useState<"lost" | "gained" | "retained">(result.lost.length ? "lost" : "gained");
  const [query, setQuery] = useState("");
  const devices = new Map(data.devices.map(device => [device.id, deviceLabel(device)]));
  const resources = new Map(data.resources.map(resource => [resource.id, resource.name]));
  const networks = new Map(data.networks.map(item => [item.id, item.name]));
  for (const target of deviceTargets(data)) resources.set(target.id, target.name);
  for (const change of changes) {
    if (change.action === "put_resource") resources.set(change.resource.id, change.resource.name);
  }
  const visible = result[tab].filter(row =>
    [devices.get(row.source), row.source, resources.get(row.resource), row.destination, serviceText(row.service)]
      .join(" ").toLowerCase().includes(query.toLowerCase()));
  const categories = {
    gained: t("granted"), lost: t("removed"), retained: t("retained"),
  };
  return <Modal title={review.title} close={close} wide>
    <p>{changes.map(change => {
      switch (change.action) {
        case "put_rule": return change.rule.id;
        case "put_resource": return change.resource.name;
        case "remove_rule": return change.rule_id;
        case "remove_resource": return resources.get(change.resource_id);
      }
    }).join(" / ")}</p>
    <div className={layout.tabs}>
      {(["gained", "lost", "retained"] as const).map(key =>
        <Button variant="ghost" size="sm" key={key} aria-pressed={tab === key} onClick={() => setTab(key)}>
          {categories[key]} {result[key].length}
        </Button>)}
    </div>
    <Query label={t("findADeviceServiceOrResource")} value={query} change={setQuery} />
    <div className={layout.compactRecords}>
      {visible.map(row => <article className={layout.record} key={JSON.stringify(row)}>
        <div className={layout.grow}>{devices.get(row.source) ?? row.source}<small>{networks.get(row.network)}</small></div>
        <div className={layout.grow}>{resources.get(row.resource) ?? row.resource}<small>{row.destination}</small></div>
        <span>{serviceText(row.service)}</span>
      </article>)}
      {!visible.length && <Empty title={t("noMatchingGrants")} />}
    </div>
    <small>{t("scopedGrants")} ·
      {t("requiredConfirmations")}{result.required_executors}</small>
    {result.conflicts.length > 0 && <Alert message={t("conflictingExits") +
      result.conflicts.map(id => devices.get(id) ?? id).join(", ")} />}
    {outdated && <Alert message={t("previewOutdated")} />}
    <div data-slot="form-foot" className={layout.formFoot}>
      <Action run={() => preview(changes, review.title, inspect ? "inspect" : undefined, review.applied)}><RefreshCcw />{t("refreshPreview")}</Action>
      {inspect ? <Button variant="outline" onClick={close}>{t("close")}</Button>
        : <ActionForm footerClassName="mt-0" run={() => submit(review)} disabled={outdated}
          danger={changes.some(item => item.action.startsWith("remove_"))}
          label={t("confirmChanges")} />}
    </div>
  </Modal>;
}

export function Operation({ initial, close }: { initial: Progress; close: () => void }) {
  const { data, request } = useBoard();
  const [result, setResult] = useState(initial);
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const t = useText();
  const done = result.state === "applied";
  useEffect(() => {
    if (done) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      request<Progress>(`/operations/${result.operation_id}`, { signal: controller.signal })
        .then(setResult).catch(failure => {
          if (!controller.signal.aborted) setError(errorText(t, failure));
        });
    }, 1200);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [done, request, result, t]);
  const targets = result.targets.filter(target => {
    const name = data.devices.find(item => item.id === target.device_id)?.name;
    return `${name} ${target.device_id}`.toLowerCase().includes(query.toLowerCase());
  });
  return <Sheet title={t("syncStatus")} close={close}>
    <div className={layout.row}>
      {done ? <CircleCheck className="text-brand" /> : <Clock3 />}
      <strong className="tabular-nums">{done ? t("syncComplete") : t("syncProgress", {
        count: result.applied_executors, total: result.required_executors,
      })}</strong>
    </div>
    {!!result.targets.length && <Query value={query} change={setQuery} label={t("findADeviceByNameOrId")} />}
    <Alert message={error} />
    <div className={layout.compactRecords}>
      {targets.map(item => <article className={layout.record} key={item.network_id + item.device_id}>
        <div className={layout.grow}>
          {data.devices.find(device => device.id === item.device_id)?.name ?? item.device_id}
          <small>{data.networks.find(network => network.id === item.network_id)?.name}</small>
        </div>
        <div>
          <strong>{statusText(t, item.state)}</strong>
          {item.reason && <small>{receiptReason(t, item.reason)}</small>}
          {item.applied_at && <small>{dateTime(item.applied_at)}</small>}
          {!item.applied_at && item.lease_not_after && <small>
            {t("priorAccessExpiresBy")} {dateTime(item.lease_not_after)}
          </small>}
        </div>
      </article>)}
      {!targets.length && <Empty title={result.targets.length
        ? t("noMatchingDevices")
        : t("noEnforcementAcknowledgmentsRequired")} />}
    </div>
    <details className={layout.details + " tabular-nums"}>
      <summary className={layout.summary}>{t("troubleshooting")}</summary>
      <p>{t("revision")}{result.policy_rev}</p>
      <code>{result.operation_id}</code>
      {result.targets.map(item => <small key={item.network_id + item.device_id}>
        {item.device_id} · {t("lastConfirmedView")} {item.last_applied_seq || "—"} / {item.view_seq ?? "—"}
      </small>)}
    </details>
  </Sheet>;
}
