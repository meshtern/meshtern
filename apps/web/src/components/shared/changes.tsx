import * as layout from "./layout";
import { Sheet } from "@/components/ui/sheet";
import { receiptReason, statusText } from "@/i18n";
import { useEffect, useState } from "react";
import { CircleCheck, Clock3 } from "lucide-react";
import type { Change, Progress } from "@/lib/api";
import { ActionForm, Alert, dateTime, Empty, errorText, Modal, Query, useBoard, useText } from "./ui";

export function DeleteChanges({ changes, close, confirm }: {
  changes: Change[]; close: () => void; confirm: () => Promise<void>;
}) {
  const t = useText();
  const { data } = useBoard();
  const resources = new Map(data.resources.map(item => [item.id, item]));
  const names = changes.flatMap(change => {
    if (change.action === "remove_rule") return [change.rule_id];
    if (change.action !== "remove_resource") return [];
    return [resources.get(change.resource_id)?.name ?? change.resource_id];
  });
  const policy = changes.some(change => change.action === "remove_rule");
  const dns = changes.some(change => change.action === "remove_resource" && resources.get(change.resource_id)?.kind === "dns");
  return <Modal title={t(policy ? "deletePolicy" : dns ? "deleteNameserver" : "deleteRoute")} close={close}>
    <ActionForm run={confirm} cancel={close} danger label={t("confirmDelete")}>
      <p className="wrap-anywhere">{t("deleteAccessWarning", { names: names.join(", ") })}</p>
    </ActionForm>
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
