import { useEffect, useState } from "react";
import { CircleCheck, Clock3, RefreshCcw } from "lucide-react";
import { type Change, type Preview, type Progress, serviceText } from "./api";
import { Action, ActionForm, Alert, dateTime, Empty, errorText, Modal, Query, useBoard, useText } from "./ui";

export interface Review {
  changes: Change[];
  title: string;
  inspect: boolean;
  result: Preview;
  key: string;
}

export function ReviewDialog({ review, close }: { review: Review; close: () => void }) {
  const { data, request, preview, track } = useBoard();
  const t = useText();
  const { result, inspect, changes } = review;
  const outdated = result.base_policy_rev !== data.policy_rev;
  const [tab, setTab] = useState<"lost" | "gained" | "retained">(result.lost.length ? "lost" : "gained");
  const [query, setQuery] = useState("");
  const devices = new Map(data.devices.map(device => [device.id, device.name]));
  const resources = new Map(data.resources.map(resource => [resource.id, resource.name]));
  const networks = new Map(data.networks.map(item => [item.id, item.name]));
  for (const change of changes) {
    if (change.action === "put_resource") resources.set(change.resource.id, change.resource.name);
  }
  const visible = result[tab].filter(row =>
    [devices.get(row.source), row.source, resources.get(row.resource), row.destination, serviceText(row.service)]
      .join(" ").toLowerCase().includes(query.toLowerCase()));
  const categories = {
    gained: t("新增", "Granted"), lost: t("收回", "Removed"), retained: t("保留", "Retained"),
  };
  async function submit() {
    const operation = await request<Progress>("/policy/changes", {
      key: review.key, revision: result.base_policy_rev,
      body: { base_policy_rev: result.base_policy_rev, changes },
    });
    track(operation);
  }
  return <Modal title={review.title} close={close} wide>
    <p>{changes.map(change => {
      switch (change.action) {
        case "put_rule": return change.rule.id;
        case "put_resource": return change.resource.name;
        case "remove_rule": return change.rule_id;
        case "remove_resource": return resources.get(change.resource_id);
      }
    }).join(" / ")}</p>
    <div className="row tabs">
      {(["gained", "lost", "retained"] as const).map(key =>
        <button key={key} aria-pressed={tab === key} onClick={() => setTab(key)}>
          {categories[key]} {result[key].length}
        </button>)}
    </div>
    <Query label={t("查找设备、服务或资源", "Find a device, service or resource")} value={query} change={setQuery} />
    <div className="records compact">
      {visible.map(row => <article key={JSON.stringify(row)}>
        <div className="grow">{devices.get(row.source) ?? row.source}<small>{networks.get(row.network)}</small></div>
        <div className="grow">{resources.get(row.resource) ?? row.resource}<small>{row.destination}</small></div>
        <span>{serviceText(row.service)}</span>
      </article>)}
      {!visible.length && <Empty title={t("没有符合条件的授权", "No matching grants")} />}
    </div>
    <small>{t("当前可见范围内的设备与服务授权", "Device and service grants in your scope")} ·
      {t(" 需确认的执行设备 ", " Required confirmations ")}{result.required_executors}</small>
    {result.conflicts.length > 0 && <Alert message={t("出口规则冲突  ", "Conflicting exits  ") +
      result.conflicts.map(id => devices.get(id) ?? id).join(", ")} />}
    {outdated && <Alert message={t("策略已更新，请重新预览", "The policy changed. Refresh the preview")} />}
    <div className="form-foot">
      <Action run={() => preview(changes, review.title, inspect)}><RefreshCcw />{t("重新预览", "Refresh preview")}</Action>
      {inspect ? <button onClick={close}>{t("关闭", "Close")}</button>
        : <ActionForm run={submit} disabled={outdated}
          danger={changes.some(item => item.action.startsWith("remove_"))}
          label={t("确认提交", "Confirm changes")} />}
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
  const labels = {
    applied: t("已执行", "Applied"), pending: t("待确认", "Pending"),
    offline: t("失联", "Offline"), failed: t("失败", "Failed"),
  };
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
  return <Modal title={t("下发结果", "Delivery results")} close={close} wide>
    <div className="row">
      {done ? <CircleCheck className="success" /> : <Clock3 />}
      <strong>{done ? t("已完成", "Complete") : t("等待设备确认", "Awaiting devices")}</strong>
      <span>{result.applied_executors} / {result.required_executors}</span>
      <small className="push">{t("策略版本 ", "Revision ")}{result.policy_rev}</small>
    </div>
    <code>{result.operation_id}</code>
    <Query value={query} change={setQuery} label={t("查找设备名称或 ID", "Find a device by name or ID")} />
    <Alert message={error} />
    <div className="records compact">
      {targets.map(item => <article key={item.network_id + item.device_id}>
        <div className="grow">
          {data.devices.find(device => device.id === item.device_id)?.name ?? item.device_id}
          <small>{data.networks.find(network => network.id === item.network_id)?.name}</small>
        </div>
        <div>
          <strong>{labels[item.state]}</strong>
          {item.reason && <small>{item.reason}</small>}
          <small>{t("上次确认版本", "Last confirmed view")} {item.last_applied_seq || "—"}</small>
          {item.applied_at && <small>{dateTime(item.applied_at)}</small>}
          {!item.applied_at && item.lease_not_after && <small>
            {t("原授权最晚到期", "Prior access expires by")} {dateTime(item.lease_not_after)}
          </small>}
        </div>
      </article>)}
      {!targets.length && <Empty title={result.targets.length
        ? t("未找到匹配的设备", "No matching devices")
        : t("这次变更无需执行设备确认", "No enforcement acknowledgments required")} />}
    </div>
  </Modal>;
}
