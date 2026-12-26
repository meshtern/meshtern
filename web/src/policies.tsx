import { useState } from "react";
import {
  AppWindow, ArrowRight, ChevronDown, ChevronRight, Ellipsis, FileCode2, Filter,
  Globe2, Layers3, Pause, Play, Plus, Router, Server, SquareTerminal, Trash2, UsersRound,
} from "lucide-react";
import { lifetimes, serviceText, type Change, type Inventory, type Resource, type Rule } from "./api";
import { Action, Empty, Modal, Query, useBoard, useText, type Text } from "./ui";
import { AccessPath } from "./illustration";
import { RuleEditor } from "./rule-editor";

function sourceText(rule: Rule, data: Inventory, t: Text) {
  const match = rule.subjects;
  const expressions = [
    match.all_groups.join(" + "),
    match.any_groups.join(t(" 或 ", " or ")),
    match.users.map(id => data.accounts.find(user => user.id === id)?.login ?? id).join(", "),
    match.devices.map(id => data.devices.find(device => device.id === id)?.name ?? id).join(", "),
    match.tags.join(" + "), match.systems.join(", "),
    match.minimum_version ? "≥ " + match.minimum_version : "",
    match.compliant ? t("合规设备", "Compliant") : "",
  ].filter(Boolean);
  return expressions.join(" · ") || t("全体成员", "All members");
}

function TargetIcon({ target, rule }: { target: Resource; rule: Rule }) {
  if (target.kind === "exit" || target.kind === "dns") return <Globe2 />;
  if (rule.services.some(item => item.port === 22)) return <SquareTerminal />;
  if (rule.services.some(item => item.port === 445)) return <Server />;
  if (target.kind === "subnet") return <Router />;
  if (target.name.toLowerCase().includes("git")) return <FileCode2 className="code-icon" />;
  return <AppWindow />;
}

interface Row {
  rule: Rule;
  source: string;
  target: Resource;
  service: string;
  active: boolean;
  allowed: boolean;
}

function Graph({ rows, inspect }: { rows: Row[]; inspect: (row: Row) => void }) {
  const t = useText();
  const [focus, setFocus] = useState("");
  const from = Array.from(new Set(rows.map(row => row.source)));
  const to = Array.from(new Set(rows.map(row => row.target.id)));
  const height = rows.length * 72 + 24;
  const y = (index: number, count: number) => 12 + (index + .5) * (height - 24) / count;
  const sourceY = (row: Row) => y(from.indexOf(row.source), from.length);
  const targetY = (row: Row) => y(to.indexOf(row.target.id), to.length);
  const related = (row: Row) => !focus || [row.target.id, row.source].includes(focus);
  const toggle = (id: string) => setFocus(id === focus ? "" : id);
  function node(id: string, name: string, x: number, middle: number, click: () => void, subtitle?: string) {
    return <g key={id} className="node" transform={`translate(${x} ${middle})`} role="button"
      aria-label={name} tabIndex={0} onClick={click}
      onKeyDown={event => {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); click(); }
      }}>
      <title>{name}</title>
      <rect width="226" height="54" y="-27" rx="10" className={focus === id ? "highlight" : ""} />
      <text x="113" y={subtitle ? -2 : 5}>{name.length > 15 ? name.slice(0, 14) + "…" : name}</text>
      {subtitle && <text className="sub" x="113" y="16">{subtitle.slice(0, 25)}</text>}
    </g>;
  }
  return <div className="graph" role="region" aria-label={t("访问关系图", "Access graph")}>
    <svg viewBox={`0 0 1000 ${height}`} width="1000" height={height}>
      <defs>
        <marker id="tip" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
          <path d="M0 0L8 4L0 8Z" fill="#03836d" />
        </marker>
      </defs>
      {rows.map((row, index) => <g key={row.rule.id}
        opacity={related(row) ? 1 : .18} className={row.active ? "edge" : "edge inactive"}>
        <path d={`M250 ${sourceY(row)} C310 ${sourceY(row)} 316 ${y(index, rows.length)} 386 ${y(index, rows.length)}`} />
        <path d={`M613 ${y(index, rows.length)} C685 ${y(index, rows.length)} 687 ${targetY(row)} 748 ${targetY(row)}`} />
        {node(row.rule.id, row.rule.id, 387, y(index, rows.length), () => inspect(row), row.service)}
      </g>)}
      <g>{from.map((source, i) => node(source, source, 24, y(i, from.length),
        () => toggle(source)))}</g>
      <g>{to.map((id, i) => node(id, rows.find(row => row.target.id === id)!.target.name, 750, y(i, to.length),
        () => toggle(id)))}</g>
    </svg>
    <div className="graph-links">
      {rows.map(row => <article key={row.rule.id} className={related(row) ? "" : "dim"}>
        <button aria-pressed={focus === row.source} onClick={() => toggle(row.source)}>{row.source}</button>
        <ArrowRight aria-hidden="true" />
        <button aria-pressed={focus === row.target.id} onClick={() => toggle(row.target.id)}>{row.target.name}</button>
        <button className={row.active ? "edge" : "edge inactive"} onClick={() => inspect(row)}>
          {row.rule.id}<small>{row.service}</small>
        </button>
      </article>)}
    </div>
  </div>;
}

export function Policies() {
  const { data, preview, show } = useBoard();
  const t = useText();
  const [expanded, expand] = useState<string | null>(null);
  const [query, search] = useState("");
  const [filter, filters] = useState(false);
  const [network, setNetwork] = useState("");
  const [state, setState] = useState("");
  const [graph, setGraph] = useState(false);
  const [batch, setBatch] = useState(false);
  const [checked, check] = useState<string[]>([]);
  const [editing, edit] = useState<Rule | "new">();
  const [menu, open] = useState<string>();
  const { actor } = data;
  const writable = actor.role !== "auditor";
  const targets = new Map(data.resources.map(target => [target.id, target]));
  const scheduled = new Set(data.scheduled_rules);
  const rows = data.rules.map(rule => {
    const groups = [...rule.subjects.any_groups, ...rule.subjects.all_groups];
    const allowed = actor.role === "admin" || (writable && groups.length > 0 &&
      groups.every(group => actor.scope.includes(group) && !actor.groups.includes(group)) &&
      !rule.subjects.users.length && !rule.subjects.devices.length && !rule.via);
    return {
      rule, allowed, source: sourceText(rule, data, t), target: targets.get(rule.resource)!,
      service: rule.services.map(serviceText).join(", "), active: scheduled.has(rule.id),
    };
  }).filter(row => {
    if (network && row.rule.network !== network) return false;
    if (state && state !== (row.active ? "active" : row.rule.disabled ? "paused" : "outside")) return false;
    return [row.rule.id, row.source, row.target.name, row.rule.host, row.service]
      .join(" ").toLowerCase().includes(query.trim().toLowerCase());
  });
  const expandedId = expanded ?? rows[0]?.rule.id;
  const editable = rows.filter(row => row.allowed);
  const selected = editable.filter(row => checked.includes(row.rule.id));
  const current = rows.find(row => row.rule.id === menu);

  function select(enabled: boolean) {
    setBatch(enabled);
    setGraph(false);
    check([]);
  }
  async function change(targets: Row[], action: "pause" | "resume" | "delete", inspect = false) {
    const changes = targets.map<Change>(({ rule }) => action === "delete"
      ? { action: "remove_rule", rule_id: rule.id }
      : { action: "put_rule", rule: { ...rule, disabled: action === "pause" } });
    const title = {
      pause: t("预览停用影响", "Preview disabling policies"),
      resume: t("预览启用影响", "Preview enabling policies"),
      delete: t("预览删除影响", "Preview deletion"),
    }[action];
    await preview(changes, title, inspect);
    open(undefined);
  }
  const active = (row: Row) => row.active ? t("生效中", "Active")
    : row.rule.disabled ? t("已停用", "Disabled") : t("有效期外", "Outside schedule");
  return <>
    <div className="page-title">
      <h1>{t("访问策略", "Access policies")}</h1>
      <div className="tabs">
        <button aria-pressed={!graph} onClick={() => setGraph(false)}>{t("列表", "List")}</button>
        <button aria-pressed={graph} onClick={() => { select(false); setGraph(true); }}>
          {t("关系图", "Graph")}
        </button>
      </div>
      {writable && <button className="primary push" onClick={() => edit("new")}>
        <Plus />{t("新建策略", "New policy")}
      </button>}
    </div>
    <div className="toolbar">
      <Query value={query} change={search} label={t("查找策略、成员组或资源", "Find policies, groups or resources")} />
      <button onClick={() => filters(!filter)} aria-expanded={filter} aria-pressed={!!(network || state)}>
        <Filter />{t("筛选", "Filter")}</button>
      {writable && <button onClick={() => select(!batch)} aria-pressed={batch}>
        <Layers3 />{batch ? t("退出批量", "Done") : t("批量管理", "Bulk actions")}</button>}
    </div>
    {filter && <div className="filter-bar">
      <select aria-label={t("所属网络", "Network")} value={network} onChange={event => setNetwork(event.target.value)}>
        <option value="">{t("全部网络", "All networks")}</option>
        {data.networks.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
      </select>
      <select aria-label={t("状态", "Status")} value={state} onChange={event => setState(event.target.value)}>
        <option value="">{t("全部状态", "All statuses")}</option>
        <option value="active">{t("生效中", "Active")}</option>
        <option value="outside">{t("有效期外", "Outside schedule")}</option>
        <option value="paused">{t("已停用", "Disabled")}</option>
      </select>
      <button className="link" onClick={() => { setNetwork(""); setState(""); search(""); }}>{t("重置", "Reset")}</button>
    </div>}
    {batch && <div className="filter-bar">
      <label className="check"><input type="checkbox" disabled={!editable.length}
        checked={!!selected.length && selected.length === editable.length}
        onChange={event => check(event.target.checked ? editable.map(row => row.rule.id) : [])} />
        {t("全选", "Select all")} · {selected.length}
      </label>
      <Action disabled={!selected.some(row => row.rule.disabled)}
        run={() => change(selected.filter(row => row.rule.disabled), "resume")}><Play />{t("启用", "Enable")}</Action>
      <Action disabled={!selected.some(row => !row.rule.disabled)}
        run={() => change(selected.filter(row => !row.rule.disabled), "pause")}><Pause />{t("停用", "Disable")}</Action>
      <Action disabled={!selected.length} run={() => change(selected, "delete")}><Trash2 />{t("删除", "Delete")}</Action>
    </div>}
    {!rows.length && <Empty title={data.rules.length ? t("没有匹配的策略", "No matching policies")
      : t("暂无访问策略", "No policies yet")}>
      {!data.resources.length && actor.role === "admin" && <button onClick={() => show(data.networks.length ? "resources" : "networks")}>
        {data.networks.length ? t("添加资源", "Add a resource") : t("创建网络", "Create a network")}
      </button>}
    </Empty>}
    {graph && rows.length > 0 && <Graph rows={rows} inspect={row => {
      expand(row.rule.id);
      setGraph(false);
    }} />}
    {!graph && <div className="policies">
      {rows.map(row => {
        const { rule, source, target, service, allowed } = row;
        const seconds = rule.lease_seconds ?? lifetimes[rule.grade];
        const opened = rule.id === expandedId && !batch;
        const networkName = data.networks.find(item => item.id === rule.network)?.name;
        return <article className={opened ? "policy expanded" : "policy"} key={rule.id}>
          <header>
            {batch && <input type="checkbox" checked={checked.includes(rule.id)} disabled={!allowed} aria-label={rule.id}
              onChange={event => check(event.target.checked
                ? [...checked, rule.id] : checked.filter(id => id !== rule.id))} />}
            <button className="summary" aria-expanded={opened}
              onClick={() => {
                if (batch && !allowed) return;
                if (batch) {
                  check(checked.includes(rule.id) ? checked.filter(id => id !== rule.id) : [...checked, rule.id]);
                  return;
                }
                expand(opened ? "" : rule.id);
              }}>
              {!batch && (opened ? <ChevronDown /> : <ChevronRight />)}
              <span className={row.active ? "dot live" : "dot"} title={active(row)} role="img" aria-label={active(row)} />
              <strong title={rule.id}>{rule.id}</strong>
              {!opened && <span className="route">
                <span className="peer" title={source}><UsersRound /><span>{source}</span></span>
                <ArrowRight />
                <span className="destination" title={target.name}><TargetIcon target={target} rule={rule} />
                  <span>{target.name}</span></span>
              </span>}
              <span title={service} className="service">{service}</span>
              {!row.active && <span className="muted">{active(row)}</span>}
            </button>
            {opened && allowed && <div className="policy-actions">
              <Action className="link" run={() => change([row], rule.disabled ? "resume" : "pause", true)}>
                {t("预览影响", "Preview impact")}</Action>
              <button className="link" onClick={() => edit(rule)}>{t("编辑策略", "Edit policy")}</button>
            </div>}
            {!batch && <button className="icon more" aria-label={t("更多操作 ", "More actions ") + rule.id}
              onClick={() => open(rule.id)}><Ellipsis /></button>}
          </header>
          {opened && <div className="policy-body">
            <AccessPath source={source} target={target.name} />
            <dl>
              <dt>{t("所属网络", "Network")}</dt><dd>{networkName}</dd>
              <dt>{t("访问方向", "Direction")}</dt><dd>{t("单向", "One way")}</dd>
              <dt>{t("授权租约", "Lease")}</dt><dd>{seconds % 60 === 0
                ? seconds / 60 + t(" 分钟", " min") : seconds + t(" 秒", " s")}</dd>
              {rule.host && <><dt>{t("指定主机", "Host")}</dt><dd>{rule.host}</dd></>}
              {rule.via && <><dt>{t("中继", "Relay")}</dt>
                <dd>{rule.via.hops.length} {t("跳", "hop(s)")}</dd></>}
            </dl>
          </div>}
        </article>;
      })}
    </div>}
    {current && <Modal close={() => open(undefined)} title={current.rule.id}>
      <p>{current.source} → {current.target.name} · {current.service}</p>
      <p>{active(current)}</p>
      <div className="records">
        <button className="quiet" onClick={() => { edit(current.rule); open(undefined); }}>
          {current.allowed ? t("编辑策略", "Edit policy") : t("查看详情", "View details")}</button>
        {current.allowed && <>
          <Action className="quiet" run={() => change([current], current.rule.disabled ? "resume" : "pause", true)}>
            {t("预览影响", "Preview impact")}</Action>
          <Action className="quiet" run={() => change([current], current.rule.disabled ? "resume" : "pause")}>
            {current.rule.disabled ? <Play /> : <Pause />}
            {current.rule.disabled ? t("启用策略", "Enable policy") : t("停用策略", "Disable policy")}</Action>
          <Action className="quiet delete" run={() => change([current], "delete")}>
            <Trash2 />{t("删除策略", "Delete policy")}</Action>
        </>}
      </div>
    </Modal>}
    {editing && <RuleEditor existing={editing === "new" ? undefined : editing}
      readOnly={editing !== "new" && !rows.find(row => row.rule.id === editing.id)?.allowed}
      close={() => edit(undefined)} />}
  </>;
}
