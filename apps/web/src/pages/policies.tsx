import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { useState } from "react";
import {
  AppWindow, ArrowRight, ChevronDown, ChevronRight, Ellipsis, FileCode2, Filter,
  Globe2, Layers3, Pause, Play, Plus, Router, Server, SquareTerminal, Trash2, UsersRound,
} from "lucide-react";
import { lifetimes, serviceText, type Change, type Inventory, type Resource, type Rule } from "@/lib/api";
import { Action, Empty, Modal, Query, useBoard, useText, type Text } from "@/components/shared/ui";
import { AccessPath } from "@/components/shared/illustration";
import { RuleEditor } from "@/components/shared/rule-editor";

function sourceText(rule: Rule, data: Inventory, t: Text) {
  const match = rule.subjects;
  const expressions = [
    match.all_groups.join(" + "),
    match.any_groups.join(t("or")),
    match.users.map(id => data.accounts.find(user => user.id === id)?.login ?? id).join(", "),
    match.devices.map(id => data.devices.find(device => device.id === id)?.name ?? id).join(", "),
    match.tags.join(" + "), match.systems.join(", "),
    match.minimum_version ? "≥ " + match.minimum_version : "",
    match.compliant ? t("compliant") : "",
  ].filter(Boolean);
  return expressions.join(" · ") || t("allMembers");
}

function TargetIcon({ target, rule }: { target: Pick<Resource, "id" | "name" | "kind">; rule: Rule }) {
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
  target: Pick<Resource, "id" | "name" | "kind">;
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
  return <div className="graph" role="region" aria-label={t("accessGraph")}>
    <svg viewBox={`0 0 1000 ${height}`} width="1000" height={height}>
      <defs>
        <marker id="tip" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
          <path d="M0 0L8 4L0 8Z" fill="var(--brand-primary)" />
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
        <Button variant="outline" className="h-auto min-h-9 whitespace-normal" aria-pressed={focus === row.source} onClick={() => toggle(row.source)}>{row.source}</Button>
        <ArrowRight aria-hidden="true" />
        <Button variant="outline" className="h-auto min-h-9 whitespace-normal" aria-pressed={focus === row.target.id} onClick={() => toggle(row.target.id)}>{row.target.name}</Button>
        <Button variant="secondary" className="edge h-auto min-h-9 whitespace-normal" onClick={() => inspect(row)}>
          {row.rule.id}<small>{row.service}</small>
        </Button>
      </article>)}
    </div>
  </div>;
}

export function Policies() {
  const { data, preview, show, delegated, can } = useBoard();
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
  const writable = delegated || can("policies:write");
  const removable = delegated || can("policies:admin");
  const scoped = delegated || !!actor.resource_scopes.groups.length;
  const targets = new Map(data.resources.map(target => [target.id, target]));
  const scheduled = new Set(data.scheduled_rules);
  const rows = data.rules.map(rule => {
    const groups = [...rule.subjects.any_groups, ...rule.subjects.all_groups];
    const inScope = !scoped || groups.length > 0 &&
      groups.every(group => data.groups.some(item => item.name === group) && !actor.groups.includes(group)) &&
      !rule.subjects.users.length && !rule.subjects.devices.length && !rule.via;
    return {
      rule, allowed: writable && inScope, removable: removable && inScope,
      source: sourceText(rule, data, t), target: targets.get(rule.resource) ?? { id: rule.resource, name: rule.resource, kind: "device" as const },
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
      pause: t("previewDisablingPolicies"),
      resume: t("previewEnablingPolicies"),
      delete: t("previewDeletion"),
    }[action];
    await preview(changes, title, inspect ? "inspect" : undefined);
    open(undefined);
  }
  const active = (row: Row) => row.active ? t("active")
    : row.rule.disabled ? t("disabled") : t("outsideSchedule");
  return <>
    <div className="page-title">
      <h1>{t("policies")}</h1>
      <div className="tabs">
        <Button variant="ghost" size="sm" aria-pressed={!graph} onClick={() => setGraph(false)}>{t("list")}</Button>
        <Button variant="ghost" size="sm" aria-pressed={graph} onClick={() => { select(false); setGraph(true); }}>
          {t("graph")}
        </Button>
      </div>
      {writable && <Button className="ml-auto" onClick={() => edit("new")}>
        <Plus />{t("newPolicy")}
      </Button>}
    </div>
    <div className="toolbar">
      <Query value={query} change={search} label={t("findPoliciesGroupsOrResources")} />
      <Button variant="outline" onClick={() => filters(!filter)} aria-expanded={filter} aria-pressed={!!(network || state)}>
        <Filter />{t("filter")}</Button>
      {writable && <Button variant="outline" onClick={() => select(!batch)} aria-pressed={batch}>
        <Layers3 />{batch ? t("done") : t("bulkActions")}</Button>}
    </div>
    {filter && <div className="filter-bar">
      <Select className="w-auto" aria-label={t("policyNetwork")} options={data.networks}
        value={network} clearLabel={t("allNetworks")} onValueChange={setNetwork} />
      <Select className="w-auto" aria-label={t("status")} value={state} onValueChange={setState}
        clearLabel={t("allStatuses")} options={[
          { id: "active", name: t("active") }, { id: "outside", name: t("outsideSchedule") },
          { id: "paused", name: t("disabled") },
        ]} />
      <Button variant="link" size="sm" onClick={() => { setNetwork(""); setState(""); search(""); }}>{t("reset")}</Button>
    </div>}
    {batch && <div className="filter-bar">
      <Label className="check"><Checkbox disabled={!editable.length}
        checked={!!selected.length && selected.length === editable.length}
        onCheckedChange={on => check(on ? editable.map(row => row.rule.id) : [])} />
        {t("selectAll")} · {selected.length}
      </Label>
      <Action disabled={!selected.some(row => row.rule.disabled)}
        run={() => change(selected.filter(row => row.rule.disabled), "resume")}><Play />{t("enable")}</Action>
      <Action disabled={!selected.some(row => !row.rule.disabled)}
        run={() => change(selected.filter(row => !row.rule.disabled), "pause")}><Pause />{t("disable")}</Action>
      {removable && <Action disabled={!selected.length} run={() => change(selected, "delete")}><Trash2 />{t("delete")}</Action>}
    </div>}
    {!rows.length && <Empty title={data.rules.length ? t("noMatchingPolicies")
      : t("noPoliciesYet")}>
      {!data.networks.length && can("networks:read") && can("networks:write", true) &&
        <Button variant="outline" onClick={() => show("networks")}>{t("createANetwork")}</Button>}
      {!!data.networks.length && !data.resources.length && !data.devices.some(device => device.status === "active") &&
        can("resources:read") && can("resources:write") &&
        <Button variant="outline" onClick={() => show("resources")}>{t("addAResource")}</Button>}
    </Empty>}
    {graph && rows.length > 0 && <Graph rows={rows} inspect={row => {
      expand(row.rule.id);
      setGraph(false);
    }} />}
    {!graph && <div className="policies">
      {rows.map(row => {
        const { rule, source, target, service, allowed } = row;
        const seconds = Math.min(rule.lease_seconds ?? lifetimes[rule.grade], data.settings.max_lease_secs);
        const opened = rule.id === expandedId && !batch;
        const networkName = data.networks.find(item => item.id === rule.network)?.name;
        return <article className={opened ? "policy expanded" : "policy"} key={rule.id}>
          <header>
            {batch && <Checkbox checked={checked.includes(rule.id)} disabled={!allowed} aria-label={rule.id}
              onCheckedChange={on => check(on
                ? [...checked, rule.id] : checked.filter(id => id !== rule.id))} />}
            <Button variant="ghost" className="summary h-auto min-h-9 min-w-0 flex-1 justify-start gap-2 px-1 py-2 text-left whitespace-normal" aria-expanded={opened}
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
            </Button>
            {opened && allowed && <div className="policy-actions">
              <Action variant="link" size="sm" run={() => change([row], rule.disabled ? "resume" : "pause", true)}>
                {t("previewImpact")}</Action>
              <Button variant="link" size="sm" onClick={() => edit(rule)}>{t("editPolicy")}</Button>
            </div>}
            {!batch && <Button variant="ghost" size="icon" className="more" aria-label={t("moreActions") + rule.id}
              onClick={() => open(rule.id)}><Ellipsis /></Button>}
          </header>
          {opened && <div className="policy-body">
            <AccessPath source={source} target={target.name} />
            <dl>
              <dt>{t("policyNetwork")}</dt><dd>{networkName}</dd>
              <dt>{t("direction")}</dt><dd>{t("oneWay")}</dd>
              <dt>{t("lease")}</dt><dd>{seconds % 60 === 0
                ? seconds / 60 + t("min") : seconds + t("s")}</dd>
              {rule.host && <><dt>{t("host")}</dt><dd>{rule.host}</dd></>}
              {rule.via && <><dt>{t("relayPath")}</dt>
                <dd>{rule.via.hops.length} {t("hopS")}</dd></>}
            </dl>
          </div>}
        </article>;
      })}
    </div>}
    {current && <Modal close={() => open(undefined)} title={current.rule.id}>
      <p>{current.source} → {current.target.name} · {current.service}</p>
      <p>{active(current)}</p>
      <div className="records">
        <Button variant="ghost" onClick={() => { edit(current.rule); open(undefined); }}>
          {current.allowed ? t("editPolicy") : t("viewDetails")}</Button>
        {current.allowed && <>
          <Action variant="ghost" run={() => change([current], current.rule.disabled ? "resume" : "pause", true)}>
            {t("previewImpact")}</Action>
          <Action variant="ghost" run={() => change([current], current.rule.disabled ? "resume" : "pause")}>
            {current.rule.disabled ? <Play /> : <Pause />}
            {current.rule.disabled ? t("enablePolicy") : t("disablePolicy")}</Action>
        </>}
        {current.removable && <Action variant="ghost" className="text-danger hover:text-danger" run={() => change([current], "delete")}>
          <Trash2 />{t("deletePolicy")}</Action>}
      </div>
    </Modal>}
    {editing && <RuleEditor existing={editing === "new" ? undefined : editing}
      readOnly={editing !== "new" && !rows.find(row => row.rule.id === editing.id)?.allowed}
      close={() => edit(undefined)} />}
  </>;
}
