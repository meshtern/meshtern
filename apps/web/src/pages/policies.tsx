import * as layout from "@/components/shared/layout";
import { cn } from "@/components/ui/cn";
import { DropdownMenu } from "@/components/ui/dropdown";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { PolicyJsonWorkbench } from "@/components/shared/policy-json";
import { Tabs } from "@/components/ui/tabs";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  AppWindow, ArrowLeftRight, ArrowRight, ChevronDown, ChevronRight, Ellipsis, FileCode2, Filter,
  Globe2, Layers3, List, Pause, Play, Plus, Router, Server, SquareTerminal, Trash2, UsersRound, Waypoints,
} from "lucide-react";
import { deviceLabel, deviceTargets, lifetimes, serviceText, type Device, type Inventory, type Rule, type Target } from "@/lib/api";
import { diagnoseRules, routerTargetMember, ruleChanges, subnetGateway, type RuleDiagnosis } from "@/lib/rules";
import { Action, ActionForm, ActionSwitch, Alert, dateTime, Empty, value, Query, Segments, useBoard, useText, type Text } from "@/components/shared/ui";
import { AccessPath } from "@/components/shared/illustration";
import { formatMinute, RuleEditor } from "@/components/shared/rule-editor";
import { GatewayStatus, RouterStatus } from "@/components/shared/router-access";

function sourcePills(rule: Rule, data: Inventory, t: Text) {
  const match = rule.subjects;
  const expressions = [
    match.all_groups.join(" + "),
    match.any_groups.join(t("or")),
    match.users.map(id => data.accounts.find(user => user.id === id)?.login ?? id).join(", "),
    match.devices.map(id => {
      const device = data.devices.find(item => item.id === id);
      return device ? deviceLabel(device, rule.network) : id;
    }).join(", "),
    match.tags.join(" + "), match.systems.join(", "),
    match.minimum_version ? "≥ " + match.minimum_version : "",
    match.compliant ? t("compliant") : "",
  ].filter(Boolean);
  return expressions.length ? expressions : [t("allMembers")];
}

function describeTarget(target: Target, data: Inventory, t: Text) {
  const kind = target.kind;
  if ("id" in target) {
    const resource = data.resources.find(item => item.id === target.id);
    const gateway = target.kind === "subnet" && target.include_gateway;
    const name = resource?.name ?? target.id;
    return { kind, resource, id: kind + ":" + target.id + (gateway ? ":gateway" : ""),
      name: gateway ? name + " · " + t("gatewayIncluded") : name, address: resource?.mapped ?? resource?.backend };
  }
  if (target.kind === "device") {
    const device = data.devices.find(item => item.id === target.device_id);
    const address = device?.memberships.find(member => member.network === target.network)?.address;
    const name = target.name || device?.name || target.device_id;
    const mode = target.router_access;
    return { kind, id: `device:${target.network}:${target.device_id}` + (mode ? ":" + mode : ""),
      name: mode ? name + " · " + t(`routerAccess.${mode}`) : name, address };
  }
  if (target.kind === "tag") return { kind, id: target.tag, name: target.tag };
  return { kind, id: kind, name: t(target.kind) };
}

function TargetIcon({ target, rule }: { target: ReturnType<typeof describeTarget>; rule: Rule }) {
  if (target.kind === "exit" || target.kind === "dns") return <Globe2 />;
  if (rule.services.some(item => item.port === 22)) return <SquareTerminal />;
  if (rule.services.some(item => item.port === 445)) return <Server />;
  if (target.kind === "subnet" || rule.target.kind === "device" && rule.target.router_access) return <Router />;
  if (target.name.toLowerCase().includes("git")) return <FileCode2 />;
  return <AppWindow />;
}

interface Row {
  rule: Rule;
  source: string;
  target: ReturnType<typeof describeTarget>;
  service: string;
  active: boolean;
  allowed: boolean;
}

const graphButton = "h-auto min-h-9 wrap-anywhere whitespace-normal";
const policyCard = "min-w-0 rounded-lg border bg-card shadow-xs";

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
    return <g key={id} className="group cursor-pointer font-semibold [text-anchor:middle]" transform={`translate(${x} ${middle})`} role="button"
      aria-label={name} tabIndex={0} onClick={click}
      onKeyDown={event => {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); click(); }
      }}>
      <title>{name}</title>
      <rect width="226" height="54" y="-27" rx="8" className={cn(
        "stroke-[1.2] motion-safe:transition-colors group-hover:stroke-primary group-hover:stroke-2 group-focus-visible:stroke-primary group-focus-visible:stroke-2",
        subtitle !== undefined ? "fill-brand-soft stroke-primary/50" : "fill-muted/60 stroke-border",
        focus === id && "stroke-primary stroke-2",
      )} />
      <text className="fill-foreground text-[15px]" x="113" y={subtitle ? -2 : 5}>{name.length > 15 ? name.slice(0, 14) + "…" : name}</text>
      {subtitle && <text className="fill-secondary-foreground text-[12px]" x="113" y="16">{subtitle.slice(0, 25)}</text>}
    </g>;
  }
  return <div className={policyCard + " max-h-[67vh] overflow-auto overscroll-contain py-3"} role="region" aria-label={t("accessGraph")}>
    <svg className="mx-auto hidden h-auto w-[min(100%,70rem)] min-[961px]:block" viewBox={`0 0 1000 ${height}`} width="1000" height={height}>
      <defs>
        <marker id="tip" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto-start-reverse">
          <path d="M0 0L8 4L0 8Z" className="fill-primary" />
        </marker>
      </defs>
      {rows.map((row, index) => <g key={row.rule.id}
        opacity={related(row) ? 1 : .18} data-slot="edge" className={cn(
          "[&>path]:fill-none [&>path]:stroke-[1.8] [&>path]:[marker-end:url(#tip)]",
          row.active ? "[&>path]:stroke-primary" : "[&>path]:stroke-muted-foreground [&>path]:[stroke-dasharray:5_4]",
        )}>
        <path markerStart={row.rule.bidirectional ? "url(#tip)" : undefined} d={`M250 ${sourceY(row)} C310 ${sourceY(row)} 316 ${y(index, rows.length)} 386 ${y(index, rows.length)}`} />
        <path markerStart={row.rule.bidirectional ? "url(#tip)" : undefined} d={`M613 ${y(index, rows.length)} C685 ${y(index, rows.length)} 687 ${targetY(row)} 748 ${targetY(row)}`} />
        {node(row.rule.id, row.rule.id, 387, y(index, rows.length), () => inspect(row), row.service)}
      </g>)}
      <g>{from.map((source, i) => node(source, source, 24, y(i, from.length),
        () => toggle(source)))}</g>
      <g>{to.map((id, i) => node(id, rows.find(row => row.target.id === id)!.target.name, 750, y(i, to.length),
        () => toggle(id)))}</g>
    </svg>
    <div data-slot="graph-links" className="grid gap-[1em] p-[.8em] min-[961px]:hidden">
      {rows.map(row => <article key={row.rule.id} data-dimmed={!related(row)}
        className="grid grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] items-center gap-[.6em] data-[dimmed=true]:opacity-50">
        <Button variant="outline" className={graphButton} aria-pressed={focus === row.source} onClick={() => toggle(row.source)}>{row.source}</Button>
        {row.rule.bidirectional ? <ArrowLeftRight /> : <ArrowRight />}
        <Button variant="outline" className={graphButton} aria-pressed={focus === row.target.id} onClick={() => toggle(row.target.id)}>{row.target.name}</Button>
        <Button variant="secondary" className={graphButton + " col-span-full flex-wrap"} onClick={() => inspect(row)}>
          {row.rule.id}<small>{row.service}</small>
        </Button>
      </article>)}
    </div>
  </div>;
}

export function Explain({ source }: { source?: Device }) {
  const { data, request } = useBoard();
  const t = useText();
  const devices = data.devices.filter(device => device.status === "active" && device.memberships.length);
  const [id, select] = useState(source?.id ?? devices[0]?.id);
  const device = source ?? devices.find(item => item.id === id);
  const [result, setResult] = useState<{ allowed: boolean; sources: Record<string, number | null>; rev: number }>();
  const options = [
    ...deviceTargets(data).filter(item => item.target.device_id !== device?.id),
    ...data.resources.map(item => ({
      id: item.id, name: item.name + " · " + (data.networks.find(net => net.id === item.network)?.name ?? item.network),
    })),
  ];
  if (!devices.length || !options.length) return <Empty title={t("noPolicyTargets")} />;
  return <div className="max-w-2xl">
    <ActionForm label={t("check")} disabled={!device} run={async form => {
      setResult(undefined);
      const query = new URLSearchParams({ device: id, network: value(form, "network"),
        resource: value(form, "destination"), protocol: value(form, "protocol"), port: value(form, "port") });
      setResult(await request<NonNullable<typeof result>>(`/access/explain?${query}`));
    }}>
      <div className={layout.split} onChange={() => setResult(undefined)}>
        {!source && <Label>{t("sourceDevice")}
          <Select name="device" value={id} options={devices.map(item => ({ id: item.id, name: deviceLabel(item) }))} onValueChange={select} />
        </Label>}
        <Label>{t("sourceNetwork")}<Select key={id} required name="network" options={(device?.memberships ?? []).map(member => ({
          id: member.network, name: data.networks.find(net => net.id === member.network)?.name ?? member.network,
        }))} /></Label>
        <Label>{t("destination")}<Select key={"target-" + id} required name="destination" options={options} /></Label>
        <Label>{t("protocol")}<Select name="protocol"
          options={["tcp", "udp", "icmp", "icmpv6"].map(id => ({ id, name: id.toUpperCase() }))} /></Label>
        <Label>{t("portOrType")}<Input type="number" name="port" min={0} max={65535} defaultValue={443} required /></Label>
      </div>
    </ActionForm>
    {result && <div role="status" className="mt-4 rounded-md border p-4 tabular-nums">
      <strong>{result.allowed ? t("allowed") : t("denied")}</strong> · {t("revision")}{result.rev}
      {Object.entries(result.sources).map(([rule, expires]) => <div key={rule}>
        {rule} · {expires === null ? t("noExpiry") : t("expires") + " " + dateTime(expires)}
      </div>)}
    </div>}
  </div>;
}

export function Policies({ target }: { target?: { id: string; sequence: number } }) {
  const { data, can, delegated, canPublishPolicies: writable, applyChanges, setDraftDirty } = useBoard();
  const t = useText();
  const [draft, setDraft] = useState<{ text: string; base: Rule[]; rev: number }>();
  const [saving, setSaving] = useState(false);
  const text = draft?.text ?? JSON.stringify({ rules: data.rules }, null, 2);
  const canGrant = !delegated && !data.actor.resource_scopes.groups.length;
  const diagnosis = useMemo<RuleDiagnosis>(() => draft ? diagnoseRules(draft.text, data.devices, draft.base, {
    satellites: data.satellites, resources: data.resources, canGrant,
  }) : { ok: true, rules: data.rules }, [draft, data, canGrant]);
  const rules = diagnosis.ok ? diagnosis.rules : undefined;
  const changes = useMemo(() => draft && rules ? ruleChanges(draft.base, rules) : [], [draft, rules]);
  const dirty = !rules || changes.length > 0;
  useEffect(() => {
    if (!dirty) return;
    setDraftDirty(true);
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => {
      setDraftDirty(false);
      window.removeEventListener("beforeunload", warn);
    };
  }, [dirty, setDraftDirty]);
  const modified = new Set(changes.flatMap(change => change.action === "put_rule" ? [change.rule.id] : []));
  const deleted = new Set(changes.flatMap(change => change.action === "remove_rule" ? [change.rule_id] : []));
  const readOnlyGateway = !canGrant && draft?.base.some(rule => rule.target.kind === "subnet" &&
    rule.target.include_gateway && (deleted.has(rule.id) || modified.has(rule.id)));
  const canSubmit = writable && !readOnlyGateway && (!deleted.size || delegated || can("policies:admin"));
  function edit(text: string) {
    setDraft({ text, base: draft?.base ?? data.rules, rev: draft?.rev ?? data.policy_rev });
  }
  function save(rules: Rule[]) {
    edit(JSON.stringify({ rules }, null, 2));
  }
  const actions = draft && <>
    <Button variant="outline" size="sm" onClick={() => setDraft(undefined)}>{t("discardDraft")}</Button>
    {canSubmit ? <Action size="sm" variant="default" disabled={!changes.length || draft.rev !== data.policy_rev} run={() => {
      setSaving(true);
      return applyChanges(changes, () => setDraft(undefined))
        .finally(() => setSaving(false));
    }}>{t("saveAndApply")}</Action> : <Alert message={t("errorDenied")} />}
    {draft.rev !== data.policy_rev && <Alert message={t("draftOutdated")} />}
  </>;
  const json = <PolicyJsonWorkbench text={text} edit={edit} diagnosis={diagnosis} writable={writable}
    draft={draft} modified={modified} actions={actions} describe={rule => ({
      source: sourcePills(rule, data, t).join(" · "), target: describeTarget(rule.target, data, t).name,
    })} />;
  return <>
    <div className={layout.pageTitle}><h1>{t("policies")}</h1><Badge>{data.rules.length}</Badge></div>
    {!writable && can("policies:write") && <p className="mb-4 text-muted-foreground">{t("deployRequired")}</p>}
    <fieldset disabled={saving}><Tabs key={target?.sequence} label={t("policies")}
      initialTab={rules ? "visual" : "json"} items={[
      { id: "visual", label: t("visualRules"), content: <>
        {draft && <div className={layout.row + " mb-4"}>
          {rules ? <span className={layout.grow}>{t("draftSummary", { writes: changes.length - deleted.size, deletes: deleted.size })}</span>
            : <Alert message={t("invalidJson")} />}
          {actions}
        </div>}
        {rules && <VisualRules initialRule={target?.id} rules={rules} save={save} drafting={!!draft} modified={modified} />}
      </> },
      { id: "json", label: t("jsonPolicy"), content: json },
      { id: "explain", label: t("connectivity"), content: <Explain key={data.policy_rev} /> },
    ]} /></fieldset>
  </>;
}

function VisualRules({ rules, save, drafting, modified, initialRule }: {
  initialRule?: string;
  rules: Rule[]; save: (rules: Rule[]) => void; drafting: boolean; modified: Set<string>;
}) {
  const { data, canPublishPolicies: writable, applyChanges, show, delegated, can } = useBoard();
  const t = useText();
  const [expanded, expand] = useState<string | null>(initialRule || null);
  const match = useRef<HTMLTableSectionElement>(null);
  useEffect(() => { match.current?.scrollIntoView({ block: "center" }); }, [initialRule]);
  const [query, search] = useState("");
  const [filter, filters] = useState(false);
  const [network, setNetwork] = useState("");
  const [enabled, setEnabled] = useState("");
  const [state, setState] = useState("");
  const [graph, setGraph] = useState(false);
  const [batch, setBatch] = useState(false);
  const [checked, check] = useState<string[]>([]);
  const [editing, edit] = useState<Rule | "new">();
  const { actor } = data;
  const removable = writable && (delegated || can("policies:admin"));
  const scoped = delegated || !!actor.resource_scopes.groups.length;
  const scheduled = new Set(data.scheduled_rules);
  const rows = rules.map(rule => {
    const groups = [...rule.subjects.any_groups, ...rule.subjects.all_groups];
    const dynamic = !("id" in rule.target) && rule.target.kind !== "device";
    const inScope = (!actor.resource_scopes.satellites.length || rule.subjects.devices.length > 0) &&
      (can("policies:write", true) || !dynamic && !rule.bidirectional) && (!scoped || groups.length > 0 &&
      !(rule.target.kind === "subnet" && rule.target.include_gateway) &&
      groups.every(group => data.groups.some(item => item.name === group) && !actor.groups.includes(group)) &&
      !rule.subjects.users.length && !rule.subjects.devices.length && !rule.via);
    const sources = sourcePills(rule, data, t);
    return {
      rule, allowed: writable && inScope, removable: removable && inScope,
      sources, source: sources.join(" · "), target: describeTarget(rule.target, data, t),
      service: rule.services.map(serviceText).join(", "), active: !modified.has(rule.id) && scheduled.has(rule.id),
    };
  }).filter(row => {
    if (enabled && enabled !== (row.rule.disabled ? "disabled" : "enabled")) return false;
    if (network && row.rule.network !== network) return false;
    if (state && modified.has(row.rule.id)) return false;
    if (state && state !== (row.active ? "active" : row.rule.disabled ? "paused" : "outside")) return false;
    return [row.rule.id, row.source, row.target.name, row.target.address, row.rule.host, row.service]
      .join(" ").toLowerCase().includes(query.trim().toLowerCase());
  });
  const expandedId = expanded ?? rows[0]?.rule.id;
  const editable = rows.filter(row => row.allowed);
  const selected = editable.filter(row => checked.includes(row.rule.id));

  function select(enabled: boolean) {
    setBatch(enabled);
    setGraph(false);
    check([]);
  }
  async function change(targets: Row[], action: "pause" | "resume" | "delete") {
    const ids = new Set(targets.map(row => row.rule.id));
    const next = action === "delete" ? rules.filter(rule => !ids.has(rule.id))
      : rules.map(rule => ids.has(rule.id) ? { ...rule, disabled: action === "pause" } : rule);
    if (drafting) {
      save(next);
      return;
    }
    await applyChanges(ruleChanges(rules, next));
  }
  function active(row: Row) {
    if (modified.has(row.rule.id)) return row.rule.disabled ? t("draftDisabled") : t("draft");
    return row.active ? t("active") : row.rule.disabled ? t("disabled") : t("outsideSchedule");
  }
  return <>
    <div data-slot="toolbar" className={layout.toolbar}>
      <Query value={query} change={search} label={t("findPoliciesGroupsOrResources")} />
      <Segments label={t("status")} value={enabled} change={id => { setEnabled(id); setState(""); }}
        options={[{ id: "", label: t("allDevices") }, { id: "enabled", label: t("enabled") }, { id: "disabled", label: t("disabled") }]} />
      <div className={layout.tabs}>
        <Button variant="ghost" size="sm" aria-pressed={!graph} onClick={() => setGraph(false)}><List />{t("list")}</Button>
        <Button variant="ghost" size="sm" aria-pressed={graph} onClick={() => { select(false); setGraph(true); }}>
          <Waypoints />{t("graph")}
        </Button>
      </div>
      <Button variant="outline" onClick={() => filters(!filter)} aria-expanded={filter} aria-pressed={!!(network || state)}>
        <Filter />{t("filter")}</Button>
      {writable && <Button variant="outline" onClick={() => select(!batch)} aria-pressed={batch}>
        <Layers3 />{batch ? t("done") : t("bulkActions")}</Button>}
      {writable && <Button className="ml-auto" onClick={() => edit("new")}>
        <Plus />{t("newPolicy")}
      </Button>}
    </div>
    {filter && <div className={layout.filterBar}>
      <Select className="w-auto max-w-[min(100%,16rem)]" aria-label={t("policyNetwork")} options={data.networks}
        value={network} clearLabel={t("allNetworks")} onValueChange={setNetwork} />
      <Select className="w-auto max-w-[min(100%,16rem)]" aria-label={t("status")} value={state} onValueChange={value => { setEnabled(""); setState(value); }}
        clearLabel={t("allStatuses")} options={[
          { id: "active", name: t("active") }, { id: "outside", name: t("outsideSchedule") },
          { id: "paused", name: t("disabled") },
        ]} />
      <Button variant="link" size="sm" onClick={() => { setNetwork(""); setState(""); setEnabled(""); search(""); }}>{t("reset")}</Button>
    </div>}
    {batch && <div className={layout.filterBar}>
      <Label className="min-h-7.5"><Checkbox disabled={!editable.length}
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
    {!rows.length && <Empty title={rules.length ? t("noMatchingPolicies")
      : t("noPoliciesYet")}>
      {!data.networks.length && can("networks:read") && can("networks:write", true) &&
        <Button variant="outline" onClick={() => show("networks")}>{t("createANetwork")}</Button>}
    </Empty>}
    {graph && rows.length > 0 && <Graph rows={rows} inspect={row => {
      expand(row.rule.id);
      setGraph(false);
    }} />}
    {!graph && rows.length > 0 && <table aria-label={t("visualRules")}
      className="w-full border-separate border-spacing-0 rounded-lg border bg-card text-left shadow-xs
        [&_th]:h-10 [&_th]:bg-muted/70 [&_th]:px-3 [&_th]:text-[13px] [&_th]:font-medium [&_th]:whitespace-nowrap [&_th]:text-secondary-foreground
        [&_th:first-child]:rounded-tl-lg [&_th:last-child]:rounded-tr-lg [&_td]:min-w-0 [&_td]:px-3 [&_td]:py-3
        max-xl:block max-xl:[&_tbody]:block max-xl:[&_td]:p-1 xl:[&_td]:border-t">
      <thead className="max-xl:sr-only"><tr>
        {[t("ruleColumn"), t("enable"), t("sourcesColumn"), t("directionColumn"), t("targetColumn"), t("servicesColumn"), t("actions")]
          .map(label => <th key={label} scope="col">{label}</th>)}
      </tr></thead>
      {rows.map(row => {
        const { rule, source, target, allowed } = row;
        const seconds = Math.min(rule.lease_seconds ?? lifetimes[rule.grade], data.settings.max_lease_secs);
        const opened = rule.id === expandedId && !batch;
        const networkName = data.networks.find(item => item.id === rule.network)?.name;
        const schedule = rule.schedule;
        const hint = [
          schedule && `${formatMinute(schedule.start_minute)}–${formatMinute(schedule.end_minute)} ${schedule.zone}`,
          rule.expires ? t("expires") + " " + dateTime(rule.expires) : rule.starts && t("validFrom") + " " + dateTime(rule.starts),
        ].filter(Boolean).join(" · ");
        return <tbody ref={initialRule === rule.id ? match : undefined} key={rule.id}
          data-slot="policy" data-state={opened ? "expanded" : "collapsed"}
          className="max-xl:border-t max-xl:p-1.5">
          <tr className="hover:bg-muted/45 max-xl:grid max-sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] sm:max-xl:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto_auto] max-xl:items-center">
            <td className="max-sm:col-span-2 sm:max-xl:col-span-3"><div className="flex items-center gap-2">
              {batch && <Checkbox checked={checked.includes(rule.id)} disabled={!allowed} aria-label={rule.id}
                onCheckedChange={on => check(on
                  ? [...checked, rule.id] : checked.filter(id => id !== rule.id))} />}
              <Button variant="ghost" data-slot="summary"
                className="h-auto min-h-9 min-w-0 shrink justify-start gap-2 py-1 text-left whitespace-normal has-[>svg]:px-0 hover:text-brand" aria-expanded={opened}
                onClick={() => {
                  if (batch && !allowed) return;
                  if (batch) {
                    check(checked.includes(rule.id) ? checked.filter(id => id !== rule.id) : [...checked, rule.id]);
                    return;
                  }
                  expand(opened ? "" : rule.id);
                }}>
                {!batch && (opened ? <ChevronDown /> : <ChevronRight />)}
                <span className={layout.statusDot(row.active)} title={active(row)} role="img" aria-label={active(row)} />
                <span>
                  <strong className="text-foreground">{rule.id}</strong>
                  {!row.active && <small>{active(row)}</small>}
                  {hint && <small className="text-xs">{hint}</small>}
                </span>
              </Button>
            </div></td>
            <td className="max-xl:justify-self-end">
              <ActionSwitch label={(rule.disabled ? t("enablePolicy") : t("disablePolicy")) + " " + rule.id}
                checked={!rule.disabled} disabled={batch || !allowed}
                run={next => change([row], next ? "resume" : "pause")} />
            </td>
            <td><div className="flex flex-wrap gap-1">
              {row.sources.map((part, index) => <Badge key={index} className={layout.tag + " gap-1.5"}>
                <UsersRound className="size-3.5" />{part}
              </Badge>)}
            </div></td>
            <td><span className="inline-flex rounded-full bg-brand-soft px-2 py-1 text-brand"
              role="img" aria-label={rule.bidirectional ? t("bidirectional") : t("oneWay")}>
              {rule.bidirectional ? <ArrowLeftRight /> : <ArrowRight />}
            </span></td>
            <td className="sm:max-xl:col-span-2"><div className="flex items-center gap-2">
              <span className={layout.iconTile + " max-sm:hidden"}><TargetIcon target={target} rule={rule} /></span>
              <span className="min-w-0 font-medium">{target.name}
                {target.address && <small className="font-mono text-xs">{target.address}</small>}
              </span>
            </div></td>
            <td className="max-sm:col-span-2"><div className="flex flex-wrap gap-1">
              {rule.services.map((item, index) => <Badge key={index} className={layout.tag + " font-mono"}>{serviceText(item)}</Badge>)}
            </div></td>
            <td className="max-xl:justify-self-end sm:max-xl:col-start-5 sm:max-xl:row-start-1"><div className="flex items-center gap-1">
              {!batch && allowed && <Button variant="outline" size="sm" aria-label={t("editPolicy")} onClick={() => edit(rule)}>{t("write")}</Button>}
              {!batch && <DropdownMenu size="icon" label={t("moreActions") + rule.id} trigger={<Ellipsis />}>
                <Button role="menuitem" tabIndex={-1} variant="ghost" onClick={() => edit(rule)}>
                  {allowed ? t("editPolicy") : t("viewDetails")}
                </Button>
                {allowed && <Action role="menuitem" tabIndex={-1} variant="ghost"
                  run={() => change([row], rule.disabled ? "resume" : "pause")}>
                  {rule.disabled ? <Play /> : <Pause />}
                  {rule.disabled ? t("enablePolicy") : t("disablePolicy")}
                </Action>}
                {row.removable && <Action role="menuitem" tabIndex={-1} variant="ghost" className="text-danger hover:text-danger"
                  run={() => change([row], "delete")}><Trash2 />{t("deletePolicy")}</Action>}
              </DropdownMenu>}
            </div></td>
          </tr>
          {opened && <tr className="max-xl:block"><td colSpan={7} className="bg-muted/25 max-xl:block"><div className="grid grid-cols-[100%] p-2 motion-safe:animate-[expand-in_.16s_cubic-bezier(.22,1,.36,1)]
            min-[961px]:grid-cols-[minmax(0,1fr)_minmax(210px,30%)]">
            <AccessPath source={source} target={target.name} bidirectional={rule.bidirectional} />
            <dl className="grid grid-cols-[auto_1fr] gap-x-4.5 gap-y-1.5 max-[961px]:pt-3 min-[961px]:border-l min-[961px]:pl-6">
              <dt>{t("policyNetwork")}</dt><dd>{networkName}</dd>
              {rule.target.kind === "device" && rule.target.network !== rule.network && <>
                <dt>{t("targetNetwork")}</dt>
                <dd>{data.networks.find(item => rule.target.kind === "device" && item.id === rule.target.network)?.name ?? rule.target.network}</dd>
              </>}
              <dt>{t("direction")}</dt><dd>{rule.bidirectional ? t("bidirectional") : t("oneWay")}</dd>
              <dt>{t("lease")}</dt><dd>{seconds % 60 === 0
                ? seconds / 60 + t("min") : seconds + t("s")}</dd>
              {rule.host && <><dt>{t("host")}</dt><dd>{rule.host}</dd></>}
              {rule.via && <><dt>{t("relayPath")}</dt>
                <dd><Badge className={layout.tag}>{rule.via.hops.length} {t("hopS")}</Badge></dd></>}
            </dl>
            {rule.target.kind === "subnet" && rule.target.include_gateway && <div className="col-span-full mt-3 border-t pt-3">
              <GatewayStatus member={target.resource && subnetGateway(data, target.resource, rule.network)} />
            </div>}
            {rule.target.kind === "device" && rule.target.router_access && <div className="col-span-full mt-3 border-t pt-3">
              <RouterStatus member={routerTargetMember(data.devices, rule.target, rule.network)} activeRule={row.active ? rule : undefined}
                devices={data.devices} grants={data.router_grants && Object.hasOwn(data.router_grants, rule.id)
                  ? data.router_grants[rule.id] : undefined} />
            </div>}
          </div></td></tr>}
        </tbody>;
      })}
    </table>}
    {editing && <RuleEditor rules={rules} saveDraft={drafting ? rule => {
      save(editing === "new" ? [rule, ...rules] : rules.map(item => item.id === rule.id ? rule : item));
      expand(rule.id);
    } : undefined} existing={editing === "new" ? undefined : editing}
      readOnly={editing !== "new" && !rows.find(row => row.rule.id === editing.id)?.allowed}
      close={() => edit(undefined)} />}
  </>;
}
