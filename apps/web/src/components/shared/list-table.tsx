import * as layout from "./layout";
import { useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight, SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Failure, type Network, type Progress } from "@/lib/api";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Table } from "@/components/ui/table";
import { Action, ActionForm, Alert, Checks, Empty, Modal, Query, useBoard, useText, value } from "./ui";

interface ListProps<T> {
  items: T[];
  headers: string[];
  searchLabel: string;
  search: (item: T) => string;
  filters: {
    label: string;
    all: string;
    options: { id: string; name: string }[];
    advanced?: boolean;
    matches: (item: T, value: string) => boolean;
  }[];
  empty: string;
  action?: ReactNode;
  tableClassName?: string;
  quickFilters?: (reset: () => void) => ReactNode;
  pageSize?: number;
  batch?: {
    label: (item: T) => string;
    selectable?: (item: T) => boolean;
    toolbar: (rows: T[], clear: () => void) => ReactNode;
  } | false;
  children: (item: T, checkbox: ReactNode, checked: boolean) => ReactNode;
}

export function ListTable<T extends { id: string }>({
  items, headers, searchLabel, search, filters, empty, tableClassName, quickFilters, pageSize = 10, action, batch, children,
}: ListProps<T>) {
  const t = useText();
  const [query, setQuery] = useState("");
  const [advanced, setAdvanced] = useState(false);
  const [filtersInUse, setFiltersInUse] = useState<string[]>([]);
  const [page, setPage] = useState(1);
  const [checked, check] = useState<string[]>([]);
  const clear = () => check([]);
  const term = query.trim().toLowerCase();
  const results = items.filter(item =>
    (!term || search(item).toLowerCase().includes(term)) &&
    filters.every((filter, i) => !filtersInUse[i] || filter.matches(item, filtersInUse[i])));
  const pages = Math.max(1, Math.ceil(results.length / pageSize));
  const current = Math.min(page, pages);
  const offset = (current - 1) * pageSize;
  const visible = results.slice(offset, offset + pageSize);
  const eligible = batch && batch.selectable ? visible.filter(batch.selectable) : visible;
  const selection = eligible.filter(item => checked.includes(item.id));
  const all = selection.length > 0 && selection.length === eligible.length;
  function changePage(next: number) {
    clear();
    setPage(next);
  }

  const controls = (extra: boolean) => filters.map((filter, i) => !!filter.advanced === extra &&
      <Select key={filter.label} aria-label={filter.label}
        className="w-auto max-w-full sm:max-w-56" options={filter.options} clearLabel={filter.all}
        value={filtersInUse[i] ?? ""} onValueChange={value => {
          const next = [...filtersInUse];
          next[i] = value;
          setFiltersInUse(next);
          changePage(1);
        }} />);

  return <>
    <div data-slot="toolbar" className={layout.toolbar}>
      <Query label={searchLabel} value={query} change={text => { setQuery(text); changePage(1); }} />
      {quickFilters?.(() => changePage(1))}
      {controls(false)}
      {filters.some(filter => filter.advanced) && <Button variant="outline" size="icon" aria-label={t("filter")}
        aria-expanded={advanced} aria-pressed={filters.some((filter, i) => filter.advanced && !!filtersInUse[i])}
        onClick={() => setAdvanced(!advanced)}><SlidersHorizontal /></Button>}
      {action}
    </div>
    {advanced && <div className={layout.filterBar}>{controls(true)}</div>}
    {batch && selection.length > 0 && <div key={JSON.stringify(selection.map(item => item.id))}>
      {batch.toolbar(selection, clear)}
    </div>}
    <Table className={tableClassName} aria-label={searchLabel}>
      <thead><tr>
        {batch && <th scope="col" className="w-10">
          <Checkbox aria-label={t("batch.selectPage")} disabled={!eligible.length}
            checked={all || (selection.length ? "indeterminate" : false)}
            onCheckedChange={next => check(next ? eligible.map(item => item.id) : [])} />
        </th>}
        {headers.map(header => <th key={header} scope="col">{header}</th>)}
      </tr></thead>
      <tbody>{visible.map(item => {
        const selected = selection.includes(item);
        const checkbox = batch && <td onClick={event => event.stopPropagation()}>
          <Checkbox aria-label={t("batch.select", { name: batch.label(item) })} disabled={!eligible.includes(item)}
            checked={selected} onCheckedChange={next => check(next ? [...checked, item.id] : checked.filter(id => id !== item.id))} />
        </td>;
        return children(item, checkbox, selected);
      })}
        {!results.length && <tr><td colSpan={headers.length + (batch ? 1 : 0)}><Empty title={items.length ? t("noMatches") : empty} /></td></tr>}
      </tbody>
    </Table>
    <div className="mt-4 flex items-center gap-3 text-[13px] text-secondary-foreground tabular-nums">
      <span role="status" className="mr-auto">{t("pageCount", { total: results.length.toLocaleString() })}</span>
      <Button variant="outline" size="icon" className="size-8" disabled={current === 1}
        aria-label={t("previousPage")} onClick={() => changePage(current - 1)}><ChevronLeft /></Button>
      <span>{current} / {pages}</span>
      <Button variant="outline" size="icon" className="size-8" disabled={current === pages}
        aria-label={t("nextPage")} onClick={() => changePage(current + 1)}><ChevronRight /></Button>
    </div>
  </>;
}

type BatchAction = "enable" | "disable" | "revoke" | "join_network" | "leave_network" | "delete" | "set_groups";

export function BatchActions({ entity, rows, actions, clear, join, leave }: {
  entity: "devices" | "networks" | "resources" | "accounts";
  rows: { id: string; name: string }[];
  actions: BatchAction[];
  clear: () => void;
  join?: Network[];
  leave?: Network[];
}) {
  const t = useText();
  const { request, data, refresh, track, preview } = useBoard();
  const [action, choose] = useState<BatchAction>();
  const [conflict, setConflict] = useState(false);
  const labels = {
    enable: t("enable"), disable: t("disable"), revoke: t("revokeIdentity"),
    join_network: t("batch.join"), leave_network: t("removeFromNetwork"),
    delete: t("delete"), set_groups: t("batch.groups"),
  };
  const danger = (key: BatchAction) => ["delete", "revoke", "disable", "leave_network"].includes(key);
  const networks = action === "join_network" ? join : action === "leave_network" ? leave : undefined;
  const available = [...actions];
  if (join?.length) available.push("join_network");
  if (leave?.length) available.push("leave_network");
  const close = () => choose(undefined);

  async function submit(form: FormData) {
    const body = {
      action, ids: rows.map(row => row.id),
      network: networks ? value(form, "network") : undefined,
      groups: action === "set_groups" ? form.getAll("groups").map(String) : undefined,
    };
    try {
      const result = await request<Progress>(`/${entity}/batch`, { body });
      clear();
      if (result.required_executors) return track(result);
      await refresh();
    } catch (error) {
      if (!(error instanceof Failure && error.message === "NETWORK_IN_USE")) throw error;
      setConflict(true);
    }
  }

  return <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border bg-muted px-3 py-2 text-sm tabular-nums">
    <span role="status" className="mr-2 font-medium">{t("batch.selected", { count: rows.length })}</span>
    {available.map(key => {
      if (entity === "resources" && key === "delete") {
        return <Action key={key} size="sm" className="text-danger" run={() =>
          preview(rows.map(row => ({ action: "remove_resource", resource_id: row.id })),
            t("previewDeletion"), undefined, clear)}>{labels[key]}</Action>;
      }
      return <Button key={key} size="sm" variant="outline" className={danger(key) ? "text-danger" : ""}
        onClick={() => { setConflict(false); choose(key); }}>{labels[key]}</Button>;
    })}
    {!available.length && <span>{t("batch.noActions")}</span>}
    <Button className="ml-auto" variant="ghost" size="sm" onClick={clear}>{t("batch.clear")}</Button>
    {action && available.includes(action) && <Modal title={t("batch.confirm", { action: labels[action], count: rows.length })} close={close}>
      <ActionForm run={submit} label={t("confirm")} cancel={close} danger={danger(action)}>
        <p className="wrap-anywhere">{rows.map(row => row.name).join(", ")}</p>
        {networks && <Label>{t("network")}<Select name="network" required options={networks} /></Label>}
        {action === "set_groups" && <>
          <Checks name="groups" title={t("membership")} options={data.groups.map(group => ({ id: group.name, name: group.name }))} />
          <small>{t("batch.replaceGroups")}</small>
        </>}
        {entity === "accounts" && <small>{t("memberSessionNotice")}</small>}
        {action === "revoke" && <p>{t("permanentRevocationWarning")}</p>}
        {action === "delete" && <p>{t("batch.permanent")}</p>}
        {conflict && <Alert message={t("batch.networkInUse")} focusOnError />}
      </ActionForm>
    </Modal>}
  </div>;
}
