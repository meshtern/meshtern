import { useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Table } from "@/components/ui/table";
import { Empty, Query, useText } from "./ui";

interface ListProps<T> {
  items: T[];
  headers: string[];
  searchLabel: string;
  search: (item: T) => string;
  filters: {
    label: string;
    all: string;
    options: { id: string; name: string }[];
    matches: (item: T, value: string) => boolean;
  }[];
  empty: string;
  action?: ReactNode;
  children: (item: T) => ReactNode;
}

const pageSize = 10;

export function ListTable<T>({ items, headers, searchLabel, search, filters, empty, action, children }: ListProps<T>) {
  const t = useText();
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [page, setPage] = useState(1);
  const term = query.trim().toLowerCase();
  const results = items.filter(item =>
    (!term || search(item).toLowerCase().includes(term)) &&
    filters.every((filter, i) => !selected[i] || filter.matches(item, selected[i])));
  const pages = Math.max(1, Math.ceil(results.length / pageSize));
  const current = Math.min(page, pages);
  const offset = (current - 1) * pageSize;

  return <>
    <div className="toolbar">
      <Query label={searchLabel} value={query} change={text => { setQuery(text); setPage(1); }} />
      {filters.map((filter, i) => <Select key={filter.label} aria-label={filter.label}
        className="w-auto max-w-full sm:max-w-56" options={filter.options} clearLabel={filter.all}
        value={selected[i] ?? ""} onValueChange={value => {
          const next = [...selected];
          next[i] = value;
          setSelected(next);
          setPage(1);
        }} />)}
      {action}
    </div>
    <Table aria-label={searchLabel}>
      <thead><tr>{headers.map(header => <th key={header} scope="col">{header}</th>)}</tr></thead>
      <tbody>{results.slice(offset, offset + pageSize).map(children)}
        {!results.length && <tr><td colSpan={headers.length}><Empty title={items.length ? t("noMatches") : empty} /></td></tr>}
      </tbody>
    </Table>
    <div className="mt-4 flex items-center gap-3 text-[13px] text-secondary-foreground tabular-nums">
      <span role="status" className="mr-auto">{t("pageCount", { total: results.length.toLocaleString() })}</span>
      <Button variant="outline" size="icon" className="size-8" disabled={current === 1}
        aria-label={t("previousPage")} onClick={() => setPage(current - 1)}><ChevronLeft /></Button>
      <span>{current} / {pages}</span>
      <Button variant="outline" size="icon" className="size-8" disabled={current === pages}
        aria-label={t("nextPage")} onClick={() => setPage(current + 1)}><ChevronRight /></Button>
    </div>
  </>;
}
