import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Braces, Check, CircleAlert, Copy, Download, FileCode2, ListTree, Plus, Upload } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/components/ui/cn";
import { Textarea } from "@/components/ui/textarea";
import { downloadBlob, serviceText, type Rule } from "@/lib/api";
import { findRuleLine, type RuleDiagnosis } from "@/lib/rules";
import { useCopy } from "./auth";
import { statusDot } from "./layout";
import { Action, Segments, useBoard, useText } from "./ui";

const filename = "meshtern-policy.json";
const fields = [
  ["id", "jsonFieldId"], ["network", "jsonFieldNetwork"], ["subjects", "jsonFieldSubjects"],
  ["target", "jsonFieldTarget"], ["target.include_gateway", "jsonFieldIncludeGateway"],
  ["target.router_access", "jsonFieldRouterAccess"],
  ["services", "jsonFieldServices"], ["disabled", "jsonFieldDisabled"],
  ["bidirectional", "jsonFieldBidirectional"], ["grade", "jsonFieldGrade"], ["lease_seconds", "jsonFieldLease"],
  ["via", "jsonFieldVia"], ["schedule", "jsonFieldSchedule"],
] as const;

function Diagnostic({ error }: { error: Extract<RuleDiagnosis, { ok: false }> }) {
  const t = useText();
  const location = [
    error.line && t("jsonLine", { line: error.line }),
    error.column && t("jsonColumn", { column: error.column }),
    error.ruleIndex !== undefined && t("jsonRule", { number: error.ruleIndex + 1 }),
    error.ruleId,
  ].filter(Boolean).join(" · ");
  return <div id="policy-diagnostic" role="alert"
    className="flex items-start gap-2 border-t bg-danger/5 px-4 py-2.5 text-xs leading-5 text-danger-text">
    <CircleAlert className="mt-0.5 size-4" />
    <p>{location && <strong>{location} · </strong>}{t(error.code)} {t("jsonHelp")}</p>
  </div>;
}

interface WorkbenchProps {
  text: string;
  edit: (text: string) => void;
  diagnosis: RuleDiagnosis;
  writable: boolean;
  draft?: { base: Rule[]; rev: number };
  modified: Set<string>;
  actions: ReactNode;
  describe: (rule: Rule) => { source: string; target: string };
}

export function PolicyJsonWorkbench({ text, edit, diagnosis, writable, draft, modified, actions, describe }: WorkbenchProps) {
  const t = useText();
  const { data, notify, can } = useBoard();
  const copy = useCopy();
  const [copied, setCopied] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [panel, setPanel] = useState("outline");
  const fileInput = useRef<HTMLInputElement>(null);
  const textarea = useRef<HTMLTextAreaElement>(null);
  const gutter = useRef<HTMLDivElement>(null);
  const rules = diagnosis.ok ? diagnosis.rules : undefined;
  const original = new Set(draft?.base.map(rule => rule.id));
  const current = new Set(rules?.map(rule => rule.id));
  const removed = rules && draft ? draft.base.filter(rule => !current.has(rule.id)) : [];
  const added = [...modified].filter(id => !original.has(id)).length;
  const updated = modified.size - added;
  const changed = modified.size + removed.length > 0;
  const count = rules?.length === 1 ? t("oneRule") : t("ruleCount", { count: rules?.length ?? 0 });
  const byteLength = useMemo(() => new TextEncoder().encode(text).length, [text]);
  const lineCount = text.split(/\r\n?|\n/).length;
  const errorLine = diagnosis.ok ? undefined : diagnosis.line;
  const numbers = useMemo(() => Array.from({ length: lineCount }, (_, i) =>
    <div key={i} className={cn("pr-2.5", i + 1 === errorLine && "bg-danger/15 font-semibold text-danger")}>{i + 1}</div>
  ), [lineCount, errorLine]);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(timer);
  }, [copied]);

  function jump(id: string) {
    const editor = textarea.current;
    if (!editor) return;
    const line = findRuleLine(editor.value, id);
    if (!line) return;
    const lines = editor.value.split("\n");
    const start = lines.slice(0, line - 1).join("\n").length + (line > 1 ? 1 : 0);
    editor.focus();
    editor.setSelectionRange(start, start + lines[line - 1].length);
    editor.scrollTo({ top: Math.max(0, (line - 4) * 24), left: 0,
      behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth" });
  }

  function insertExample() {
    const ids = new Set([...original, ...current]);
    let index = 1;
    while (ids.has("example-rule-" + index)) index++;
    const example = {
      id: "example-rule-" + index, disabled: true, network: data.networks[0].id, subjects: {},
      target: { kind: "mesh" }, services: [{ protocol: "tcp", port: 443, last: null }],
    };
    const document: { rules: unknown[] } = JSON.parse(text);
    document.rules.push(example);
    edit(JSON.stringify(document, null, 2));
    setPanel("outline");
    requestAnimationFrame(() => jump(example.id));
  }

  async function importFile(file: File) {
    if (!file.name.toLowerCase().endsWith(".json") && file.type !== "application/json") {
      notify(t("jsonFileError"), { kind: "error" });
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      notify(t("jsonFileTooLarge"), { kind: "error" });
      return;
    }
    try {
      edit(await file.text());
    } catch {
      notify(t("jsonFileError"), { kind: "error" });
    }
  }

  function outlineRule(rule: Rule, deleted: boolean) {
    const { source, target } = describe(rule);
    const summary = source + (rule.bidirectional ? " ↔ " : " → ") + target + " · " + rule.services.map(serviceText).join(", ");
    return <Button key={rule.id} variant="ghost" disabled={deleted} onClick={() => jump(rule.id)}
      className="h-auto w-full min-w-0 items-start justify-start gap-2.5 px-3 py-3 text-left hover:bg-muted focus-visible:ring-inset disabled:opacity-65">
      <span className={cn("mt-1.5", statusDot(!deleted && !rule.disabled))} />
      <span className="grid min-w-0 flex-1 gap-1">
        <span className="flex flex-wrap items-center gap-1.5">
          <strong className={cn("min-w-0 truncate", deleted ? "line-through" : "text-foreground")} title={rule.id}>{rule.id}</strong>
          {deleted && <Badge>{t("deleted")}</Badge>}
          {modified.has(rule.id) && <Badge className="bg-brand-soft text-brand">{t(original.has(rule.id) ? "jsonUpdated" : "jsonAdded")}</Badge>}
          {!deleted && rule.disabled && <Badge>{t("disabled")}</Badge>}
        </span>
        <span className="truncate text-xs font-normal text-muted-foreground" title={summary}>{summary}</span>
      </span>
    </Button>;
  }

  return <section data-slot="policy-json" className="grid min-w-0 grid-cols-1 overflow-hidden rounded-xl border bg-card shadow-xs xl:grid-cols-[minmax(0,1fr)_320px]">
    <div className="flex min-w-0 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/30 px-4 py-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="inline-flex min-w-0 items-center gap-2 font-mono text-sm font-medium wrap-anywhere">
            <FileCode2 className="text-brand" />{filename}
          </span>
          {!rules ? <Badge className="bg-danger/10 text-danger-text">{t("jsonFailed")}</Badge>
            : changed ? <Badge className="bg-brand-soft font-mono text-brand">+{added} / ~{updated} / -{removed.length}</Badge>
            : <Badge className="bg-transparent px-0 text-muted-foreground">
              <span className={statusDot(true)} />{count} · rev #{draft?.rev ?? data.policy_rev}
            </Badge>}
          {draft && draft.rev !== data.policy_rev && <Badge title={t("draftOutdated")} className="bg-danger/10 text-danger-text">{t("jsonStale")}</Badge>}
        </div>
        <div className="relative flex flex-wrap items-center gap-1.5">
          <Button variant="ghost" size="sm" disabled={!rules || !writable}
            onClick={() => edit(JSON.stringify(JSON.parse(text), null, 2))}><Braces />{t("jsonFormat")}</Button>
          <Action variant="ghost" size="sm" aria-live="polite" run={async () => {
            await copy(text);
            setCopied(true);
          }}>{copied ? <Check /> : <Copy />}{copied ? t("copied") : t("copy")}</Action>
          {writable && <>
            <input ref={fileInput} type="file" hidden accept=".json,application/json" className="sr-only"
              aria-label={t("importJson")} onChange={async event => {
                const input = event.currentTarget;
                const file = input.files?.[0];
                if (file) await importFile(file);
                input.value = "";
              }} />
            <Button variant="outline" size="sm" onClick={() => fileInput.current?.click()}><Upload />{t("importJson")}</Button>
          </>}
          <Button variant="outline" size="sm" disabled={!rules} onClick={() => {
            downloadBlob(new Blob([text], { type: "application/json" }), filename);
          }}><Download />{t("exportJson")}</Button>
        </div>
      </div>
      <div className={cn("flex h-[min(62dvh,640px)] min-h-[360px] min-w-0 focus-within:ring-1 focus-within:ring-ring focus-within:ring-inset",
        dragging && "bg-brand-soft ring-2 ring-ring ring-inset")}
        onDragOver={event => {
          if (!event.dataTransfer.types.includes("Files")) return;
          event.preventDefault();
          if (writable) setDragging(true);
        }} onDragLeave={event => {
          if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false);
        }} onDrop={event => {
          if (!event.dataTransfer.types.includes("Files")) return;
          event.preventDefault();
          setDragging(false);
          const file = event.dataTransfer.files[0];
          if (writable && file && !textarea.current?.matches(":disabled")) void importFile(file);
        }}>
        <div ref={gutter} data-slot="line-numbers" aria-hidden="true"
          className="w-12 shrink-0 overflow-hidden border-r bg-muted/35 pt-3 pb-8 text-right font-mono text-xs leading-6 text-muted-foreground tabular-nums select-none">
          {numbers}
        </div>
        <Textarea ref={textarea} aria-label={t("jsonPolicy")} value={text} readOnly={!writable} wrap="off"
          aria-invalid={!rules} aria-describedby={!rules ? "policy-diagnostic" : undefined}
          className="h-full w-full resize-none overflow-auto rounded-none border-0 bg-transparent px-3.5 py-3 font-mono text-[13px] leading-6 whitespace-pre shadow-none read-only:bg-transparent focus-visible:ring-0"
          onChange={event => edit(event.target.value)} onScroll={event => {
            if (gutter.current) gutter.current.scrollTop = event.currentTarget.scrollTop;
          }} />
      </div>
      {!diagnosis.ok && <Diagnostic error={diagnosis} />}
      <div className="flex flex-1 flex-wrap items-center justify-between gap-2 border-t bg-muted/25 px-4 py-2 text-xs text-muted-foreground tabular-nums">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>{t("jsonLines", { count: lineCount })}</span>
          <span>{t("jsonBytes", { count: byteLength })}</span>
          <span className="font-mono">JSON · UTF-8</span>
          {!writable && <Badge>{t("readOnly")}</Badge>}
        </div>
        {writable && draft && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </div>
    <aside className="flex min-w-0 flex-col border-t bg-muted/15 xl:border-t-0 xl:border-l">
      <div className="flex min-h-[53px] items-center border-b px-3 py-2 [&>div]:w-full [&_button]:flex-1">
        <Segments label={t("jsonPolicy")} value={panel} change={setPanel}
          options={[{ id: "outline", label: t("jsonOutline") }, { id: "schema", label: t("jsonSchema") }]} />
      </div>
      {panel === "outline" ? <>
        {rules && draft && <div className="flex flex-wrap items-center gap-1 px-3 pt-3 tabular-nums">
          <Badge>{count}</Badge><Badge>{t("jsonAdded")} {added}</Badge>
          <Badge>{t("jsonUpdated")} {updated}</Badge><Badge>{t("jsonRemoved")} {removed.length}</Badge>
        </div>}
        <div className="max-h-[min(62dvh,640px)] overflow-y-auto overscroll-contain p-2">
          {rules?.map(rule => outlineRule(rule, false))}
          {removed.map(rule => outlineRule(rule, true))}
          {!current.size && !removed.length && <div className="grid justify-items-center gap-3 px-4 py-10 text-center text-muted-foreground">
            <ListTree className="size-6" /><p>{rules ? t("noPoliciesYet") : t("jsonOutlineHint")}</p>
          </div>}
        </div>
      </> : <div className="max-h-[min(62dvh,640px)] overflow-y-auto overscroll-contain px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <code className="font-semibold">rules[]</code>
          {writable && can("policies:write", true) && rules && data.networks.length > 0 && <Button variant="outline" size="sm" onClick={insertExample}>
            <Plus />{t("jsonInsert")}
          </Button>}
        </div>
        <dl className="mt-2 divide-y">
          {fields.map(([key, label]) => <div key={key} className="py-2">
            <dt><code className="font-medium text-brand">{key}</code></dt>
            <dd className="mt-0.5 text-xs leading-5 text-secondary-foreground">{t(label)}</dd>
          </div>)}
        </dl>
      </div>}
    </aside>
  </section>;
}
