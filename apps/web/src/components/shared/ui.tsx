import * as layout from "./layout";
import {
  createContext, useContext, useState,
  type FormEvent, type ReactNode,
} from "react";
import { ArrowDown, ArrowUp, LoaderCircle, Moon, Search, Sun, Trash2 } from "lucide-react";
import { protocols, type Bandwidth, type Change, type Device, type Inventory, type Request, type Progress } from "@/lib/api";

import type { Review } from "./changes";
import { useNotify } from "@/components/ui/toast";
import { useText, errorText } from "@/i18n";
import { Dialog as Modal } from "@/components/ui/dialog";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, type ButtonProps } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select } from "@/components/ui/select";
import { cn } from "@/components/ui/cn";
import { Input } from "@/components/ui/input";
export { Modal, Alert, useText, errorText };
export { Language, type Text } from "@/i18n";
export { Empty } from "@/components/ui/empty";

export type Page = "dashboard" | "devices" | "networks" | "dns" | "policies" | "members" | "audit" | "settings";
export type Destination = Page | "edges" | "pending";

interface Board {
  data: Inventory;
  request: Request;
  can: (permission: string, global?: boolean) => boolean;
  delegated: boolean;
  canDeploy: boolean;
  canEnroll: boolean;
  deploy: () => void;
  enroll: () => void;
  newPolicy: () => void;
  refresh: () => Promise<void>;
  show: (page: Destination) => void;
  notify: ReturnType<typeof useNotify>;
  submit: (review: Review) => Promise<void>;
  showSync: (result: Progress) => void;
  setDraftDirty: (dirty: boolean) => void;
  preview: (changes: Change[], title: string, mode?: "inspect" | "apply", applied?: () => void) => Promise<void>;
  track: (result: Progress, message?: string) => Promise<void>;
}

export const Workspace = createContext<Board>(null!);
export const useBoard = () => useContext(Workspace);

export function Brand({ collapsed }: { collapsed: boolean }) {
  return <span translate="no" className={cn(
    "flex h-13 shrink-0 items-center",
    collapsed ? "justify-center" : "gap-[9px] pl-[9px] text-[21px] font-semibold tracking-[-.04em]",
  )}>
    <img alt="" src="/tern.svg" width="34" height="34" />{!collapsed && "MeshTern"}
  </span>;
}

export function applyTheme(theme: string) {
  const root = document.documentElement;
  root.dataset.theme = theme;
  document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')!.content =
    getComputedStyle(root).getPropertyValue("--surface-shell").trim();
}

export function ThemeButton() {
  const t = useText();
  const [dark, setDark] = useState(() => localStorage.theme === "dark");
  return <Button variant="ghost" size="icon" aria-label={dark ? t("lightMode") : t("darkMode")}
    onClick={() => {
      localStorage.theme = dark ? "light" : "dark";
      applyTheme(localStorage.theme);
      setDark(!dark);
    }}>{dark ? <Sun /> : <Moon />}</Button>;
}

export function ActionForm({ run, children, label, cancel, danger = false, disabled = false, previewLabel, footerClassName }: {
  run: (values: FormData) => Promise<void>; children?: ReactNode; label: string;
  cancel?: () => void; danger?: boolean; disabled?: boolean; previewLabel?: string; footerClassName?: string;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const t = useText();
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await run(new FormData(event.currentTarget, (event.nativeEvent as SubmitEvent).submitter));
    } catch (failure) {
      setError(errorText(t, failure));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} aria-busy={busy}>
      <fieldset disabled={busy} className={layout.fields}>{children}</fieldset>
      <Alert message={error} focusOnError />
      <div data-slot="form-foot" className={cn(layout.formFoot, footerClassName)}>
        {previewLabel && <Button variant="ghost" type="submit" name="preview" disabled={busy || disabled}>{previewLabel}</Button>}
        {cancel && <Button variant="outline" onClick={cancel}>{t("cancel")}</Button>}
        <Button type="submit" variant={danger ? "destructive" : "default"} aria-busy={busy} disabled={busy || disabled}>
          {busy && <LoaderCircle className="motion-safe:animate-[rotate_1.05s_linear_infinite]" />}{label}
        </Button>
      </div>
    </form>
  );
}

export function Action({ run, children, ...attributes }: ButtonProps & {
  run: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const notify = useNotify();
  const t = useText();
  return <Button variant="outline" {...attributes} aria-busy={busy} disabled={busy || attributes.disabled} onClick={async event => {
    attributes.onClick?.(event);
    setBusy(true);
    try {
      await run();
    } catch (failure) {
      notify(errorText(t, failure), { kind: "error" });
    } finally {
      setBusy(false);
    }
  }}>{busy && <LoaderCircle className="motion-safe:animate-[rotate_1.05s_linear_infinite]" />}{children}</Button>;
}

export function ActionSwitch({ label, checked, disabled, run }: {
  label: string; checked: boolean; disabled?: boolean; run: (checked: boolean) => Promise<void>;
}) {
  const t = useText();
  const [busy, setBusy] = useState(false);
  const notify = useNotify();
  return <Switch aria-label={label} aria-busy={busy} disabled={busy || disabled} checked={checked}
    onCheckedChange={async next => {
      setBusy(true);
      try {
        await run(next);
      } catch (failure) {
        notify(errorText(t, failure), { kind: "error" });
      } finally {
        setBusy(false);
      }
    }} />;
}

export function Query({ value, change, label }: {
  value: string; change: (text: string) => void; label: string;
}) {
  return <label className="relative flex min-w-0 flex-[1_1_220px] items-center max-w-[510px]">
    <Search className="pointer-events-none absolute left-3 size-4 text-muted-foreground" />
    <Input className="pl-9" name="search" aria-label={label} placeholder={label} type="search" value={value}
      onChange={event => change(event.target.value)} />
  </label>;
}

export function Checks({ name, title, options, selected, empty }: {
  name: string; title: string; options: { id: string; name: string }[];
  selected?: string[]; empty?: string;
}) {
  const t = useText();
  const choices = new Map(options.map(option => [option.id, option.name]));
  for (const id of selected ?? []) if (!choices.has(id)) choices.set(id, id);
  return <fieldset className="flex max-h-44 flex-wrap items-center gap-x-5 gap-y-1 overflow-y-auto overscroll-contain rounded-lg border px-3 py-2">
    <legend className="px-1 text-sm font-medium">{title}</legend>
    {Array.from(choices).map(([id, label]) => <Label key={id} className="min-h-7.5">
      <Checkbox name={name} value={id} defaultChecked={selected?.includes(id)} />
      {label}
    </Label>)}
    {!choices.size && <small>{empty ?? t("noOptions")}</small>}
  </fieldset>;
}

export function dateTime(timestamp: number | null) {
  return timestamp ? new Date(timestamp).toLocaleString() : "—";
}

export function localDate(timestamp?: number | null, precision: "minute" | "millisecond" = "minute") {
  if (timestamp == null) return "";
  const date = new Date(timestamp);
  return new Date(timestamp - date.getTimezoneOffset() * 60000).toISOString().slice(0, precision === "minute" ? 16 : 23);
}

export function value(form: FormData, key: string) {
  return String(form.get(key) ?? "").trim();
}

export function list(form: FormData, key: string) {
  return value(form, key).split(/[\s,，]+/).filter(Boolean);
}

export function changedProtocols(form: FormData, initial: Device["transports"]) {
  const selected = form.getAll("transports");
  if (protocols.every(protocol => selected.includes(protocol) === initial.includes(protocol))) return;
  return protocols.filter(protocol => selected.includes(protocol));
}

export function number(form: FormData, key: string) {
  return value(form, key) ? Number(form.get(key)) : null;
}

// The engine meters bytes per second. One decimal Mbps is 125,000 bytes per second.
export const bytesPerMbps = 125_000;

export function useBandwidth(initial: Partial<Bandwidth>, readOnly: boolean, group = false) {
  const t = useText();
  const [draft, setDraft] = useState<Partial<Record<keyof Bandwidth, string>>>({});
  function field(key: keyof Bandwidth, label: string) {
    const rate = initial[key];
    return <Label>{label}
      <Input type="number" inputMode="decimal" className="tabular-nums" name={key} readOnly={readOnly}
        min={1024 / bytesPerMbps} max={10_000_000_000 / bytesPerMbps} step={1 / bytesPerMbps}
        placeholder={group ? t("unlimited") : t("inheritGroupLimit")}
        value={draft[key] ?? (rate == null ? "" : rate / bytesPerMbps)}
        onChange={event => setDraft({ ...draft, [key]: event.target.value })} />
    </Label>;
  }
  function limit(key: keyof Bandwidth) {
    const value = draft[key];
    if (value === undefined) return group ? initial[key] : undefined;
    return value === "" ? null : Math.round(Number(value) * bytesPerMbps);
  }
  return {
    fields: <div className={layout.split}>
      {field("rx_bps", t("rxLimit"))}
      {field("tx_bps", t("txLimit"))}
    </div>,
    limits: { rx_bps: limit("rx_bps"), tx_bps: limit("tx_bps") },
    edited: Object.keys(draft).length > 0,
    reset: () => setDraft({}),
  };
}

export function time(form: FormData, key: string, original?: number | null) {
  const input = value(form, key);
  if (!input) return null;
  const timestamp = new Date(input).valueOf();
  // During a DST overlap two distinct instants share the same local time.
  if (original != null && localDate(original, "millisecond") === localDate(timestamp, "millisecond")) return original;
  return timestamp;
}

export function OrderedDevices({ selected, select, title, placeholder, members }: {
  selected: string[]; select: (next: string[]) => void;
  title: string; placeholder: string; members: { id: string; name: string; badge?: string }[];
}) {
  const t = useText();
  return <>
    {selected.length > 0 && <ol>
      {selected.map((hop, i) => {
        const member = members.find(item => item.id === hop);
        return <li key={hop}>
          <div className={layout.row}>
            <span className={layout.grow}>{member?.name ?? hop}</span>
            {member?.badge && <Badge>{member.badge}</Badge>}
            {[-1, 1].map(direction =>
              <Button variant="ghost" size="icon" key={direction} disabled={!selected[i + direction]}
                aria-label={direction > 0 ? t("moveDown") : t("moveUp")} onClick={() => {
                  const order = [...selected];
                  order.splice(i, 1);
                  order.splice(i + direction, 0, hop);
                  select(order);
                }}>
                {direction > 0 ? <ArrowDown /> : <ArrowUp />}
              </Button>)}
            <Button variant="ghost" size="icon" aria-label={t("removeDevice")}
              onClick={() => select(selected.filter(id => id !== hop))}><Trash2 /></Button>
          </div>
        </li>;
      })}
    </ol>}
    <Label>{title}
      <Select name="next_device" value="" required={!selected.length} placeholder={placeholder}
        onValueChange={id => select([...selected, id])} options={members.filter(item => !selected.includes(item.id))} />
    </Label>
  </>;
}
