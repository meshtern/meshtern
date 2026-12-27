import {
  createContext, useContext, useState,
  type FormEvent, type ReactNode, type ButtonHTMLAttributes,
} from "react";
import { ArrowDown, ArrowUp, LoaderCircle, Search, Trash2 } from "lucide-react";
import { type Change, type Inventory, type Request, type Progress } from "@/lib/api";

import { useText, errorText } from "@/i18n";
import { Dialog as Modal } from "@/components/ui/dialog";
import { Alert } from "@/components/ui/alert";
import { Input } from "@/components/ui/input";
export { Modal, Alert, useText, errorText };
export { Language, type Text } from "@/i18n";
export { Empty } from "@/components/ui/empty";

export type Page = "devices" | "dashboard" | "satellites" | "rbac" | "networks" | "resources" | "policies" | "admission" | "audit" | "settings";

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
  show: (page: Page) => void;
  preview: (changes: Change[], title: string, inspect?: boolean) => Promise<void>;
  track: (result: Progress) => void;
}

export const Workspace = createContext<Board>(null!);
export const useBoard = () => useContext(Workspace);

export function Brand() {
  return <span className="brand"><img alt="" src="/tern.svg" width="44" height="44" />MeshTern</span>;
}

export function ActionForm({ run, children, label, cancel, danger = false, disabled = false }: {
  run: (values: FormData) => Promise<void>; children?: ReactNode; label: string;
  cancel?: () => void; danger?: boolean; disabled?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const t = useText();
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await run(new FormData(event.currentTarget));
    } catch (failure) {
      setError(errorText(t, failure));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} aria-busy={busy}>
      <fieldset disabled={busy} className="fields">{children}</fieldset>
      <Alert message={error} />
      <div className="form-foot">
        {cancel && <button type="button" onClick={cancel}>{t("cancel")}</button>}
        <button type="submit" className={danger ? "danger" : "primary"} disabled={busy || disabled}>
          {busy && <LoaderCircle className="spin" />}{label}
        </button>
      </div>
    </form>
  );
}

export function Action({ run, children, ...attributes }: ButtonHTMLAttributes<HTMLButtonElement> & {
  run: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const t = useText();
  return <>
    <button type="button" {...attributes} disabled={busy || attributes.disabled} onClick={async () => {
      setError("");
      setBusy(true);
      try {
        await run();
      } catch (failure) {
        setError(errorText(t, failure));
      } finally {
        setBusy(false);
      }
    }}>{busy && <LoaderCircle className="spin" />}{children}</button>
    {error && <Modal title={t("actionFailed")} close={() => setError("")}>
      <Alert message={error} />
    </Modal>}
  </>;
}

export function Query({ value, change, label }: {
  value: string; change: (text: string) => void; label: string;
}) {
  return <label className="search">
    <Search />
    <Input aria-label={label} placeholder={label} type="search" value={value}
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
  return <fieldset className="choices">
    <legend>{title}</legend>
    {Array.from(choices).map(([id, label]) => <label key={id}>
      <input type="checkbox" name={name} value={id} defaultChecked={selected?.includes(id)} />
      {label}
    </label>)}
    {!choices.size && <small>{empty ?? t("noOptions")}</small>}
  </fieldset>;
}

export function dateTime(timestamp: number | null) {
  return timestamp ? new Date(timestamp).toLocaleString() : "—";
}

export function localDate(timestamp?: number | null) {
  if (!timestamp) return "";
  const date = new Date(timestamp);
  return new Date(timestamp - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

export function value(form: FormData, key: string) {
  return String(form.get(key) ?? "").trim();
}

export function list(form: FormData, key: string) {
  return value(form, key).split(/[\s,，]+/).filter(Boolean);
}

export function number(form: FormData, key: string) {
  return value(form, key) ? Number(form.get(key)) : null;
}

export function time(form: FormData, key: string) {
  return value(form, key) ? new Date(value(form, key)).valueOf() : null;
}

export function OrderedDevices({ selected, select, title, placeholder, members }: {
  selected: string[]; select: (next: string[]) => void;
  title: string; placeholder: string; members: { id: string; name: string }[];
}) {
  const t = useText();
  return <>
    <ol>
      {selected.map((hop, i) => <li key={hop}>
        <div className="row">
          <span className="grow">{members.find(item => item.id === hop)?.name ?? hop}</span>
          {[-1, 1].map(direction =>
            <button type="button" className="icon" key={direction} disabled={!selected[i + direction]}
              aria-label={direction > 0 ? t("moveDown") : t("moveUp")} onClick={() => {
                const order = [...selected];
                order.splice(i, 1);
                order.splice(i + direction, 0, hop);
                select(order);
              }}>
              {direction > 0 ? <ArrowDown /> : <ArrowUp />}
            </button>)}
          <button type="button" className="icon" aria-label={t("removeDevice")}
            onClick={() => select(selected.filter(id => id !== hop))}><Trash2 /></button>
        </div>
      </li>)}
    </ol>
    <label>{title}
      <select value="" required={!selected.length} onChange={event => select([...selected, event.target.value])}>
        <option value="" disabled>{placeholder}</option>
        {members.filter(item => !selected.includes(item.id)).map(item =>
          <option key={item.id} value={item.id}>{item.name}</option>)}
      </select>
    </label>
  </>;
}
