import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { CircleAlert, CircleCheck, Info, X } from "lucide-react";
import { useText } from "@/i18n";
import { Button } from "./button";

interface Options {
  kind?: "success" | "info" | "error";
  action?: { label: string; run: () => void };
}
type Notify = (message: string, options?: Options) => void;
interface Notice extends Options { id: number; message: string }

const Notifications = createContext<Notify>(null!);
export const useNotify = () => useContext(Notifications);

function Toast({ notice, dismiss }: { notice: Notice; dismiss: (id: number) => void }) {
  const t = useText();
  const { id, message, action, kind } = notice;
  const [hovered, hover] = useState(false);
  const [focused, focus] = useState(false);
  const [leaving, leave] = useState(false);
  const remaining = useRef(kind === "error" ? 6000 : 4500);
  const close = useCallback(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return dismiss(id);
    leave(true);
    window.setTimeout(() => dismiss(id), 140);
  }, [dismiss, id]);
  useEffect(() => {
    if (hovered || focused || leaving) return;
    const start = performance.now();
    const timer = window.setTimeout(close, remaining.current);
    return () => {
      clearTimeout(timer);
      remaining.current -= performance.now() - start;
    };
  }, [hovered, focused, leaving, close]);
  const Icon = kind === "error" ? CircleAlert : kind === "info" ? Info : CircleCheck;
  return <div className={
    "pointer-events-auto flex items-center gap-2 rounded-lg border bg-card py-2 pr-2 pl-3 text-sm text-foreground shadow-md motion-safe:transition-[border-color,box-shadow] motion-safe:duration-150 hover:border-border-hover hover:shadow-lg " +
    (leaving
      ? "motion-safe:animate-[toast-out_.14s_ease-in_forwards]"
      : "motion-safe:animate-[toast-in_.18s_cubic-bezier(.22,1,.36,1)]")
  }
    onMouseEnter={() => hover(true)} onMouseLeave={() => hover(false)}
    onFocus={() => focus(true)} onBlur={() => focus(false)}>
    <Icon className={kind === "error" ? "text-danger" : kind === "info" ? "text-secondary-foreground" : "text-ok"} />
    <span className="min-w-0 flex-1 wrap-anywhere" role={kind === "error" ? "alert" : "status"}>{message}</span>
    {action && <Button variant="outline" size="sm" onClick={() => { dismiss(id); action.run(); }}>{action.label}</Button>}
    <Button size="icon" variant="ghost" className="size-7" aria-label={t("dismissToast")} onClick={close}><X /></Button>
  </div>;
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [notices, setNotices] = useState<Notice[]>([]);
  const [host] = useState(() => document.createElement("div"));
  const sequence = useRef(0);
  const notify = useCallback<Notify>((message, options) => {
    const notice = { ...options, message, id: ++sequence.current };
    setNotices(items => [
      ...items.filter(item => item.action || item.message !== message).slice(-2), notice,
    ]);
  }, []);
  const dismiss = useCallback((id: number) => setNotices(items => items.filter(item => item.id !== id)), []);
  useLayoutEffect(() => {
    // Native modal dialogs make everything outside the top dialog inert.
    function attach() {
      const active = Array.from(document.querySelectorAll("dialog[open]")).at(-1) ?? document.body;
      if (host.parentNode !== active) active.append(host);
    }
    attach();
    const observer = new MutationObserver(attach);
    observer.observe(document.body, { childList: true });
    return () => { observer.disconnect(); host.remove(); };
  }, [host]);
  return <Notifications.Provider value={notify}>
    {children}
    {createPortal(<div aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-50 grid w-[min(22rem,calc(100vw-2rem))] gap-2 tabular-nums motion-safe:transition-[right] motion-safe:duration-150 min-[820px]:in-[[data-slot=sheet]]:right-[436px]">
      {notices.map(notice => <Toast key={notice.id} notice={notice} dismiss={dismiss} />)}
    </div>, host)}
  </Notifications.Provider>;
}
