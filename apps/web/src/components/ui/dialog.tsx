import { useId, useLayoutEffect, useRef, type MouseEvent, type ReactNode, type SyntheticEvent } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { useText } from "@/i18n";
import { Button } from "./button";
import { cn } from "./cn";

export interface DialogProps {
  title: string;
  close: () => void;
  children: ReactNode;
  wide?: boolean;
}

function onBackdrop(event: MouseEvent<HTMLDialogElement>) {
  if (event.target !== event.currentTarget) return false;
  const bounds = event.currentTarget.getBoundingClientRect();
  return event.clientX < bounds.left || event.clientX >= bounds.right ||
    event.clientY < bounds.top || event.clientY >= bounds.bottom;
}

export function Dialog({ title, close, children, wide, className, slot = "dialog" }: DialogProps & {
  className?: string; slot?: "dialog" | "sheet";
}) {
  const t = useText();
  const ref = useRef<HTMLDialogElement>(null);
  const pressedOutside = useRef(false);
  const dirty = useRef(false);
  const heading = useId();
  function edited(event: SyntheticEvent<HTMLDialogElement>) {
    const field = event.target;
    if (!(field instanceof Element) || field.closest("dialog") !== event.currentTarget) return;
    if (field.matches(":disabled, [readonly], [type=search], [cmdk-input]")) return;
    if (field.matches("input, textarea, select")) dirty.current = true;
  }
  function click(event: MouseEvent<HTMLDialogElement>) {
    const dismiss = pressedOutside.current && onBackdrop(event);
    pressedOutside.current = false;
    if (event.target instanceof Element && event.target.closest("[data-edit]")?.closest("dialog") === event.currentTarget) {
      dirty.current = true;
    }
    if (dismiss && (!dirty.current || window.confirm(t("discardUnsavedChanges")))) close();
  }
  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    if (matchMedia("(pointer: fine)").matches) dialog.querySelector<HTMLInputElement>("[cmdk-input]")?.focus();
    return () => dialog.close();
  }, []);
  return createPortal(
    <dialog data-slot={slot} ref={ref} aria-labelledby={heading} className={cn(
      "fixed inset-0 m-auto max-h-[92dvh] w-[min(510px,96vw)] max-w-full overflow-y-auto overscroll-contain scroll-pt-20 rounded-xl border bg-card p-0 text-foreground shadow-lg backdrop:bg-overlay",
      wide && "w-[min(740px,96vw)]", className,
    )}
    onInputCapture={edited} onChangeCapture={edited}
    onSubmitCapture={event => {
      if (event.target.closest("dialog") === event.currentTarget) dirty.current = false;
    }}
    onMouseDown={event => { pressedOutside.current = onBackdrop(event); }}
    onClickCapture={click}
    onCancel={event => {
      event.preventDefault();
      event.stopPropagation();
      close();
    }}>
      <header className="sticky top-0 z-10 flex items-center justify-between gap-4 border-b bg-card py-3 pr-3 pl-5 shadow-xs">
        <h2 id={heading} title={title} className="m-0 min-w-0 truncate text-base font-semibold tracking-tight">{title}</h2>
        <Button variant="ghost" size="icon" className="size-8" aria-label={t("close")} onClick={close}><X /></Button>
      </header>
      <div data-slot="modal-body" className="grid grid-cols-1 gap-5 p-5 max-sm:p-4
        [&>[data-slot=form-foot]]:border-t [&>[data-slot=form-foot]]:pt-4
        [&>form>[data-slot=form-foot]]:border-t [&>form>[data-slot=form-foot]]:pt-4">{children}</div>
    </dialog>,
    document.body,
  );
}
