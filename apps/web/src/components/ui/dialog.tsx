import { useId, useLayoutEffect, useRef, type ReactNode } from "react";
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

export function Dialog({ title, close, children, wide, className }: DialogProps & { className?: string }) {
  const t = useText();
  const ref = useRef<HTMLDialogElement>(null);
  const heading = useId();
  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    if (matchMedia("(pointer: fine)").matches) dialog.querySelector<HTMLInputElement>("[cmdk-input]")?.focus();
    return () => dialog.close();
  }, []);
  return createPortal(
    <dialog ref={ref} aria-labelledby={heading} className={cn(
      "fixed inset-0 m-auto max-h-[92dvh] w-[min(510px,96vw)] max-w-full overflow-y-auto overscroll-contain scroll-pt-20 rounded-xl border bg-card p-0 text-foreground shadow-lg backdrop:bg-overlay",
      wide && "w-[min(740px,96vw)]", className,
    )} onCancel={event => {
      event.preventDefault();
      event.stopPropagation();
      close();
    }}>
      <header className="sticky top-0 z-10 flex items-center justify-between gap-4 border-b bg-card py-3 pr-3 pl-5 shadow-xs">
        <h2 id={heading} title={title} className="m-0 min-w-0 truncate text-base font-semibold tracking-tight">{title}</h2>
        <Button variant="ghost" size="icon" className="size-8" aria-label={t("close")} onClick={close}><X /></Button>
      </header>
      <div className="modal-body grid grid-cols-1 gap-5 p-5 max-sm:p-4">{children}</div>
    </dialog>,
    document.body,
  );
}
