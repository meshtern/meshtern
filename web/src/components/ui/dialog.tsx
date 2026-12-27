import { useId, useLayoutEffect, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { useText } from "../../i18n";
import { cn } from "./cn";

export interface DialogProps {
  title: string;
  close: () => void;
  children: ReactNode;
  wide?: boolean;
}

export function Dialog({ title, close, children, wide, sheet }: DialogProps & { sheet?: boolean }) {
  const t = useText();
  const ref = useRef<HTMLDialogElement>(null);
  const heading = useId();
  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    dialog.querySelector<HTMLInputElement>("[cmdk-input]")?.focus();
    return () => dialog.close();
  }, []);
  return createPortal(
    <dialog ref={ref} aria-labelledby={heading} className={cn("dialog", { wide, sheet })}
      onCancel={event => { event.preventDefault(); close(); }}>
      <header className="modal-heading">
        <h2 id={heading}>{title}</h2>
        <button type="button" className="icon" aria-label={t("close")} onClick={close}><X /></button>
      </header>
      <div className="modal-body">{children}</div>
    </dialog>,
    document.body,
  );
}
