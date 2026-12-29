import { useEffect, useRef } from "react";
import { CircleAlert } from "lucide-react";

export function Alert({ message, focusOnError }: { message: string; focusOnError?: boolean }) {
  const alert = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (message && focusOnError) alert.current!.focus();
  }, [message, focusOnError]);
  return message ? <div ref={alert} role="alert" aria-live="polite" tabIndex={-1} className="my-3 flex items-center gap-2.5 rounded-md bg-muted p-3 wrap-anywhere text-danger-text"><CircleAlert />{message}</div> : null;
}
