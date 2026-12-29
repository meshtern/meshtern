import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Button, type ButtonProps } from "./button";
import { cn } from "./cn";

export function DropdownMenu({ label, trigger, children, ...props }: ButtonProps & {
  label: string; trigger: ReactNode;
}) {
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const [initial, open] = useState<number>();
  const [above, flip] = useState(false);
  function dismiss() {
    open(undefined);
    button.current?.focus();
  }
  useLayoutEffect(() => {
    if (initial === undefined) return;
    const bounds = button.current!.getBoundingClientRect();
    const list = menu.current!;
    flip(bounds.bottom + list.offsetHeight + 8 > innerHeight && bounds.top > innerHeight - bounds.bottom);
    Array.from(list.querySelectorAll<HTMLButtonElement>("button:enabled")).at(initial)?.focus({ preventScroll: true });
  }, [initial]);
  useEffect(() => {
    if (initial === undefined) return;
    function outside(event: PointerEvent) {
      if (!button.current?.parentElement?.contains(event.target as Node)) open(undefined);
    }
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [initial]);
  return <div className="relative shrink-0" onBlur={event => {
    if (!event.currentTarget.contains(event.relatedTarget)) open(undefined);
  }}>
    <Button ref={button} variant="ghost" {...props} aria-label={label} aria-haspopup="menu"
      aria-expanded={initial !== undefined} aria-controls={initial !== undefined ? id : undefined}
      onClick={() => open(initial === undefined ? 0 : undefined)}
      onKeyDown={event => {
        if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
        event.preventDefault();
        open(event.key === "ArrowDown" ? 0 : -1);
      }}>{trigger}</Button>
    {initial !== undefined && <div ref={menu} role="menu" id={id} aria-label={label}
      className={cn("absolute right-0 z-20 grid max-h-[45dvh] w-max min-w-44 max-w-[90vw] gap-1 overflow-y-auto rounded-lg border bg-card p-1 shadow-md [&_button]:justify-start",
        above
          ? "bottom-full mb-1 origin-bottom-right motion-safe:animate-[pop-in-up_.14s_cubic-bezier(.22,1,.36,1)]"
          : "top-full mt-1 origin-top-right motion-safe:animate-[pop-in_.14s_cubic-bezier(.22,1,.36,1)]")}
      onClick={event => { if ((event.target as Element).closest("button")) dismiss(); }}
      onKeyDown={event => {
        if (event.key === "Escape") return dismiss();
        const items = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>("button:enabled"));
        const index = items.findIndex(item => item === document.activeElement);
        const next = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: items.length - 1 }[event.key];
        if (next === undefined) return;
        event.preventDefault();
        items[(next + items.length) % items.length].focus();
      }}>{children}</div>}
  </div>;
}
