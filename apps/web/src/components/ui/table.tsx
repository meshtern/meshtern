import type { ComponentProps } from "react";
import { cn } from "./cn";

export function Table({ className, ...props }: ComponentProps<"table">) {
  return <div data-slot="table-container" className="relative min-w-0 overflow-x-auto overscroll-x-contain rounded-lg border bg-card shadow-xs">
    <table data-slot="table" className={cn(
      "w-full text-left text-sm tabular-nums [&_thead]:bg-muted/70 [&_thead]:text-[13px] [&_thead]:whitespace-nowrap [&_thead]:text-secondary-foreground [&_th]:h-10 [&_th]:px-4 [&_th]:font-medium [&_td]:px-4 [&_td]:py-3 [&_td]:align-middle [&_td_code]:whitespace-nowrap [&_tbody_tr]:border-t [&_tbody_tr]:motion-safe:transition-colors [&_tbody_tr]:motion-safe:duration-150 [&_tr[aria-selected]]:focus-within:bg-muted [&_tbody_tr]:hover:bg-muted/55 [&_tr[aria-selected]]:cursor-pointer [&_tr[aria-selected=true]]:bg-brand-soft",
      className,
    )} {...props} />
  </div>;
}
