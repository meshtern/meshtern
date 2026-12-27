import type { ComponentProps } from "react";
import { cn } from "./cn";

export function Card({ className, ...props }: ComponentProps<"section">) {
  return <section data-slot="card" className={cn(
    "card min-w-0 rounded-lg border bg-card p-5 text-foreground shadow-xs max-sm:p-4", className,
  )} {...props} />;
}
