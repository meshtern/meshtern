import type { ComponentProps } from "react";
import { cn } from "./cn";

export const fieldClass = "w-full min-w-0 rounded-md border bg-card px-3 text-sm font-normal text-foreground shadow-xs outline-none transition-[color,border-color,box-shadow] placeholder:text-muted-foreground hover:enabled:border-muted-foreground/50 focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/25 disabled:cursor-not-allowed disabled:opacity-55 read-only:bg-muted aria-invalid:border-destructive";

export function Input({ className, ...props }: ComponentProps<"input">) {
  return <input data-slot="input" className={cn(fieldClass, "h-9", className)} {...props} />;
}
