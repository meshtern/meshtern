import type { ComponentProps } from "react";
import * as Root from "@radix-ui/react-checkbox";
import { Check, Minus } from "lucide-react";
import { cn } from "./cn";

export function Checkbox({ className, ...props }: ComponentProps<typeof Root.Root>) {
  return <Root.Root type="button" data-slot="checkbox" className={cn(
    "inline-grid size-4 shrink-0 place-items-center rounded-[4px] border border-muted-foreground/55 bg-card align-middle text-primary-foreground shadow-xs outline-none motion-safe:transition-[background-color,border-color,transform] motion-safe:duration-150 hover:border-ring focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card active:enabled:scale-90 disabled:cursor-not-allowed disabled:opacity-60 data-[state=checked]:border-primary data-[state=checked]:bg-primary data-[state=checked]:hover:bg-primary-hover data-[state=indeterminate]:border-primary data-[state=indeterminate]:bg-primary",
    className,
  )} {...props}>
    <Root.Indicator className="motion-safe:animate-[check-pop_.14s_cubic-bezier(.22,1,.36,1)]">{props.checked === "indeterminate" ? <Minus className="size-3.5" /> : <Check className="size-3.5 stroke-[3]" />}</Root.Indicator>
  </Root.Root>;
}
