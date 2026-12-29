import type { ComponentProps } from "react";
import * as Root from "@radix-ui/react-switch";
import { cn } from "./cn";

export function Switch({ className, ...props }: ComponentProps<typeof Root.Root>) {
  return <Root.Root type="button" data-slot="switch" className={cn(
    "inline-flex h-5 w-9 shrink-0 items-center rounded-full border-2 border-transparent bg-muted-foreground/45 shadow-xs outline-none motion-safe:transition-colors motion-safe:duration-150 hover:bg-muted-foreground/60 focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card disabled:cursor-not-allowed disabled:opacity-50 data-[state=checked]:bg-primary data-[state=checked]:hover:bg-primary-hover",
    className,
  )} {...props}>
    <Root.Thumb className="pointer-events-none block size-4 rounded-full bg-white shadow-xs motion-safe:transition-transform motion-safe:duration-150 motion-safe:ease-out data-[state=checked]:translate-x-4 data-[state=checked]:bg-primary-foreground" />
  </Root.Root>;
}
