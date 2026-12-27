import type { ComponentProps } from "react";
import { cn } from "./cn";

export function Label({ className, ...props }: ComponentProps<"label">) {
  return <label data-slot="label" className={cn(
    "flex min-w-0 flex-col gap-2 text-sm font-medium wrap-anywhere has-[[role=checkbox]]:cursor-pointer has-[[role=checkbox]]:flex-row has-[[role=checkbox]]:items-center has-[[role=checkbox]]:font-normal",
    className,
  )} {...props} />;
}
