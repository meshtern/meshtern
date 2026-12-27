import type { ComponentProps } from "react";
import { cn } from "./cn";

export function Button({ className, ...props }: ComponentProps<"button">) {
  return <button type="button" className={cn("button", className)} {...props} />;
}
