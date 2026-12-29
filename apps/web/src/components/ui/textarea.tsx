import type { ComponentProps } from "react";
import { cn } from "./cn";
import { fieldClass } from "./input";

export function Textarea({ className, placeholder, ...props }: ComponentProps<"textarea">) {
  return <textarea data-slot="textarea" className={cn(fieldClass, "min-h-20 resize-y overscroll-contain py-2", className)}
    autoComplete="off" spellCheck={false} placeholder={placeholder && placeholder + "…"} {...props} />;
}
