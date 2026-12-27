import { useId, useState, type ComponentProps } from "react";
import * as Root from "@radix-ui/react-select";
import { Check, ChevronDown, ChevronUp } from "lucide-react";
import { Badge } from "./badge";
import { cn } from "./cn";

interface SelectProps extends ComponentProps<typeof Root.Root> {
  options: readonly { id: string; name: string; badge?: string }[];
  placeholder?: string;
  clearLabel?: string;
  "aria-label"?: string;
  className?: string;
}

export function Select({
  options, placeholder, clearLabel, "aria-label": label, className,
  value, defaultValue, onValueChange, ...props
}: SelectProps) {
  const [trigger, setTrigger] = useState<HTMLButtonElement | null>(null);
  const clearId = useId();
  const items = clearLabel ? [{ id: clearId, name: clearLabel }, ...options] : options;
  return <Root.Root autoComplete="off" {...props} value={clearLabel && value === "" ? clearId : value}
    defaultValue={defaultValue ?? (placeholder ? "" : items[0]?.id)}
    onValueChange={next => onValueChange?.(next === clearId ? "" : next)}>
    <Root.Trigger type="button" ref={setTrigger} data-slot="select-trigger" aria-label={label} className={cn(
      "flex h-9 w-full min-w-0 items-center justify-between gap-2 rounded-md border bg-card px-3 text-sm font-normal whitespace-nowrap shadow-xs outline-none hover:enabled:not-focus-visible:border-border-hover focus-visible:border-ring focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-55 data-[placeholder]:text-muted-foreground [&>span:first-child]:truncate",
      className,
    )}>
      <Root.Value placeholder={placeholder && placeholder + "…"} />
      <Root.Icon asChild><ChevronDown className="size-4 text-muted-foreground" /></Root.Icon>
    </Root.Trigger>
    <Root.Portal container={trigger?.closest("dialog")}>
      <Root.Content position="popper" sideOffset={5} collisionPadding={8} className="z-50 max-h-[min(20rem,var(--radix-select-content-available-height))] max-w-[calc(100vw-1rem)] min-w-(--radix-select-trigger-width) overflow-hidden rounded-md border bg-card text-sm text-foreground shadow-md">
        <Root.ScrollUpButton className="flex justify-center py-1"><ChevronUp className="size-4" /></Root.ScrollUpButton>
        <Root.Viewport className="overscroll-contain p-1 [scrollbar-width:none]">
          {items.map(item => <Root.Item key={item.id} value={item.id} textValue={item.name}
            className="relative flex min-h-8 cursor-pointer items-center gap-3 rounded-sm py-1.5 pr-8 pl-2 wrap-anywhere outline-none select-none focus-visible:ring-1 focus-visible:ring-ring focus-visible:ring-inset data-[highlighted]:bg-secondary data-[state=checked]:font-medium">
            <Root.ItemText>{item.name}</Root.ItemText>
            {item.badge && <Badge className="ml-auto border-border bg-muted">{item.badge}</Badge>}
            <Root.ItemIndicator className="absolute right-2 text-brand"><Check className="size-4" /></Root.ItemIndicator>
          </Root.Item>)}
        </Root.Viewport>
        <Root.ScrollDownButton className="flex justify-center py-1"><ChevronDown className="size-4" /></Root.ScrollDownButton>
      </Root.Content>
    </Root.Portal>
  </Root.Root>;
}
