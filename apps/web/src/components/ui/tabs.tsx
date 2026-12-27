import * as Root from "@radix-ui/react-tabs";
import type { ReactNode } from "react";

export function Tabs({ items, label }: {
  label: string;
  items: { id: string; label: string; content: ReactNode }[];
}) {
  return <Root.Root defaultValue={items[0].id} className="min-w-0">
    <Root.List aria-label={label} className="mb-5 flex max-w-full gap-5 overflow-x-auto border-b max-sm:gap-3">
      {items.map(item => <Root.Trigger key={item.id} value={item.id}
        className="inline-flex min-h-10 shrink-0 items-center border-b-2 border-transparent px-1 text-sm font-medium text-muted-foreground outline-none transition-colors hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:ring-inset data-[state=active]:border-primary data-[state=active]:text-foreground">
        {item.label}
      </Root.Trigger>)}
    </Root.List>
    {items.map(item => <Root.Content key={item.id} value={item.id}
      className="min-w-0 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/25">{item.content}</Root.Content>)}
  </Root.Root>;
}
