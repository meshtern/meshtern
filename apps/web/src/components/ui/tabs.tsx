import * as Root from "@radix-ui/react-tabs";
import type { ReactNode } from "react";

export function Tabs({ items, label }: {
  label: string;
  items: { id: string; label: string; content: ReactNode }[];
}) {
  return <Root.Root defaultValue={items[0].id}>
    <Root.List aria-label={label} className="tab-list">
      {items.map(item => <Root.Trigger key={item.id} value={item.id}>{item.label}</Root.Trigger>)}
    </Root.List>
    {items.map(item => <Root.Content key={item.id} value={item.id}>{item.content}</Root.Content>)}
  </Root.Root>;
}
