import type { ReactNode } from "react";
import { Inbox } from "lucide-react";

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="flex min-h-[150px] flex-col items-center justify-center gap-2.5 p-4.5 text-center text-secondary-foreground">
    <Inbox className="size-[25px] text-muted-foreground" /><p>{title}</p>{children}
  </div>;
}
