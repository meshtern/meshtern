import type { ReactNode } from "react";
import { Inbox } from "lucide-react";

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty"><Inbox /><p>{title}</p>{children}</div>;
}
