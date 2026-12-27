import { Command as Root } from "cmdk";
import { Search, type LucideIcon } from "lucide-react";
import { Dialog } from "./dialog";
import { useText } from "@/i18n";

export function Command({ close, items }: {
  close: () => void;
  items: { label: string; icon: LucideIcon; run: () => void }[];
}) {
  const t = useText();
  return <Dialog title={t("quickSearch")} close={close}>
    <Root label={t("quickSearch")} className="-m-4 text-sm">
      <div className="flex items-center gap-2 rounded-md border px-3 text-muted-foreground focus-within:border-ring focus-within:ring-1 focus-within:ring-ring">
        <Search />
        <Root.Input name="command" autoComplete="off" spellCheck={false} aria-label={t("quickSearch")} placeholder={t("searchPages") + "…"}
          className="h-11 w-full min-w-0 bg-transparent text-foreground outline-none placeholder:text-muted-foreground" />
      </div>
      <Root.List className="mt-1 max-h-80 overflow-y-auto overscroll-contain p-1">
        <Root.Empty className="py-8 text-center text-muted-foreground">{t("noMatches")}</Root.Empty>
        {items.map(({ label, icon: Icon, run }) => <Root.Item key={label} value={label} onSelect={run}
          className="flex cursor-pointer items-center gap-3 rounded-md px-3 py-2.5 data-[selected=true]:bg-secondary">
          <Icon className="text-muted-foreground" />{label}
        </Root.Item>)}
      </Root.List>
    </Root>
  </Dialog>;
}
