import { Command as Root } from "cmdk";
import type { LucideIcon } from "lucide-react";
import { Dialog } from "./dialog";
import { useText } from "../../i18n";

export function Command({ close, items }: {
  close: () => void;
  items: { label: string; icon: LucideIcon; run: () => void }[];
}) {
  const t = useText();
  return <Dialog title={t("quickSearch")} close={close}>
    <Root label={t("quickSearch")}>
      <Root.Input autoFocus aria-label={t("quickSearch")} placeholder={t("searchPages")} />
      <Root.List className="max-h-80 overflow-y-auto mt-3">
        <Root.Empty>{t("noMatches")}</Root.Empty>
        {items.map(({ label, icon: Icon, run }) => <Root.Item key={label} value={label} onSelect={run}>
          <Icon />{label}
        </Root.Item>)}
      </Root.List>
    </Root>
  </Dialog>;
}
