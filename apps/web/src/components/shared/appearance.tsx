import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Check, Moon, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Segments, useText } from "./ui";

const modes = [
  ["light", "themeLight"], ["dark", "themeDark"], ["system", "themeSystem"],
] as const;

const accents = [
  ["teal", "accentTeal", "bg-(--swatch-teal)"],
  ["blue", "accentBlue", "bg-(--swatch-blue)"],
  ["indigo", "accentIndigo", "bg-(--swatch-indigo)"],
  ["emerald", "accentEmerald", "bg-(--swatch-emerald)"],
  ["amber", "accentAmber", "bg-(--swatch-amber)"],
  ["zinc", "accentZinc", "bg-(--swatch-zinc)"],
] as const;

const systemDark = matchMedia("(prefers-color-scheme: dark)");

export function applyAppearance() {
  const theme = modes.find(([id]) => id === localStorage.theme)?.[0] ?? "light";
  const accent = accents.find(([id]) => id === localStorage.accent)?.[0] ?? "teal";
  const dark = theme === "system" ? systemDark.matches : theme === "dark";
  const root = document.documentElement;
  root.dataset.theme = dark ? "dark" : "light";
  root.dataset.accent = accent;
  document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')!.content =
    getComputedStyle(root).getPropertyValue("--surface-shell").trim();
  return { theme, accent, dark };
}

type Appearance = ReturnType<typeof applyAppearance>;
const Preferences = createContext<Appearance & {
  change: (key: "theme" | "accent", value: string) => void;
}>(null!);

export function AppearanceProvider({ initial, children }: { initial: Appearance; children: ReactNode }) {
  const [preferences, setPreferences] = useState(initial);
  function sync() {
    setPreferences(applyAppearance());
  }
  useEffect(() => {
    if (preferences.theme !== "system") return;
    systemDark.addEventListener("change", sync);
    return () => systemDark.removeEventListener("change", sync);
  }, [preferences.theme]);
  function change(key: "theme" | "accent", value: string) {
    localStorage.setItem(key, value);
    sync();
  }
  return <Preferences.Provider value={{ ...preferences, change }}>{children}</Preferences.Provider>;
}

export function ThemeButton() {
  const t = useText();
  const { dark, change } = useContext(Preferences);
  return <Button variant="ghost" size="icon" aria-label={dark ? t("lightMode") : t("darkMode")}
    onClick={() => change("theme", dark ? "light" : "dark")}>{dark ? <Sun /> : <Moon />}</Button>;
}

export function AppearanceControls() {
  const t = useText();
  const { theme, accent, change } = useContext(Preferences);
  return <Card aria-label={t("appearance")} className="@container mt-4 divide-y px-6 py-0 max-sm:px-4 max-sm:py-0">
    <header className="flex flex-wrap items-center gap-x-3 gap-y-1 py-4">
      <h2 className="m-0">{t("appearance")}</h2>
      <small>{t("appearanceScope")}</small>
    </header>
    <div className="flex flex-wrap items-center justify-between gap-2 py-3">
      <span className="font-medium">{t("themeMode")}</span>
      <Segments label={t("themeMode")} value={theme} change={id => change("theme", id)}
        options={modes.map(([id, label]) => ({ id, label: t(label) }))} />
    </div>
    <div className="flex flex-wrap items-center justify-between gap-2 py-4">
      <span className="font-medium">{t("accentColor")}</span>
      <div role="group" aria-label={t("accentColor")} className="grid w-full grid-cols-3 gap-2 @lg:w-auto @lg:grid-cols-6">
        {accents.map(([id, label, color]) => <Button key={id} variant="outline" aria-pressed={accent === id}
          className="h-auto min-w-0 flex-col gap-1.5 px-1 py-2 text-xs shadow-none aria-pressed:border-primary aria-pressed:bg-brand-soft aria-pressed:text-brand @lg:w-17"
          onClick={() => change("accent", id)}>
          <span className={`grid size-6 place-items-center rounded-full ${color}`}>
            {accent === id && <Check className="text-primary-foreground" strokeWidth={3} />}
          </span>
          {t(label)}
        </Button>)}
      </div>
    </div>
  </Card>;
}
