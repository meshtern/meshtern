import { setColorScheme, signal, Storage } from "nsh";

type Theme = "system" | "light" | "dark";
export const english = signal(false);
export const theme = signal<Theme>("system");

export function t(chinese: string, en: string) {
  return english() ? en : chinese;
}

export async function restoreAppearance() {
  const language = await Storage.getItem("language");
  english.set(language === "en");
  const saved = await Storage.getItem("theme");
  if (saved === "light" || saved === "dark") {
    setColorScheme(saved);
    theme.set(saved);
  }
}

export function changeTheme(value: Theme) {
  theme.set(value);
  setColorScheme(value);
  return Storage.setItem("theme", value);
}

export function changeLanguage() {
  english.update(value => !value);
  return Storage.setItem("language", t("zh", "en"));
}
