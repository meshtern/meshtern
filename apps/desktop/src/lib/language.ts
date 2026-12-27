import { setColorScheme, signal, Storage } from "nsh";

import { english } from "../i18n";
export { english, t } from "../i18n";

type Theme = "system" | "light" | "dark";
export const theme = signal<Theme>("system");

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
  return Storage.setItem("language", english() ? "en" : "zh");
}
