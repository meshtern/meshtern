import { setColorScheme, signal, Storage } from "nsh";

import { english } from "../i18n";
export { english, t } from "../i18n";

type Theme = "system" | "light" | "dark";
export const theme = signal<Theme>("system");

export function readPreference(key: string) {
  return Storage.getItem(key).catch(() => null);
}

export function savePreference(key: string, value: string) {
  return Storage.setItem(key, value).catch(() => console.warn("Could not save desktop preference"));
}

export async function restoreAppearance() {
  const language = await readPreference("language");
  english.set(language === "en");
  const saved = await readPreference("theme");
  if (saved === "light" || saved === "dark") {
    setColorScheme(saved);
    theme.set(saved);
  }
}

export function changeTheme(value: Theme) {
  theme.set(value);
  setColorScheme(value);
  return savePreference("theme", value);
}

export function changeLanguage() {
  english.update(value => !value);
  return savePreference("language", english() ? "en" : "zh");
}
