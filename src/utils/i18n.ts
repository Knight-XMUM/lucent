export type Locale = "zh" | "en";

const LOCALE_STORAGE_KEY = "lucent_ui_locale";

export function detectInitialLocale(): Locale {
  if (typeof window !== "undefined") {
    try {
      const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
      if (saved === "zh" || saved === "en") {
        return saved;
      }
    } catch {
      // localStorage unavailable
    }
    const navLang = (window.navigator?.language || "").toLowerCase();
    if (navLang && !navLang.startsWith("zh")) {
      return "en";
    }
  }
  return "zh";
}

export function saveLocale(locale: Locale): void {
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      // Ignore storage errors
    }
  }
}
