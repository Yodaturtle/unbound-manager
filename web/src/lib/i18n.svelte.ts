import i18next from "i18next";
import de from "../../../locales/de.json";
import en from "../../../locales/en.json";
import type { ErrorBody } from "./types";

export const languages = [
  { value: "en", label: "English" },
  { value: "de", label: "Deutsch" },
];

void i18next.init({
  lng: "en",
  fallbackLng: "en",
  resources: { en: { translation: en }, de: { translation: de } },
  interpolation: { prefix: "{", suffix: "}", escapeValue: false },
  initAsync: false,
});

/** The current language. Components are created again when it changes. */
export const lang = $state({ current: "en" });

export function setLanguage(code: string) {
  if (!languages.some((l) => l.value === code) || code === lang.current) return;
  void i18next.changeLanguage(code);
  lang.current = code;
  document.documentElement.lang = code;
}

export function t(key: string, values: Record<string, unknown> = {}): string {
  return i18next.t(key, values) as string;
}

export function has(key: string): boolean {
  return i18next.exists(key);
}

export function errorText(e: ErrorBody | undefined): string {
  if (!e) return "";
  const key = `errors.${e.code}`;
  return has(key) ? t(key, e.params ?? {}) : t("errors.internal", { id: e.params?.id ?? e.code });
}

/** Text of an error that was stored as "code|message". */
export function storedError(raw: string): string {
  if (!raw) return "";
  const [code, ...message] = raw.split("|");
  return errorText({ code, params: { message: message.join("|") } });
}

const locale = () => (lang.current === "de" ? "de-DE" : "en-GB");

export function number(n: number): string {
  return new Intl.NumberFormat(locale()).format(n);
}

export function dateTime(iso: string): string {
  const d = new Date(iso);
  return iso && !Number.isNaN(d.getTime()) ? new Intl.DateTimeFormat(locale(), { dateStyle: "medium", timeStyle: "medium" }).format(d) : "–";
}

export function date(iso: string): string {
  const d = new Date(iso);
  return iso && !Number.isNaN(d.getTime()) ? new Intl.DateTimeFormat(locale(), { dateStyle: "medium" }).format(d) : "–";
}

export function clock(iso: string): string {
  return new Intl.DateTimeFormat(locale(), { hour: "2-digit", minute: "2-digit" }).format(new Date(iso));
}

export function duration(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return t("duration.days", { days: d, hours: h });
  if (h > 0) return t("duration.hours", { hours: h, minutes: m });
  return t("duration.minutes", { minutes: Math.max(m, 1) });
}
