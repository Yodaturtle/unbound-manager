import type { Component } from "svelte";
import { ApiError, bodyOf } from "./api";
import { errorText } from "./i18n.svelte";
import type { ErrorBody } from "./types";

export interface Action {
  id: string;
  label: string;
  icon?: Component<{ class?: string }>;
  run: () => unknown;
  disabled?: boolean;
  primary?: boolean;
  danger?: boolean;
  /** Stays visible longer than others when the space is limited. */
  keep?: boolean;
}

interface Toast { id: number; text: string; bad: boolean }

class Toasts {
  list = $state<Toast[]>([]);
  private next = 1;

  add(text: string, bad = false) {
    const id = this.next++;
    this.list = [...this.list.slice(-3), { id, text, bad }];
    setTimeout(() => this.remove(id), bad ? 9000 : 3500);
  }
  remove(id: number) {
    this.list = this.list.filter((x) => x.id !== id);
  }
  error(e: unknown) {
    this.add(errorText(bodyOf(e)), true);
  }
}
export const toasts = new Toasts();

export interface Question { title: string; text?: string; items?: string[]; action: string; danger?: boolean; dismiss?: string }

class Confirm {
  current = $state<(Question & { done: (yes: boolean) => void }) | null>(null);
  ask(q: Question): Promise<boolean> {
    return new Promise((resolve) => {
      this.current = { ...q, done: (yes) => { this.current = null; resolve(yes); } };
    });
  }
}
export const confirm = new Confirm();

export type ThemeMode = "system" | "light" | "dark";

function stored(key: string, fallback: string): string {
  try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; }
}
export function remember(key: string, value: string) {
  try { localStorage.setItem(key, value); } catch { /* storage is blocked */ }
}
export const recall = stored;

class Theme {
  mode = $state(stored("theme", "system") as ThemeMode);
  set(mode: ThemeMode) {
    this.mode = mode;
    remember("theme", mode);
    if (mode === "system") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = mode;
  }
}
export const theme = new Theme();

/** State of a form: errors per field, a general error and the busy flag. */
export class Form {
  busy = $state(false);
  errors = $state<Record<string, string>>({});
  general = $state("");

  constructor(private readonly fields: string[]) {}

  clear() {
    this.errors = {};
    this.general = "";
  }
  show(body: ErrorBody) {
    const text = errorText(body);
    if (body.field && this.fields.includes(body.field)) this.errors = { [body.field]: text };
    else this.general = text;
  }
  fail(field: string, code: string, params: Record<string, unknown> = {}) {
    this.errors = { ...this.errors, [field]: errorText({ code, params }) };
  }
  get failed() {
    return Object.keys(this.errors).length > 0;
  }
  /** Runs an action and shows its error. Returns true on success. */
  async run(fn: () => Promise<unknown>): Promise<boolean> {
    if (this.busy) return false;
    this.busy = true;
    this.clear();
    try {
      await fn();
      return true;
    } catch (e) {
      if (!(e instanceof ApiError)) console.error(e);
      this.show(bodyOf(e));
      return false;
    } finally {
      this.busy = false;
    }
  }
}

export async function copy(text: string, done: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Without HTTPS the clipboard interface is not available.
    const area = document.createElement("textarea");
    area.value = text;
    const host = document.querySelector("dialog[open]") ?? document.body;
    host.append(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  toasts.add(done);
}

export function download(name: string, text: string, type = "text/csv;charset=utf-8") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
