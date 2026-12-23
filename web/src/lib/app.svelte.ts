import { api, ApiError, onUnauthorized } from "./api";
import { groupNames } from "./dns";
import { lang, languages, setLanguage, t } from "./i18n.svelte";
import { router } from "./router.svelte";
import type { Changes, Role, Session, State } from "./types";
import { toasts } from "./ui.svelte";

const ranks: Record<string, number> = { viewer: 1, editor: 2, admin: 3 };
const empty: State = { backend: "", zones: [], records: [], aliases: [], forwards: [], acls: [], blocklists: [], templates: [], defaultTtl: 300 };

class App {
  session = $state<Session | null>(null);
  state = $state.raw<State>(empty);
  loaded = $state(false);
  offline = $state(false);
  private timer: ReturnType<typeof setTimeout> | undefined;
  private etag = "";

  names = $derived(groupNames(this.state));
  zoneNames = $derived(this.state.zones.map((z) => z.name));

  constructor() {
    onUnauthorized(() => {
      if (this.session?.user) void this.loadSession();
    });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && this.session?.user) void this.refresh();
    });
  }

  can(role: Role): boolean {
    return (ranks[this.session?.user?.role ?? ""] ?? 0) >= ranks[role];
  }

  async loadSession() {
    const s = await api.get<Session>("/session");
    const before = this.session?.user?.id;
    this.session = s;
    document.title = s.instance;
    if (s.accent) document.documentElement.dataset.accent = s.accent;
    else delete document.documentElement.dataset.accent;
    const browser = navigator.language.slice(0, 2);
    setLanguage(s.user?.language || (s.setupRequired && languages.some((l) => l.value === browser) ? browser : s.language));
    if (s.user && s.user.id !== before) {
      this.loaded = false;
      this.etag = "";
      this.state = empty;
      await this.refresh();
    }
    if (!s.user) {
      clearTimeout(this.timer);
      this.state = empty;
      this.loaded = false;
    }
  }

  private schedule() {
    clearTimeout(this.timer);
    const s = this.state;
    // Open transfers are followed more closely.
    const busy = !!s.sync && (s.sync.pending > 0 || s.sync.busy) || !!s.resolver && (!s.resolver.applied || s.resolver.updating);
    this.timer = setTimeout(() => void this.refresh(), document.hidden ? 60000 : busy ? 1500 : 10000);
  }

  async refresh() {
    try {
      const res = await fetch("/api/v1/state", { headers: this.etag ? { "If-None-Match": this.etag } : {} });
      if (res.status === 401) return void (await this.loadSession());
      if (res.status !== 304) {
        if (!res.ok) throw new Error(String(res.status));
        this.state = (await res.json()) as State;
        this.etag = res.headers.get("ETag") ?? "";
      }
      this.offline = false;
      this.loaded = true;
    } catch {
      this.offline = true;
    }
    if (this.session?.user) this.schedule();
  }

  /** Sends changes and takes over the resulting state. */
  async change(changes: Changes, done = t("common.saved")) {
    this.state = await api.post<State>("/changes", changes);
    this.etag = "";
    this.schedule();
    toasts.add(done);
  }

  /** Like change, but reports an error as a message. */
  async tryChange(changes: Changes, done?: string): Promise<boolean> {
    try {
      await this.change(changes, done);
      return true;
    } catch (e) {
      toasts.error(e);
      return false;
    }
  }

  async setLanguage(code: string) {
    setLanguage(code);
    if (this.session?.user) await api.put("/me/language", { language: code }).catch(toasts.error.bind(toasts));
  }

  get language() {
    return lang.current;
  }

  async logout() {
    try {
      const r = await api.post<{ redirect: string }>("/logout");
      if (r.redirect) location.assign(r.redirect);
      else {
        router.go("/logged-out");
        await this.loadSession();
      }
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
      toasts.error(e);
    }
  }
}

export const app = new App();
