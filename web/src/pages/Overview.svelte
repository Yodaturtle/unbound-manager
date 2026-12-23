<script lang="ts">
  import Link2 from "@lucide/svelte/icons/link-2";
  import Plus from "@lucide/svelte/icons/plus";
  import SearchCheck from "@lucide/svelte/icons/search-check";
  import Badge from "../components/Badge.svelte";
  import History from "../components/History.svelte";
  import Note from "../components/Note.svelte";
  import Page from "../components/Page.svelte";
  import AliasDialog from "../dialogs/AliasDialog.svelte";
  import NameDialog from "../dialogs/NameDialog.svelte";
  import { api, bodyOf } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { groupAddresses } from "../lib/dns";
  import { date, dateTime, duration, errorText, number, t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import type { Stats } from "../lib/types";
  import type { Action } from "../lib/ui.svelte";

  interface Status { running: boolean; version?: string; uptime?: number }
  let status = $state<Status | null>(null);
  let statusError = $state("");
  let stats = $state<Stats | null>(null);
  let dialog = $state<"" | "name" | "alias">("");
  let s = $derived(app.state);

  async function load() {
    try { status = await api.get<Status>("/service/status"); statusError = ""; } catch (e) { status = null; statusError = errorText(bodyOf(e)); }
    try { stats = await api.get<Stats>("/service/stats"); } catch { stats = null; }
  }
  $effect(() => {
    if (!app.state.backend) return;
    void load();
    const timer = setInterval(() => { if (!document.hidden) void load(); }, 60000);
    return () => clearInterval(timer);
  });

  let ambiguous = $derived(groupAddresses(s).filter((a) => a.reverse > 1).length);
  let incomplete = $derived(s.aliases.filter((a) => !a.complete || !a.target).length);
  let hints = $derived([
    ...(incomplete > 0 ? [{ text: t("overview.incomplete", { number: incomplete }), href: "/aliases" }] : []),
    ...(ambiguous > 0 ? [{ text: t("overview.ambiguous", { number: ambiguous }), href: "/addresses" }] : []),
  ]);
  let actions = $derived<Action[]>([
    ...(s.backend ? [{ id: "lookup", label: t("lookup.title"), icon: SearchCheck, run: () => router.go("/diagnostics") }] : []),
    ...(s.backend && app.can("editor") ? [
      { id: "alias", label: t("alias.create"), icon: Link2, run: () => (dialog = "alias") },
      { id: "record", label: t("record.create"), icon: Plus, primary: true, run: () => (dialog = "name") },
    ] : []),
  ]);
  const share = (part: number, all: number) => (all > 0 ? `${Math.round((part / all) * 100)} %` : "0 %");
</script>

<Page title={t("nav.overview")} {actions}>
  {#each app.session?.notices ?? [] as n (n.key + n.date + n.name)}<Note tone="warn">{t(`notice.${n.key}`, { date: date(n.date), name: n.name })}</Note>{/each}
  {#if !s.backend && app.loaded}
    <div class="empty">{t("overview.no_backend")}{#if app.can("admin")}<a class="btn primary" href="/settings/connection">{t("overview.connect")}</a>{/if}</div>
  {:else if s.backend}
    <div class="tiles">
      <a class="tile" href="/zones"><b>{number(s.zones.length)}</b><span>{t("terms.zones")}</span></a>
      <a class="tile" href="/records"><b>{number(s.records.length)}</b><span>{t("terms.records")}</span></a>
      <a class="tile" href="/aliases"><b>{number(s.aliases.length)}</b><span>{t("terms.aliases")}</span></a>
      <a class="tile" href="/addresses"><b>{number(new Set(s.records.filter((r) => r.type === "A" || r.type === "AAAA").map((r) => r.value)).size)}</b><span>{t("terms.addresses")}</span></a>
    </div>
    <div class="grid-2">
      <section class="card">
        <div class="card-head"><h2>{t("overview.service")}</h2>
          {#if statusError}<Badge tone="bad" label={t("status.unreachable")} />{:else if status}<Badge tone={status.running ? "ok" : "bad"} label={t(status.running ? "status.running" : "status.stopped")} />{/if}
        </div>
        <dl class="facts">
          <dt>{t("connection.backend")}</dt><dd>{t(`backend.${s.backend}`)}</dd>
          {#if s.mode}<dt>{t("mode.title")}</dt><dd>{t(`mode.${s.mode}`)}</dd>{/if}
          {#if status?.version}<dt>{t("common.version")}</dt><dd>{status.version}</dd>{/if}
          {#if status?.uptime}<dt>{t("overview.uptime")}</dt><dd>{duration(status.uptime)}</dd>{/if}
          {#if s.sync}
            <dt>{t("sync.title")}</dt><dd>{s.sync.pending > 0 ? t("sync.pending_count", { number: s.sync.pending }) : t("sync.done")}</dd>
            <dt>{t("sync.last")}</dt><dd>{dateTime(s.sync.lastRefresh)}</dd>
          {/if}
          {#if s.resolver}<dt>{t("terms.configuration")}</dt><dd>{t(s.resolver.applied ? "resolver.applied" : "resolver.pending")}</dd>{/if}
          {#if statusError}<dt>{t("common.error")}</dt><dd>{statusError}</dd>{/if}
        </dl>
      </section>
      <section class="card">
        <h2>{t("overview.last_day")}</h2>
        {#if stats?.enabled}
          <dl class="facts">
            <dt>{t("stats.queries")}</dt><dd>{number(stats.total)}</dd>
            <dt>{t("stats.cached")}</dt><dd>{number(stats.cached)} ({share(stats.cached, stats.total)})</dd>
            <dt>{t("stats.blocked")}</dt><dd>{number(stats.blocked)} ({share(stats.blocked, stats.total)})</dd>
            <dt>{t("stats.list_size")}</dt><dd>{number(stats.listSize)}</dd>
          </dl>
        {:else}<p class="muted small">{t(stats ? "stats.disabled" : "stats.none")}</p>{/if}
      </section>
    </div>
    {#if hints.length > 0}<div class="stack">{#each hints as h (h.href)}<Note tone="warn">{h.text}<a class="btn tiny" href={h.href}>{t("common.show")}</a></Note>{/each}</div>{/if}
    {#if stats?.enabled && stats.history.length > 0}<section class="card"><h2>{t("stats.history")}</h2><History history={stats.history} /></section>{/if}
  {/if}
</Page>
{#if dialog === "name"}<NameDialog onclose={() => (dialog = "")} />{/if}
{#if dialog === "alias"}<AliasDialog onclose={() => (dialog = "")} />{/if}
