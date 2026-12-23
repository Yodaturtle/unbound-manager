<script lang="ts">
  import { api, bodyOf } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { errorText, number, t } from "../lib/i18n.svelte";
  import type { Stats } from "../lib/types";
  import { confirm, toasts } from "../lib/ui.svelte";
  import ActionBar from "./ActionBar.svelte";
  import CountList from "./CountList.svelte";
  import History from "./History.svelte";
  import Note from "./Note.svelte";

  let stats = $state<Stats | null>(null);
  let error = $state("");
  async function load() { try { stats = await api.get<Stats>("/service/stats"); error = ""; } catch (e) { error = errorText(bodyOf(e)); } }
  $effect(() => { void load(); const timer = setInterval(() => { if (!document.hidden) void load(); }, 30000); return () => clearInterval(timer); });
  async function reset() {
    if (!(await confirm.ask({ title: t("stats.reset_title"), action: t("stats.reset"), danger: true }))) return;
    try { await api.post("/service/stats/reset"); toasts.add(t("stats.reset_done")); } catch (e) { toasts.error(e); }
    await load();
  }
  const own = $derived(app.state.backend === "resolver");
</script>

{#if error}<Note tone="bad">{error}</Note>
{:else if stats && !stats.enabled}<div class="empty">{t("stats.disabled")}{#if app.can("admin")}<a class="btn" href="/resolver/options">{t("option.title")}</a>{/if}</div>
{:else if stats}
  <div class="stack">
    <div class="tiles">
      <div class="tile"><b>{number(stats.total)}</b><span>{t("stats.queries")}</span></div>
      <div class="tile"><b>{number(stats.cached)}</b><span>{t("stats.cached")}</span></div>
      <div class="tile"><b>{number(stats.blocked)}</b><span>{t("stats.blocked")}</span></div>
      {#if own}
        <div class="tile"><b>{number(stats.nxdomain)}</b><span>{t("rcode.NXDOMAIN")}</span></div>
        <div class="tile"><b>{number(stats.servfail)}</b><span>{t("rcode.SERVFAIL")}</span></div>
      {/if}
      <div class="tile"><b>{number(stats.listSize)}</b><span>{t("stats.list_size")}</span></div>
    </div>
    <section class="card">
      <div class="card-head"><h2>{t("stats.history")}</h2>{#if app.can("admin")}<ActionBar end tiny actions={[{ id: "reset", label: t("stats.reset"), run: reset }]} />{/if}</div>
      <History history={stats.history} />
    </section>
    {#if !own}<div class="grid-2"><CountList title={t("stats.top")} items={stats.top} /><CountList title={t("stats.top_blocked")} items={stats.topBlocked} /></div>{/if}
  </div>
{/if}
