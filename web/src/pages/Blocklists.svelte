<script lang="ts">
  import CalendarClock from "@lucide/svelte/icons/calendar-clock";
  import Plus from "@lucide/svelte/icons/plus";
  import RefreshCw from "@lucide/svelte/icons/refresh-cw";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Badge from "../components/Badge.svelte";
  import Page from "../components/Page.svelte";
  import SyncBadge from "../components/SyncBadge.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import BlocklistDialog from "../dialogs/BlocklistDialog.svelte";
  import ScheduleDialog from "../dialogs/ScheduleDialog.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { dateTime, errorText, number, t } from "../lib/i18n.svelte";
  import type { Blocklist } from "../lib/types";
  import { confirm, toasts, type Action } from "../lib/ui.svelte";
  import type { ListSettings } from "../dialogs/blocklists";

  let selected = $state<string[]>([]);
  let editing = $state("");
  let dialog = $state<"" | "create" | "schedule">("");
  let settings = $state<ListSettings>({ schedule: "", providers: [], sources: [], targets: "" });
  let rows = $derived(app.state.blocklists);
  let list = $derived(rows.find((b) => b.id === editing));
  async function load() { try { settings = await api.get<ListSettings>("/blocklists/settings"); } catch (e) { toasts.error(e); } }
  $effect(() => { void app.state.resolver?.updating; void app.state.blocklists; void load(); });

  const sourcesOf = (b: Blocklist) => settings.sources.filter((s) => b.urls.includes(s.url));
  const failed = (b: Blocklist) => sourcesOf(b).find((s) => s.error);
  let columns = $derived<Column<Blocklist>[]>([
    { id: "name", label: t("common.name"), value: (b) => b.name, name: true, width: "26%" },
    { id: "lists", label: t("blocklist.sources"), value: (b) => [...b.providers.map((p) => settings.providers.find((x) => x.id === p)?.name ?? p), ...b.urls].join(", ") },
    { id: "domains", label: t("blocklist.own"), value: (b) => b.block.length + b.wildcards.length, width: "120px", hide: "s" },
    { id: "allow", label: t("blocklist.allow"), value: (b) => b.allow.length, width: "110px", hide: "m" },
    ...(app.state.backend === "resolver" ? [
      { id: "entries", label: t("blocklist.entries"), value: (b: Blocklist) => sourcesOf(b).reduce((n, s) => n + s.entries, 0), width: "110px", hide: "s" as const },
      { id: "updated", label: t("blocklist.updated"), value: (b: Blocklist) => { const at = sourcesOf(b).map((s) => s.fetchedAt).sort()[0]; return at ? dateTime(at) : "–"; }, width: "190px", hide: "m" as const },
    ] : []),
    { id: "state", label: t("common.state"), value: (b) => String(b.enabled), width: "150px", hide: "s" },
  ]);
  async function remove() {
    const chosen = rows.filter((b) => selected.includes(b.id));
    if (await confirm.ask({ title: t("blocklist.delete_many", { number: chosen.length }), items: chosen.map((b) => b.name), action: t("common.delete"), danger: true })) if (await app.tryChange({ blocklists: { delete: selected } }, t("common.deleted"))) selected = [];
  }
  let updating = $derived(!!app.state.resolver?.updating);
  let actions = $derived<Action[]>([
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove },
    { id: "schedule", label: t("blocklist.schedule"), icon: CalendarClock, run: () => (dialog = "schedule") },
    { id: "update", label: t(updating ? "blocklist.updating" : "blocklist.update"), icon: RefreshCw, disabled: rows.length === 0 || updating, run: async () => { try { await api.post("/blocklists/update"); toasts.add(t("blocklist.update_started")); } catch (e) { toasts.error(e); } await app.refresh(); } },
    { id: "create", label: t("blocklist.create"), icon: Plus, primary: true, run: () => (dialog = "create") },
  ]);
</script>

{#snippet cell(b: Blocklist, c: Column<Blocklist>)}
  {#if c.id === "state"}
    {const f = $derived(b.enabled ? failed(b) : undefined)}
    {#if f}<Badge tone="bad" label={t("blocklist.failed")} title={`${f.url}: ${errorText({ code: f.error })}`} />{:else}<SyncBadge sync={b.sync} enabled={b.enabled} />{/if}
  {:else}{const v = $derived(c.value(b))}<span title={String(v)}>{typeof v === "number" ? number(v) : v}</span>{/if}
{/snippet}

<Page title={t("nav.blocklists")}><div><Table id="blocklists" {rows} {columns} {cell} key={(b) => b.id} empty={t("blocklist.empty")} {actions} bind:selected off={(b) => !b.enabled} onrow={(b) => (editing = b.id)} /></div></Page>
{#if list}<BlocklistDialog {list} {settings} onclose={() => (editing = "")} />{/if}
{#if dialog === "create"}<BlocklistDialog {settings} onclose={() => (dialog = "")} />{/if}
{#if dialog === "schedule"}<ScheduleDialog {settings} onclose={() => { dialog = ""; void load(); }} />{/if}
