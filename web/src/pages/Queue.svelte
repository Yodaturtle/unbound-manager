<script lang="ts">
  import RotateCw from "@lucide/svelte/icons/rotate-cw";
  import Undo2 from "@lucide/svelte/icons/undo-2";
  import Badge from "../components/Badge.svelte";
  import Page from "../components/Page.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { dateTime, storedError, t } from "../lib/i18n.svelte";
  import type { QueueEntry } from "../lib/types";
  import { confirm, toasts, type Action } from "../lib/ui.svelte";

  let selected = $state<string[]>([]);
  let rows = $derived(app.state.sync?.queue ?? []);
  let columns = $derived<Column<QueueEntry>[]>([
    { id: "created", label: t("common.time"), value: (q) => dateTime(q.createdAt), sort: (q) => q.id, descending: true, width: "190px", hide: "s" },
    { id: "label", label: t("queue.object"), value: (q) => q.label, name: true },
    { id: "action", label: t("queue.action"), value: (q) => t(`queue.actions.${q.action}`), width: "120px" },
    { id: "status", label: t("common.state"), value: (q) => t(`queue.status.${q.status}`), width: "150px" },
    { id: "error", label: t("queue.error"), value: (q) => storedError(q.error), wrap: true, hide: "s" },
    { id: "user", label: t("terms.user"), value: (q) => q.username, width: "130px", hide: "m" },
  ]);
  async function run(path: string, done: string) {
    try { await api.post(path, { ids: selected.map(Number) }); toasts.add(done); selected = []; } catch (e) { toasts.error(e); }
    await app.refresh();
  }
  async function discard() {
    const list = rows.filter((q) => selected.includes(String(q.id)));
    if (await confirm.ask({ title: t("queue.discard_title", { number: list.length }), items: list.map((q) => q.label), action: t("queue.discard"), danger: true })) await run("/sync/discard", t("queue.discarded"));
  }
  let actions = $derived<Action[]>(app.can("editor") ? [
    { id: "discard", label: t("queue.discard"), icon: Undo2, danger: true, disabled: selected.length === 0, run: discard },
    { id: "retry", label: selected.length > 0 ? t("queue.retry") : t("queue.retry_all"), icon: RotateCw, primary: true, disabled: rows.length === 0, run: () => run("/sync/retry", t("queue.retried")) },
  ] : []);
</script>

{#snippet cell(q: QueueEntry, c: Column<QueueEntry>)}
  {#if c.id === "status"}<Badge tone={q.status === "failed" ? "bad" : "warn"} label={t(`queue.status.${q.status}`)} />{:else}<span title={String(c.value(q))}>{c.value(q)}</span>{/if}
{/snippet}

<Page title={t("queue.title")}>
  <div><Table id="queue" {rows} {columns} {cell} key={(q) => String(q.id)} empty={t("queue.empty")} {actions} bind:selected /></div>
</Page>
