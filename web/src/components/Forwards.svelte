<script lang="ts">
  import Plus from "@lucide/svelte/icons/plus";
  import Power from "@lucide/svelte/icons/power";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import ForwardDialog from "../dialogs/ForwardDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { Forward } from "../lib/types";
  import { confirm, type Action } from "../lib/ui.svelte";
  import Badge from "./Badge.svelte";
  import SyncBadge from "./SyncBadge.svelte";
  import Table, { type Column } from "./Table.svelte";

  let selected = $state<string[]>([]);
  let editing = $state("");
  let creating = $state(false);
  let rows = $derived(app.state.forwards);
  let chosen = $derived(rows.filter((f) => selected.includes(f.id)));
  let forward = $derived(rows.find((f) => f.id === editing));
  let columns = $derived<Column<Forward>[]>([
    { id: "domain", label: t("forward.domain"), value: (f) => f.domain || t("forward.all"), name: true, width: "28%" },
    { id: "server", label: t("forward.server"), value: (f) => (f.server.includes(":") ? `[${f.server}]:${f.port}` : `${f.server}:${f.port}`), mono: true },
    { id: "protocol", label: t("forward.protocol"), value: (f) => (f.tls ? "DNS over TLS" : "DNS"), width: "140px", hide: "s" },
    { id: "description", label: t("common.description"), value: (f) => f.description, hide: "m" },
    { id: "state", label: t("common.state"), value: (f) => String(f.enabled), width: "150px", hide: "s" },
  ]);
  let allOff = $derived(chosen.length > 0 && chosen.every((f) => !f.enabled));
  async function remove() {
    if (await confirm.ask({ title: t("forward.delete_many", { number: chosen.length }), items: chosen.map((f) => `${f.domain || t("forward.all")} → ${f.server}`), action: t("common.delete"), danger: true })) if (await app.tryChange({ forwards: { delete: selected } }, t("common.deleted"))) selected = [];
  }
  let actions = $derived<Action[]>([
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: chosen.length === 0, run: remove },
    { id: "toggle", label: allOff ? t("common.enable") : t("common.disable"), icon: Power, disabled: chosen.length === 0, run: () => app.tryChange({ forwards: { update: chosen.map((f) => ({ ...f, enabled: allOff })) } }) },
    { id: "create", label: t("forward.create"), icon: Plus, primary: true, run: () => (creating = true) },
  ]);
</script>

{#snippet cell(f: Forward, c: Column<Forward>)}
  {#if c.id === "state"}<SyncBadge sync={f.sync} enabled={f.enabled} />
  {:else if c.id === "protocol"}<Badge tone={f.tls ? "ok" : ""} label={String(c.value(f))} />
  {:else}<span title={String(c.value(f))}>{c.value(f)}</span>{/if}
{/snippet}

<Table id="forwards" {rows} {columns} {cell} key={(f) => f.id} empty={t("forward.empty")} {actions} bind:selected off={(f) => !f.enabled} onrow={(f) => (editing = f.id)} />
{#if forward}<ForwardDialog {forward} onclose={() => (editing = "")} />{/if}
{#if creating}<ForwardDialog onclose={() => (creating = false)} />{/if}
