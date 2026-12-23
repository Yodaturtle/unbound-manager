<script lang="ts">
  import Plus from "@lucide/svelte/icons/plus";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import NameDialog from "../dialogs/NameDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { fullName, templateNames, type NameEntry } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Sync } from "../lib/types";
  import { confirm, type Action } from "../lib/ui.svelte";
  import SyncBadge from "./SyncBadge.svelte";
  import Table, { type Column } from "./Table.svelte";

  // One row per name with all of its values and aliases.
  let { zone }: { zone: string } = $props();

  let selected = $state<string[]>([]);
  let editing = $state("");
  let creating = $state(false);
  let rows = $derived(app.names.filter((n) => n.zone === zone));
  let entry = $derived(app.names.find((n) => n.name === editing));

  const values = (n: NameEntry) => n.records.map((r) => (r.type === "MX" ? `MX ${r.priority} ${r.value}` : r.type === "TXT" ? `TXT ${r.value}` : r.value));
  const short = (n: NameEntry) => n.aliases.map((a) => (a.zone === zone ? a.host || "@" : fullName(a.host, a.zone)));
  function sync(n: NameEntry): Sync | undefined {
    const all = [...n.records, ...n.aliases].map((x) => x.sync);
    return all.find((s) => s?.state === "error") ?? all.find((s) => s?.state === "pending") ?? all[0];
  }
  let columns = $derived<Column<NameEntry>[]>([
    { id: "name", label: t("common.name"), value: (n) => n.host || "@", name: true, width: "18%" },
    { id: "values", label: t("name.values"), value: (n) => values(n).join(" "), wrap: true },
    { id: "aliases", label: t("terms.aliases"), value: (n) => short(n).join(" "), wrap: true, width: "30%", hide: "s" },
    { id: "description", label: t("common.description"), value: (n) => n.records[0]?.description ?? "", width: "14%", hide: "m" },
    { id: "state", label: t("common.state"), value: (n) => `${sync(n)?.state ?? ""}${n.enabled}`, width: "150px", hide: "s" },
  ]);
  async function remove() {
    const list = app.names.filter((n) => selected.includes(n.name));
    const aliases = list.reduce((s, n) => s + n.aliases.length, 0);
    const ok = await confirm.ask({ title: t("name.delete_many", { number: list.length }), text: aliases > 0 ? t("record.delete_lost", { number: aliases }) : undefined, items: list.map((n) => n.name), action: t("common.delete"), danger: true });
    if (ok && (await app.tryChange({ records: { delete: list.flatMap((n) => n.records.map((r) => r.id)) } }, t("common.deleted")))) selected = [];
  }
  let editor = $derived(app.can("editor"));
  let actions = $derived<Action[]>(editor ? [
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove },
    { id: "create", label: t("record.create"), icon: Plus, primary: true, run: () => (creating = true) },
  ] : []);
</script>

{#snippet cell(n: NameEntry, c: Column<NameEntry>)}
  {#if c.id === "state"}<SyncBadge sync={sync(n)} enabled={n.enabled} />
  {:else if c.id === "values"}
    <div class="chips">
      {#each n.records as r, i (r.id)}
        {const label = $derived(templateNames(app.state.templates, r.value))}
        <span class="chip" title={label ? `${values(n)[i]} (${label})` : values(n)[i]}><span class="mono ellipsis">{values(n)[i]}</span>{#if label}<span class="muted">{label}</span>{/if}</span>
      {/each}
    </div>
  {:else if c.id === "aliases"}
    <div class="chips">{#each short(n).slice(0, 6) as a (a)}<span class="chip" title={a}><span class="ellipsis">{a}</span></span>{/each}{#if n.aliases.length > 6}<span class="muted small" title={short(n).join(", ")}>+{n.aliases.length - 6}</span>{/if}</div>
  {:else}<span title={String(c.value(n))}>{c.value(n)}</span>{/if}
{/snippet}

{#if editor}
  <Table id="names" {rows} {columns} key={(n) => n.name} empty={t("record.empty")} {cell} {actions} bind:selected off={(n) => !n.enabled} onrow={(n) => (editing = n.name)} searchText={(n) => n.records.map((r) => templateNames(app.state.templates, r.value)).join(" ")} />
{:else}
  <Table id="names" {rows} {columns} key={(n) => n.name} empty={t("record.empty")} {cell} off={(n) => !n.enabled} />
{/if}
{#if entry}{#key entry.name}<NameDialog {entry} onclose={() => (editing = "")} />{/key}{/if}
{#if creating}<NameDialog {zone} onclose={() => (creating = false)} />{/if}
