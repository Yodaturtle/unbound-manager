<script lang="ts">
  import Pencil from "@lucide/svelte/icons/pencil";
  import Plus from "@lucide/svelte/icons/plus";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Upload from "@lucide/svelte/icons/upload";
  import Download from "@lucide/svelte/icons/download";
  import BulkDialog from "../dialogs/BulkDialog.svelte";
  import ImportDialog from "../dialogs/ImportDialog.svelte";
  import NameDialog from "../dialogs/NameDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { csvCell, fullName, templateNames } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { DnsRecord } from "../lib/types";
  import { confirm, download, type Action } from "../lib/ui.svelte";
  import Select from "./Select.svelte";
  import SyncBadge from "./SyncBadge.svelte";
  import Table, { type Column } from "./Table.svelte";

  // One row per record, for one zone or for all of them.
  let { zone }: { zone?: string } = $props();

  let type = $state("");
  let selected = $state<string[]>([]);
  let editing = $state("");
  let dialog = $state<"" | "create" | "bulk" | "import">("");
  let rows = $derived(app.state.records.filter((r) => (zone === undefined || r.zone === zone) && (!type || r.type === type)));
  let chosen = $derived(app.state.records.filter((r) => selected.includes(r.id)));
  let entry = $derived(app.names.find((n) => n.name === editing));

  let columns = $derived<Column<DnsRecord>[]>([
    { id: "name", label: t("common.name"), value: (r) => (zone === undefined ? fullName(r.host, r.zone) : r.host || "@"), name: true, width: "32%" },
    { id: "type", label: t("common.type"), value: (r) => r.type, width: "80px", hide: "s" },
    { id: "value", label: t("common.value"), value: (r) => (r.type === "MX" ? `${r.priority} ${r.value}` : r.value) },
    { id: "ttl", label: t("ttl.short"), value: (r) => r.ttl ?? "", width: "90px", hide: "m" },
    { id: "description", label: t("common.description"), value: (r) => r.description, hide: "m" },
    { id: "state", label: t("common.state"), value: (r) => `${r.sync?.state ?? ""}${r.enabled}`, width: "150px", hide: "s" },
  ]);

  async function remove() {
    const names = new Set(chosen.map((r) => fullName(r.host, r.zone)));
    const lost = app.state.aliases.filter((a) => names.has(a.target) && app.state.records.every((r) => fullName(r.host, r.zone) !== a.target || selected.includes(r.id)));
    const ok = await confirm.ask({ title: t("record.delete_many", { number: chosen.length }), text: lost.length > 0 ? t("record.delete_lost", { number: lost.length }) : undefined, items: chosen.map((r) => `${fullName(r.host, r.zone)} ${r.type} ${r.value}`), action: t("common.delete"), danger: true });
    if (ok && (await app.tryChange({ records: { delete: selected } }, t("common.deleted")))) selected = [];
  }
  function save() {
    const lines = [["name", "type", "value", "ttl", "description"].join(";")];
    for (const r of rows) lines.push([fullName(r.host, r.zone), r.type, r.type === "MX" ? `${r.priority} ${r.value}` : r.value, r.ttl ?? "", r.description].map(csvCell).join(";"));
    for (const a of app.state.aliases) if (!type && (zone === undefined || a.zone === zone)) lines.push([fullName(a.host, a.zone), "ALIAS", a.target, "", a.description].map(csvCell).join(";"));
    download(`dns-${zone ?? "all"}-${new Date().toISOString().slice(0, 10)}.csv`, `${lines.join("\r\n")}\r\n`);
  }
  let editor = $derived(app.can("editor"));
  let actions = $derived<Action[]>([
    ...(editor ? [
      { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove },
      { id: "bulk", label: t("bulk.action"), icon: Pencil, disabled: selected.length === 0, run: () => (dialog = "bulk") },
      { id: "import", label: t("import.action"), icon: Upload, run: () => (dialog = "import") },
    ] : []),
    { id: "export", label: t("common.export"), icon: Download, disabled: rows.length === 0, run: save },
    ...(editor ? [{ id: "create", label: t("record.create"), icon: Plus, primary: true, run: () => (dialog = "create") }] : []),
  ]);
</script>

{#snippet filters()}
  <div class="filter"><Select label={t("common.type")} bind:value={type} options={[{ value: "", label: t("record.all_types") }, ...["A", "AAAA", "MX", "TXT"].map((x) => ({ value: x, label: x }))]} /></div>
{/snippet}
{#snippet cell(r: DnsRecord, c: Column<DnsRecord>)}
  {#if c.id === "state"}<SyncBadge sync={r.sync} enabled={r.enabled} />
  {:else if c.id === "value"}
    {const label = $derived(templateNames(app.state.templates, r.value))}
    <span class="mono" title={String(c.value(r))}>{c.value(r)}</span>{#if label}<span class="muted small tag" title={label}>{label}</span>{/if}
  {:else}<span title={String(c.value(r))}>{c.value(r)}</span>{/if}
{/snippet}

{#if editor}
  <Table id="records" {rows} {columns} key={(r) => r.id} empty={t("record.empty")} {filters} {cell} {actions} bind:selected off={(r) => !r.enabled} onrow={(r) => (editing = fullName(r.host, r.zone))} searchText={(r) => templateNames(app.state.templates, r.value)} />
{:else}
  <Table id="records" {rows} {columns} key={(r) => r.id} empty={t("record.empty")} {filters} {cell} {actions} off={(r) => !r.enabled} searchText={(r) => templateNames(app.state.templates, r.value)} />
{/if}
{#if entry}{#key entry.name}<NameDialog {entry} onclose={() => (editing = "")} />{/key}{/if}
{#if dialog === "create"}<NameDialog {zone} onclose={() => (dialog = "")} />{/if}
{#if dialog === "bulk"}<BulkDialog records={chosen} onclose={() => (dialog = "")} />{/if}
{#if dialog === "import"}<ImportDialog {zone} onclose={() => (dialog = "")} />{/if}

<style>
  .filter { width: 150px; flex: none; }
  .tag { margin-left: .7rem; }
</style>
