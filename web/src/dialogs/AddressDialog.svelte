<script lang="ts">
  import BookmarkPlus from "@lucide/svelte/icons/bookmark-plus";
  import Plus from "@lucide/svelte/icons/plus";
  import Replace from "@lucide/svelte/icons/replace";
  import Badge from "../components/Badge.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import { app } from "../lib/app.svelte";
  import { fullName, type AddressEntry } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Action } from "../lib/ui.svelte";
  import NameDialog from "./NameDialog.svelte";
  import ReplaceDialog from "./ReplaceDialog.svelte";
  import TemplateDialog from "./TemplateDialog.svelte";

  let { entry, onclose }: { entry: AddressEntry; onclose: () => void } = $props();

  interface Row { key: string; name: string; kind: string; target: string; reverse: boolean; enabled: boolean }
  let rows = $derived<Row[]>([
    ...entry.records.map((r) => ({ key: r.id, name: fullName(r.host, r.zone), kind: t("terms.record"), target: "", reverse: r.ptr, enabled: r.enabled })),
    ...entry.aliases.map((a) => ({ key: a.id, name: fullName(a.host, a.zone), kind: t("terms.alias"), target: a.target, reverse: false, enabled: a.enabled })),
    ...entry.leases.map((l) => ({ key: `l${l.id}${l.value}`, name: fullName(l.host, l.zone), kind: t(l.static ? "lease.static" : "lease.dynamic"), target: "", reverse: false, enabled: true })),
  ]);
  const columns: Column<Row>[] = [
    { id: "name", label: t("common.name"), value: (r) => r.name, name: true, width: "36%" },
    { id: "kind", label: t("common.type"), value: (r) => r.kind, width: "20%" },
    { id: "target", label: t("alias.target"), value: (r) => r.target, hide: "s" },
    { id: "reverse", label: t("address.reverse"), value: (r) => (r.reverse ? t("common.yes") : ""), hide: "s" },
  ];
  let sub = $state<"" | "replace" | "template" | "name">("");
  let open = $state<string>("");
  let editing = $derived(app.names.find((n) => n.name === open));
  let actions = $derived<Action[]>(app.can("editor") ? [
    { id: "name", label: t("record.create"), icon: Plus, run: () => (sub = "name") },
    { id: "template", label: t("template.save_as"), icon: BookmarkPlus, run: () => (sub = "template"), disabled: entry.templates.length > 0 },
    { id: "replace", label: t("address.replace"), icon: Replace, run: () => (sub = "replace"), disabled: entry.records.length === 0 },
  ] : []);
</script>

<Dialog title={entry.address} size="l" {actions} {onclose}>
  {#if entry.templates.length > 0}<div class="chips">{#each entry.templates as x (x.id)}<Badge label={x.name} />{/each}</div>{/if}
  <Table id="address" {rows} {columns} key={(r) => r.key} empty={t("address.unused")} search={rows.length > 10} off={(r) => !r.enabled} onrow={(r) => { const n = r.target || r.name; if (app.names.some((x) => x.name === n)) open = n; }} />
</Dialog>
{#if sub === "replace"}<ReplaceDialog from={entry.address} onclose={() => (sub = "")} ondone={onclose} />{/if}
{#if sub === "template"}<TemplateDialog address={entry.address} onclose={() => (sub = "")} />{/if}
{#if sub === "name"}<NameDialog address={entry.address} onclose={() => (sub = "")} />{/if}
{#if editing}<NameDialog entry={editing} onclose={() => (open = "")} />{/if}
