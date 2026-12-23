<script lang="ts">
  import Plus from "@lucide/svelte/icons/plus";
  import Power from "@lucide/svelte/icons/power";
  import Target from "@lucide/svelte/icons/target";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import AliasDialog from "../dialogs/AliasDialog.svelte";
  import RetargetDialog from "../dialogs/RetargetDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { fullName } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Alias } from "../lib/types";
  import { confirm, type Action } from "../lib/ui.svelte";
  import SyncBadge from "./SyncBadge.svelte";
  import Table, { type Column } from "./Table.svelte";

  let { zone }: { zone?: string } = $props();

  let selected = $state<string[]>([]);
  let editing = $state("");
  let dialog = $state<"" | "create" | "target">("");
  let rows = $derived(app.state.aliases.filter((a) => zone === undefined || a.zone === zone));
  let chosen = $derived(rows.filter((a) => selected.includes(a.id)));
  let alias = $derived(rows.find((a) => a.id === editing));
  let columns = $derived<Column<Alias>[]>([
    { id: "name", label: t("terms.alias"), value: (a) => (zone === undefined ? fullName(a.host, a.zone) : a.host || "@"), name: true, width: "24%" },
    { id: "target", label: t("alias.target"), value: (a) => a.target || t("alias.no_target"), width: "24%" },
    { id: "values", label: t("alias.addresses"), value: (a) => a.values.join(", "), mono: true, width: "22%", hide: "s" },
    { id: "description", label: t("common.description"), value: (a) => a.description, hide: "m" },
    { id: "state", label: t("common.state"), value: (a) => `${a.sync?.state ?? ""}${a.enabled}${a.complete}`, width: "150px", hide: "s" },
  ]);
  async function remove() {
    const ok = await confirm.ask({ title: t("alias.delete_many", { number: chosen.length }), items: chosen.map((a) => fullName(a.host, a.zone)), action: t("common.delete"), danger: true });
    if (ok && (await app.tryChange({ aliases: { delete: selected } }, t("common.deleted")))) selected = [];
  }
  let allOff = $derived(chosen.length > 0 && chosen.every((a) => !a.enabled));
  let editor = $derived(app.can("editor"));
  let actions = $derived<Action[]>(editor ? [
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: chosen.length === 0, run: remove },
    { id: "toggle", label: allOff ? t("common.enable") : t("common.disable"), icon: Power, disabled: chosen.length === 0, run: () => app.tryChange({ aliases: { update: chosen.map((a) => ({ ...a, enabled: allOff })) } }) },
    { id: "target", label: t("alias.retarget"), icon: Target, disabled: chosen.length === 0, run: () => (dialog = "target") },
    { id: "create", label: t("alias.create"), icon: Plus, primary: true, run: () => (dialog = "create") },
  ] : []);
</script>

{#snippet cell(a: Alias, c: Column<Alias>)}
  {#if c.id === "state"}<SyncBadge sync={a.sync} enabled={a.enabled} incomplete={!a.complete || !a.target} />
  {:else}<span title={String(c.value(a))}>{c.value(a)}</span>{/if}
{/snippet}

{#if editor}
  <Table id="aliases" {rows} {columns} key={(a) => a.id} empty={t("alias.empty")} {cell} {actions} bind:selected off={(a) => !a.enabled} onrow={(a) => (editing = a.id)} />
{:else}
  <Table id="aliases" {rows} {columns} key={(a) => a.id} empty={t("alias.empty")} {cell} off={(a) => !a.enabled} />
{/if}
{#if alias}{#key alias.id}<AliasDialog {alias} onclose={() => (editing = "")} />{/key}{/if}
{#if dialog === "create"}<AliasDialog {zone} onclose={() => (dialog = "")} />{/if}
{#if dialog === "target"}<RetargetDialog aliases={chosen} onclose={() => (dialog = "")} />{/if}
