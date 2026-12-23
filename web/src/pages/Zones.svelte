<script lang="ts">
  import Plus from "@lucide/svelte/icons/plus";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Badge from "../components/Badge.svelte";
  import Page from "../components/Page.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import ZoneDialog from "../dialogs/ZoneDialog.svelte";
  import { deleteZones } from "../dialogs/zones";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import type { Zone } from "../lib/types";
  import type { Action } from "../lib/ui.svelte";

  let selected = $state<string[]>([]);
  let creating = $state(false);
  let columns = $derived<Column<Zone>[]>([
    { id: "name", label: t("terms.zone"), value: (z) => z.name, name: true, width: "34%" },
    { id: "records", label: t("terms.records"), value: (z) => z.records, width: "110px" },
    { id: "aliases", label: t("terms.aliases"), value: (z) => z.aliases, width: "110px" },
    { id: "ttl", label: t("ttl.short"), value: (z) => z.defaultTtl ?? "", width: "100px", hide: "m" },
    { id: "description", label: t("common.description"), value: (z) => z.description, hide: "s" },
    ...(app.state.backend === "resolver" ? [{ id: "exclusive", label: t("zone.answers"), value: (z: Zone) => (z.exclusive ? t("zone.only_local") : ""), width: "140px", hide: "m" as const }] : []),
  ]);
  let actions = $derived<Action[]>([
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: async () => { if (await deleteZones(selected)) selected = []; } },
    { id: "create", label: t("zone.create"), icon: Plus, primary: true, run: () => (creating = true) },
  ]);
  const open = (z: Zone) => router.go(`/zones/${encodeURIComponent(z.name)}`);
</script>

{#snippet cell(z: Zone, c: Column<Zone>)}
  {#if c.id === "exclusive"}{#if z.exclusive}<Badge label={t("zone.only_local")} />{/if}{:else}<span title={String(c.value(z))}>{c.value(z)}</span>{/if}
{/snippet}

<Page title={t("terms.zones")}>
  <div>
    {#if app.can("editor")}<Table id="zones" rows={app.state.zones} {columns} {cell} key={(z) => z.name} empty={t("zone.empty")} {actions} bind:selected onrow={open} />
    {:else}<Table id="zones" rows={app.state.zones} {columns} {cell} key={(z) => z.name} empty={t("zone.empty")} onrow={open} />{/if}
  </div>
</Page>
{#if creating}<ZoneDialog onclose={() => (creating = false)} ondone={(n) => { if (n) router.go(`/zones/${encodeURIComponent(n)}`); }} />{/if}
