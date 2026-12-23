<script lang="ts">
  import Replace from "@lucide/svelte/icons/replace";
  import Badge from "../components/Badge.svelte";
  import Page from "../components/Page.svelte";
  import Select from "../components/Select.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import AddressDialog from "../dialogs/AddressDialog.svelte";
  import ReplaceDialog from "../dialogs/ReplaceDialog.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { addressKey, fullName, groupAddresses, isIPv4, type AddressEntry } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Lease } from "../lib/types";
  import type { Action } from "../lib/ui.svelte";

  let leases = $state<Lease[]>([]);
  let filter = $state("");
  let selected = $state<string[]>([]);
  let open = $state("");
  let replacing = $state("");
  $effect(() => { if (app.state.backend === "opnsense") void api.get<Lease[]>("/leases").then((l) => (leases = l), () => (leases = [])); });

  let all = $derived(groupAddresses(app.state, leases));
  const names = (e: AddressEntry) => [...e.records.map((r) => fullName(r.host, r.zone)), ...e.leases.map((l) => fullName(l.host, l.zone))];
  const active = (e: AddressEntry) => e.records.filter((r) => r.enabled);
  const issues: Record<string, (e: AddressEntry) => boolean> = {
    v4: (e) => isIPv4(e.address),
    v6: (e) => !isIPv4(e.address),
    many: (e) => active(e).length > 1,
    noreverse: (e) => active(e).length > 0 && e.reverse === 0,
    ambiguous: (e) => e.reverse > 1,
    unused: (e) => names(e).length === 0,
  };
  let rows = $derived(filter ? all.filter(issues[filter]) : all);
  let entry = $derived(all.find((e) => e.address === open));
  function reverse(e: AddressEntry): string {
    if (active(e).length === 0) return "";
    return e.reverse === 0 ? t("address.reverse_missing") : e.reverse > 1 ? t("address.reverse_many") : t("address.reverse_ok");
  }
  let columns = $derived<Column<AddressEntry>[]>([
    { id: "address", label: t("terms.address"), value: (e) => e.address, sort: (e) => addressKey(e.address), mono: true, name: true, width: "24%" },
    { id: "template", label: t("terms.template"), value: (e) => e.templates.map((x) => x.name).join(", "), width: "16%", hide: "s" },
    { id: "names", label: t("address.names"), value: (e) => names(e).join(", ") },
    { id: "aliases", label: t("terms.aliases"), value: (e) => e.aliases.length, width: "100px", hide: "m" },
    { id: "reverse", label: t("address.reverse"), value: reverse, width: "160px", hide: "s" },
  ]);
  let actions = $derived<Action[]>([{ id: "replace", label: t("address.replace"), icon: Replace, disabled: selected.length !== 1, run: () => (replacing = selected[0]) }]);
</script>

{#snippet filters()}
  <div class="filter"><Select label={t("common.filter")} bind:value={filter} options={[{ value: "", label: t("address.all") }, ...["v4", "v6", "many", "noreverse", "ambiguous", "unused"].map((x) => ({ value: x, label: t(`address.filter.${x}`) }))]} /></div>
{/snippet}
{#snippet cell(e: AddressEntry, c: Column<AddressEntry>)}
  {#if c.id === "reverse"}{#if reverse(e)}<Badge tone={e.reverse === 1 ? "ok" : "warn"} label={reverse(e)} />{/if}
  {:else}<span title={String(c.value(e))}>{c.value(e)}</span>{/if}
{/snippet}

<Page title={t("terms.addresses")}>
  <div>
    {#if app.can("editor")}
      <Table id="addresses" {rows} {columns} {cell} {filters} key={(e) => e.address} empty={t("address.empty")} {actions} bind:selected pickable={(e) => e.records.length > 0} onrow={(e) => (open = e.address)} searchText={(e) => e.aliases.map((a) => fullName(a.host, a.zone)).join(" ")} />
    {:else}
      <Table id="addresses" {rows} {columns} {cell} {filters} key={(e) => e.address} empty={t("address.empty")} onrow={(e) => (open = e.address)} searchText={(e) => e.aliases.map((a) => fullName(a.host, a.zone)).join(" ")} />
    {/if}
  </div>
</Page>
{#if entry}<AddressDialog {entry} onclose={() => (open = "")} />{/if}
{#if replacing}<ReplaceDialog from={replacing} onclose={() => (replacing = "")} ondone={() => (selected = [])} />{/if}

<style>.filter { width: 220px; flex: none; }</style>
