<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import NameDialog from "../dialogs/NameDialog.svelte";
  import { api, bodyOf } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { addressKey, fullName, type NameEntry } from "../lib/dns";
  import { errorText, t } from "../lib/i18n.svelte";
  import type { Lease } from "../lib/types";
  import { confirm, toasts, type Action } from "../lib/ui.svelte";
  import Note from "./Note.svelte";
  import Table, { type Column } from "./Table.svelte";

  // Names that the resolver of the firewall takes from the DHCP service.
  let { zone }: { zone?: string } = $props();

  let leases = $state<Lease[]>([]);
  let error = $state("");
  let loaded = $state(false);
  let selected = $state<string[]>([]);
  let taking = $state<Lease | null>(null);
  const key = (l: Lease) => `${l.id}|${fullName(l.host, l.zone)}|${l.value}`;

  async function load() {
    try { leases = await api.get<Lease[]>("/leases"); error = ""; } catch (e) { error = errorText(bodyOf(e)); }
    loaded = true;
  }
  $effect(() => void load());
  let rows = $derived(leases.filter((l) => zone === undefined || l.zone === zone));
  let columns = $derived<Column<Lease>[]>([
    { id: "name", label: t("common.name"), value: (l) => (zone === undefined ? fullName(l.host, l.zone) : l.host), name: true, width: "34%" },
    { id: "value", label: t("terms.address"), value: (l) => l.value, sort: (l) => addressKey(l.value), mono: true },
    { id: "kind", label: t("lease.kind"), value: (l) => t(l.static ? "lease.static" : "lease.dynamic"), width: "150px" },
    { id: "interface", label: t("lease.interface"), value: (l) => l.interface, width: "150px", hide: "s" },
  ]);
  async function remove() {
    const list = rows.filter((l) => selected.includes(key(l)));
    if (!(await confirm.ask({ title: t("lease.delete_many", { number: list.length }), items: list.map((l) => `${fullName(l.host, l.zone)} ${l.value}`), action: t("common.delete"), danger: true }))) return;
    try { await api.post("/leases/delete", { ids: [...new Set(list.map((l) => l.id))] }); toasts.add(t("common.deleted")); selected = []; } catch (e) { toasts.error(e); }
    await load();
  }
  let actions = $derived<Action[]>(app.can("admin") ? [{ id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove }] : []);
  // A lease opens as a new permanent record.
  let preset = $derived<NameEntry | null>(taking && {
    name: fullName(taking.host, taking.zone), host: taking.host, zone: taking.zone, aliases: [], enabled: true,
    records: [{ id: "", enabled: true, host: taking.host, zone: taking.zone, type: taking.value.includes(":") ? "AAAA" : "A", value: taking.value, priority: 0, ttl: null, ptr: true, description: "" }],
  });
</script>

{#if error}<Note tone="bad">{error}</Note>
{:else if loaded}
  {#if app.can("admin")}
    <Table id="leases" {rows} {columns} {key} empty={t("lease.empty")} {actions} bind:selected pickable={(l) => l.deletable} onrow={(l) => (taking = l)} />
  {:else}<Table id="leases" {rows} {columns} {key} empty={t("lease.empty")} onrow={app.can("editor") ? (l) => (taking = l) : undefined} />{/if}
{/if}
{#if preset}<NameDialog entry={preset} copy onclose={() => (taking = null)} />{/if}
