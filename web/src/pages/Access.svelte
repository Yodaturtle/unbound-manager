<script lang="ts">
  import Plus from "@lucide/svelte/icons/plus";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Page from "../components/Page.svelte";
  import SyncBadge from "../components/SyncBadge.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import AclDialog from "../dialogs/AclDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { Acl } from "../lib/types";
  import { confirm, type Action } from "../lib/ui.svelte";

  let selected = $state<string[]>([]);
  let editing = $state("");
  let creating = $state(false);
  let rows = $derived(app.state.acls);
  let acl = $derived(rows.find((a) => a.id === editing));
  let columns = $derived<Column<Acl>[]>([
    { id: "name", label: t("common.name"), value: (a) => a.name, name: true, width: "24%" },
    { id: "action", label: t("acl.action"), value: (a) => t(`acl.actions.${a.action}`), width: "22%" },
    { id: "networks", label: t("terms.networks"), value: (a) => a.networks.join(", "), mono: true },
    { id: "description", label: t("common.description"), value: (a) => a.description, hide: "m" },
    { id: "state", label: t("common.state"), value: (a) => String(a.enabled), width: "150px", hide: "s" },
  ]);
  async function remove() {
    const list = rows.filter((a) => selected.includes(a.id));
    if (await confirm.ask({ title: t("acl.delete_many", { number: list.length }), items: list.map((a) => a.name), action: t("common.delete"), danger: true })) if (await app.tryChange({ acls: { delete: selected } }, t("common.deleted"))) selected = [];
  }
  let actions = $derived<Action[]>([
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove },
    { id: "create", label: t("acl.create"), icon: Plus, primary: true, run: () => (creating = true) },
  ]);
</script>

{#snippet cell(a: Acl, c: Column<Acl>)}
  {#if c.id === "state"}<SyncBadge sync={a.sync} enabled={a.enabled} />{:else}<span title={String(c.value(a))}>{c.value(a)}</span>{/if}
{/snippet}

<Page title={t("nav.access")}><div><Table id="acls" {rows} {columns} {cell} key={(a) => a.id} empty={t("acl.empty")} {actions} bind:selected off={(a) => !a.enabled} onrow={(a) => (editing = a.id)} /></div></Page>
{#if acl}<AclDialog {acl} onclose={() => (editing = "")} />{/if}
{#if creating}<AclDialog onclose={() => (creating = false)} />{/if}
