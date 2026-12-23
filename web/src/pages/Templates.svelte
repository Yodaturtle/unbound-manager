<script lang="ts">
  import Plus from "@lucide/svelte/icons/plus";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Page from "../components/Page.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import TemplateDialog from "../dialogs/TemplateDialog.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { addressKey } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Template } from "../lib/types";
  import { confirm, toasts, type Action } from "../lib/ui.svelte";

  let selected = $state<string[]>([]);
  let editing = $state(0);
  let creating = $state(false);
  let template = $derived(app.state.templates.find((x) => x.id === editing));
  const used = (x: Template) => app.state.records.filter((r) => r.value !== "" && (r.value === x.ipv4 || r.value === x.ipv6)).length;
  let columns = $derived<Column<Template>[]>([
    { id: "name", label: t("common.name"), value: (x) => x.name, name: true, width: "24%" },
    { id: "ipv4", label: t("record.ipv4"), value: (x) => x.ipv4, sort: (x) => (x.ipv4 ? addressKey(x.ipv4) : ""), mono: true, width: "160px" },
    { id: "ipv6", label: t("record.ipv6"), value: (x) => x.ipv6, sort: (x) => (x.ipv6 ? addressKey(x.ipv6) : ""), mono: true, hide: "s" },
    { id: "ttl", label: t("ttl.short"), value: (x) => x.ttl ?? "", width: "90px", hide: "m" },
    { id: "used", label: t("template.used"), value: used, width: "120px", hide: "s" },
    { id: "description", label: t("common.description"), value: (x) => x.description, hide: "m" },
  ]);
  async function remove() {
    const list = app.state.templates.filter((x) => selected.includes(String(x.id)));
    if (!(await confirm.ask({ title: t("template.delete_many", { number: list.length }), items: list.map((x) => x.name), action: t("common.delete"), danger: true }))) return;
    try { await api.post("/templates/delete", { ids: list.map((x) => x.id) }); await app.refresh(); selected = []; toasts.add(t("common.deleted")); } catch (e) { toasts.error(e); }
  }
  let actions = $derived<Action[]>([
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove },
    { id: "create", label: t("template.create"), icon: Plus, primary: true, run: () => (creating = true) },
  ]);
</script>

<Page title={t("terms.templates")}>
  <div>
    {#if app.can("editor")}<Table id="templates" rows={app.state.templates} {columns} key={(x) => String(x.id)} empty={t("template.empty")} {actions} bind:selected onrow={(x) => (editing = x.id)} />
    {:else}<Table id="templates" rows={app.state.templates} {columns} key={(x) => String(x.id)} empty={t("template.empty")} />{/if}
  </div>
</Page>
{#if template}<TemplateDialog {template} onclose={() => (editing = 0)} />{/if}
{#if creating}<TemplateDialog onclose={() => (creating = false)} />{/if}
