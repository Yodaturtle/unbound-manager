<script lang="ts">
  import Badge from "../components/Badge.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Select from "../components/Select.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import { api, bodyOf } from "../lib/api";
  import type { Mapping } from "../lib/identity";
  import { t } from "../lib/i18n.svelte";
  import { confirm, Form, toasts } from "../lib/ui.svelte";

  interface Preview { subject: string; username: string; name: string; email: string; status: "new" | "existing" | "link"; role: string }
  let { mappings, onclose }: { mappings: Mapping[]; onclose: () => void } = $props();
  let source = $state(0);
  let rows = $state<Preview[] | null>(null);
  let selected = $state<string[]>([]);
  const form = new Form([]);
  $effect(() => {
    const id = source;
    rows = null;
    api.post<Preview[]>("/identity/preview", { ids: id ? [id] : [] }).then((r) => { if (id === source) { rows = r; selected = r.filter((x) => x.status !== "existing").map((x) => x.subject); } }, (e) => { rows = []; form.show(bodyOf(e)); });
  });
  let columns = $derived<Column<Preview>[]>([
    { id: "name", label: t("user.name"), value: (p) => p.name || p.username, name: true },
    { id: "email", label: t("user.email"), value: (p) => p.email, hide: "s" },
    { id: "role", label: t("user.role"), value: (p) => (p.role ? t(`role.${p.role}`) : ""), width: "150px", hide: "s" },
    { id: "status", label: t("common.state"), value: (p) => t(`identity.preview.${p.status}`), width: "160px" },
  ]);
  async function save() {
    if (!(await confirm.ask({ title: t("identity.provision_confirm", { number: selected.length }), action: t("identity.provision_action") }))) return;
    if (await form.run(async () => { const r = await api.post<{ count: number }>("/identity/accounts", { subjects: selected }); toasts.add(t("identity.provisioned", { number: r.count })); })) onclose();
  }
</script>

{#snippet cell(p: Preview, c: Column<Preview>)}
  {#if c.id === "status"}<Badge tone={p.status === "existing" ? "" : "ok"} label={String(c.value(p))} />{:else}<span title={String(c.value(p))}>{c.value(p)}</span>{/if}
{/snippet}

<Dialog title={t("identity.provision")} size="l" submit={t("identity.provision_action")} disabled={selected.length === 0} {form} onsubmit={save} {onclose}>
  <Select label={t("identity.entry")} bind:value={source} options={[{ value: 0, label: t("identity.all_mappings") }, ...mappings.filter((m) => m.status === "linked").map((m) => ({ value: m.id, label: m.name, detail: t(`identity.kind.${m.kind}`) }))]} />
  {#if rows}<div><Table id="provision" {rows} {columns} {cell} key={(p) => p.subject} empty={t("identity.no_members")} bind:selected pickable={(p) => p.status !== "existing"} /></div>{:else}<p class="muted">{t("common.loading")}</p>{/if}
</Dialog>
