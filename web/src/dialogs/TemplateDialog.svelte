<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Check from "../components/Check.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import TtlField from "../components/TtlField.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { isIPv4, normalizeIPv6, replaceAddress } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Template } from "../lib/types";
  import { confirm, Form, toasts, type Action } from "../lib/ui.svelte";

  let { template = null, address = "", onclose }: { template?: Template | null; address?: string; onclose: () => void } = $props();

  // svelte-ignore state_referenced_locally
  let name = $state(template?.name ?? "");
  // svelte-ignore state_referenced_locally
  let ipv4 = $state(template?.ipv4 ?? (isIPv4(address) ? address : ""));
  // svelte-ignore state_referenced_locally
  let ipv6 = $state(template?.ipv6 ?? normalizeIPv6(address));
  // svelte-ignore state_referenced_locally
  let ttl = $state<number | null>(template?.ttl ?? null);
  // svelte-ignore state_referenced_locally
  let description = $state(template?.description ?? "");
  let follow = $state(true);
  let dirty = $state(false);
  const form = new Form(["name", "ipv4", "ipv6", "ttl"]);
  const change = () => { dirty = true; };

  // Records that still use the previous addresses can be moved along.
  let moves = $derived.by(() => {
    if (!template) return [];
    const list: { from: string; to: string; count: number }[] = [];
    const next6 = normalizeIPv6(ipv6);
    if (template.ipv4 && isIPv4(ipv4) && ipv4.trim() !== template.ipv4) list.push({ from: template.ipv4, to: ipv4.trim(), count: 0 });
    if (template.ipv6 && next6 && next6 !== template.ipv6) list.push({ from: template.ipv6, to: next6, count: 0 });
    for (const m of list) m.count = app.state.records.filter((r) => r.value === m.from).length;
    return list.filter((m) => m.count > 0);
  });

  async function save() {
    const list = follow ? moves : [];
    const ok = await form.run(async () => {
      await api.post("/templates", { id: template?.id ?? 0, name, ipv4, ipv6, ttl, description });
      const update = list.flatMap((m) => replaceAddress(app.state, m.from, m.to).records!.update!);
      if (update.length > 0) await app.change({ records: { update } });
      else { await app.refresh(); toasts.add(t("common.saved")); }
    });
    if (ok) onclose();
  }
  async function remove() {
    if (!(await confirm.ask({ title: t("template.delete_title", { name: template!.name }), action: t("common.delete"), danger: true }))) return;
    if (await form.run(async () => { await api.post("/templates/delete", { ids: [template!.id] }); await app.refresh(); toasts.add(t("common.deleted")); })) onclose();
  }
  let actions = $derived<Action[]>(template ? [{ id: "delete", label: t("common.delete"), icon: Trash2, danger: true, run: remove }] : []);
</script>

<Dialog title={template ? template.name : t("template.create")} {actions} submit={template ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  <Field label={t("common.name")} error={form.errors.name}>
    {#snippet children(id)}<input {id} class="input" maxlength="80" bind:value={name} data-autofocus autocomplete="off" oninput={change} />{/snippet}
  </Field>
  <div class="cols">
    <Field label={t("record.ipv4")} error={form.errors.ipv4}>
      {#snippet children(id)}<input {id} class="input mono" bind:value={ipv4} autocomplete="off" spellcheck="false" placeholder="192.0.2.10" oninput={change} />{/snippet}
    </Field>
    <Field label={t("record.ipv6")} error={form.errors.ipv6}>
      {#snippet children(id)}<input {id} class="input mono" bind:value={ipv6} autocomplete="off" spellcheck="false" placeholder="2001:db8::10" oninput={change} />{/snippet}
    </Field>
  </div>
  {#if moves.length > 0}<Check label={t("template.follow", { number: moves.reduce((n, m) => n + m.count, 0) })} bind:checked={follow} />{/if}
  <TtlField bind:value={ttl} fallback={app.state.defaultTtl} error={form.errors.ttl} onchange={change} />
  <Field label={t("common.description")}>
    {#snippet children(id)}<input {id} class="input" maxlength="200" bind:value={description} oninput={change} />{/snippet}
  </Field>
</Dialog>
