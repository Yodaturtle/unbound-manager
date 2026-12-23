<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Check from "../components/Check.svelte";
  import Chips from "../components/Chips.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Select from "../components/Select.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { Acl } from "../lib/types";
  import { confirm, Form, type Action } from "../lib/ui.svelte";
  import { cleanNetwork } from "./networks";

  let { acl = null, onclose }: { acl?: Acl | null; onclose: () => void } = $props();
  // svelte-ignore state_referenced_locally
  let a = $state<Acl>({ id: "", enabled: true, name: "", action: "allow", networks: [], description: "", ...(acl ? $state.snapshot(acl) : {}) });
  let chips = $state<Chips>();
  let dirty = $state(false);
  const form = new Form(["name", "networks", "action"]);
  const change = () => { dirty = true; };
  const kinds = ["allow", "deny", "refuse", "allow_snoop", "deny_non_local", "refuse_non_local"];

  async function save() {
    form.clear();
    if (!chips!.flush()) return form.fail("networks", "networks_required");
    if (await form.run(() => app.change({ acls: acl ? { update: [a] } : { create: [a] } }))) onclose();
  }
  async function remove() {
    if (!(await confirm.ask({ title: t("acl.delete_title", { name: acl!.name }), action: t("common.delete"), danger: true }))) return;
    if (await form.run(() => app.change({ acls: { delete: [acl!.id] } }, t("common.deleted")))) onclose();
  }
  let actions = $derived<Action[]>(acl ? [{ id: "delete", label: t("common.delete"), icon: Trash2, danger: true, run: remove }] : []);
</script>

<Dialog title={acl ? acl.name : t("acl.create")} size="m" {actions} submit={acl ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  <div class="cols">
    <Field label={t("common.name")} error={form.errors.name}>{#snippet children(id)}<input {id} class="input" maxlength="200" data-autofocus bind:value={a.name} oninput={change} />{/snippet}</Field>
    <Field label={t("acl.action")} error={form.errors.action}>{#snippet children(id)}<Select {id} bind:value={a.action} onchange={change} options={kinds.map((k) => ({ value: k, label: t(`acl.actions.${k}`) }))} />{/snippet}</Field>
  </div>
  <Field label={t("terms.networks")} error={form.errors.networks}>{#snippet children(id)}<Chips {id} bind:this={chips} bind:values={a.networks} clean={cleanNetwork} placeholder="192.0.2.0/24" onchange={change} />{/snippet}</Field>
  <Field label={t("common.description")}>{#snippet children(id)}<input {id} class="input" maxlength="200" bind:value={a.description} oninput={change} />{/snippet}</Field>
  <Check label={t("common.enabled")} bind:checked={a.enabled} onchange={change} />
</Dialog>
