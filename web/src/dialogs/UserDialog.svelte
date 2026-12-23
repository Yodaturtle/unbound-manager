<script lang="ts">
  import Check from "../components/Check.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Note from "../components/Note.svelte";
  import Select from "../components/Select.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { User } from "../lib/types";
  import { Form, toasts } from "../lib/ui.svelte";

  let { user = null, onclose }: { user?: User | null; onclose: () => void } = $props();
  // svelte-ignore state_referenced_locally
  let u = $state({ id: user?.id ?? 0, username: user?.username ?? "", displayName: user?.displayName ?? "", email: user?.email ?? "", role: user?.role ?? "viewer", emergency: user?.emergency ?? false, disabled: user?.disabled ?? false });
  let setPassword = $state(false);
  let password = $state("");
  let dirty = $state(false);
  const form = new Form(["username", "displayName", "email", "role", "password", "emergency"]);
  const change = () => { dirty = true; };
  let locked = $derived(!!user?.external);
  let own = $derived(user?.id === app.session?.user?.id);
  async function save() {
    if (await form.run(() => api.post("/users", { ...u, password: !user || setPassword ? password : "" }))) { toasts.add(t("common.saved")); onclose(); }
  }
</script>

<Dialog title={user ? user.username : t("user.create")} size="m" submit={user ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  {#if locked}<Note tone="plain">{t("user.managed", { name: app.session?.provider?.name ?? t("user.external") })}</Note>{/if}
  <div class="cols">
    <Field label={t("user.username")} error={form.errors.username}>{#snippet children(id)}<input {id} class="input" disabled={locked} data-autofocus autocomplete="off" bind:value={u.username} oninput={change} />{/snippet}</Field>
    <Field label={t("user.name")} error={form.errors.displayName}>{#snippet children(id)}<input {id} class="input" disabled={locked} autocomplete="off" bind:value={u.displayName} oninput={change} />{/snippet}</Field>
    <Field label={t("user.email")} error={form.errors.email}>{#snippet children(id)}<input {id} class="input" type="email" disabled={locked} autocomplete="off" bind:value={u.email} oninput={change} />{/snippet}</Field>
    <Field label={t("user.role")} error={form.errors.role}>{#snippet children(id)}<Select {id} bind:value={u.role} disabled={locked || own} onchange={change} options={["viewer", "editor", "admin"].map((r) => ({ value: r, label: t(`role.${r}`) }))} />{/snippet}</Field>
  </div>
  {#if !locked}
    {#if user}<Check label={t("user.set_password")} bind:checked={setPassword} onchange={change} />{/if}
    {#if !user || setPassword}<Field label={t("user.password")} error={form.errors.password}>{#snippet children(id)}<input {id} class="input" type="password" autocomplete="new-password" bind:value={password} oninput={change} />{/snippet}</Field>{/if}
    {#if u.role === "admin"}<Check label={t("user.emergency")} bind:checked={u.emergency} onchange={change} />{#if form.errors.emergency}<span class="field-error">{form.errors.emergency}</span>{/if}{/if}
  {/if}
  <Check label={t("user.block")} bind:checked={u.disabled} disabled={own} onchange={change} />
</Dialog>
