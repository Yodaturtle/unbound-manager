<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Check from "../components/Check.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import TtlField from "../components/TtlField.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { Changes, Zone } from "../lib/types";
  import { Form, type Action } from "../lib/ui.svelte";
  import { deleteZones } from "./zones";

  let { zone = null, onclose, ondone }: { zone?: Zone | null; onclose: () => void; ondone?: (name: string | null) => void } = $props();

  // svelte-ignore state_referenced_locally
  let name = $state(zone?.name ?? "");
  // svelte-ignore state_referenced_locally
  let description = $state(zone?.description ?? "");
  // svelte-ignore state_referenced_locally
  let ttl = $state<number | null>(zone?.defaultTtl ?? null);
  // svelte-ignore state_referenced_locally
  let exclusive = $state(zone?.exclusive ?? false);
  let dirty = $state(false);
  const form = new Form(["name", "defaultTtl"]);
  const change = () => { dirty = true; };

  async function save() {
    const next = name.trim().toLowerCase().replace(/\.+$/, "");
    if (!next) return form.fail("name", "required");
    const value = { name: next, description: description.trim(), defaultTtl: ttl, exclusive };
    const changes: Changes = { zones: zone ? { rename: next === zone.name ? [] : [{ from: zone.name, to: next }], update: [value] } : { create: [value] } };
    if (await form.run(() => app.change(changes))) { ondone?.(next); onclose(); }
  }
  let actions = $derived<Action[]>(zone ? [{ id: "delete", label: t("common.delete"), icon: Trash2, danger: true, run: async () => { if (await deleteZones([zone.name])) { ondone?.(null); onclose(); } } }] : []);
</script>

<Dialog title={zone ? zone.name : t("zone.create")} {actions} submit={zone ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  <Field label={t("common.name")} error={form.errors.name}>
    {#snippet children(id)}<input {id} class="input" bind:value={name} data-autofocus autocomplete="off" spellcheck="false" placeholder="home.example.org" oninput={change} />{/snippet}
  </Field>
  <Field label={t("common.description")}>
    {#snippet children(id)}<input {id} class="input" maxlength="200" bind:value={description} oninput={change} />{/snippet}
  </Field>
  <TtlField bind:value={ttl} fallback={app.state.defaultTtl} error={form.errors.defaultTtl} onchange={change} />
  {#if app.state.backend === "resolver"}<Check label={t("zone.exclusive")} bind:checked={exclusive} onchange={change} />{/if}
</Dialog>
