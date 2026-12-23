<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Check from "../components/Check.svelte";
  import Chips from "../components/Chips.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Suggest from "../components/Suggest.svelte";
  import { app } from "../lib/app.svelte";
  import { fullName, hostName, splitName, templateNames } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Alias } from "../lib/types";
  import { confirm, Form, type Action } from "../lib/ui.svelte";
  import { targetGroups } from "./targets";

  let { alias = null, zone = "", target: presetTarget = "", onclose }: { alias?: Alias | null; zone?: string; target?: string; onclose: () => void } = $props();

  // svelte-ignore state_referenced_locally
  let names = $state(alias ? [fullName(alias.host, alias.zone)] : []);
  // svelte-ignore state_referenced_locally
  let name = $state(alias ? fullName(alias.host, alias.zone) : "");
  // svelte-ignore state_referenced_locally
  let zoneName = $state(alias?.zone ?? (zone || (app.zoneNames.length === 1 ? app.zoneNames[0] : "")));
  // svelte-ignore state_referenced_locally
  let target = $state(alias?.target ?? presetTarget);
  // svelte-ignore state_referenced_locally
  let enabled = $state(alias?.enabled ?? true);
  // svelte-ignore state_referenced_locally
  let description = $state(alias?.description ?? "");
  let dirty = $state(false);
  let chips = $state<Chips>();
  const form = new Form(["host", "zone", "target"]);
  const change = () => { dirty = true; };

  let zones = $derived([{ label: t("terms.zones"), items: app.state.zones.map((z) => ({ key: z.name, label: z.name, detail: z.description, value: z.name })) }]);
  let resolved = $derived(app.names.find((n) => n.name === target.trim().toLowerCase())?.records.filter((r) => r.type === "A" || r.type === "AAAA") ?? []);

  /** A short name stays short until its zone is known. */
  function clean(raw: string): string {
    const n = raw.trim().toLowerCase().replace(/\.+$/, "");
    if (!hostName.test(n)) return "";
    return n.includes(".") || !zoneName.trim() ? n : fullName(n, zoneName.trim());
  }

  async function save() {
    form.clear();
    if (!target.trim()) form.fail("target", "required");
    const list = (alias ? [name] : chips!.flush() ? names : []).map(clean);
    if (list.length === 0 || list.includes("")) form.fail("host", "invalid_host");
    else if (list.some((n) => !n.includes("."))) form.fail("zone", "required");
    if (form.failed) return;
    const build = (n: string, id = ""): Alias => ({ id, enabled, ...splitName(n, app.zoneNames), target: target.trim().toLowerCase(), description: description.trim(), types: [], values: [], complete: true });
    const changes = alias ? { aliases: { update: [build(list[0], alias.id)] } } : { aliases: { create: list.map((n) => build(n)) } };
    if (await form.run(() => app.change(changes))) onclose();
  }
  async function remove() {
    if (!(await confirm.ask({ title: t("alias.delete_title", { name: fullName(alias!.host, alias!.zone) }), action: t("common.delete"), danger: true }))) return;
    if (await form.run(() => app.change({ aliases: { delete: [alias!.id] } }, t("common.deleted")))) onclose();
  }
  let actions = $derived<Action[]>(alias ? [{ id: "delete", label: t("common.delete"), icon: Trash2, run: remove, danger: true }] : []);
</script>

<Dialog title={alias ? fullName(alias.host, alias.zone) : t("alias.create")} size="m" {actions} submit={alias ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  {#if alias}
    <Field label={t("alias.name")} error={form.errors.host || form.errors.zone}>
      {#snippet children(id)}<input {id} class="input" bind:value={name} data-autofocus autocomplete="off" spellcheck="false" oninput={change} />{/snippet}
    </Field>
  {:else}
    <div class="cols">
      <Field label={t("alias.names")} error={form.errors.host}>
        {#snippet children(id)}<Chips {id} bind:this={chips} bind:values={names} {clean} placeholder={t("record.alias_placeholder")} onchange={change} />{/snippet}
      </Field>
      <Field label={t("terms.zone")} error={form.errors.zone}>
        {#snippet children(id)}<Suggest {id} bind:value={zoneName} groups={zones} placeholder="home.example.org" oninput={change} onpick={change} />{/snippet}
      </Field>
    </div>
  {/if}
  <Field label={t("alias.target")} error={form.errors.target}>
    {#snippet children(id)}<Suggest {id} bind:value={target} groups={targetGroups()} placeholder={t("alias.target_placeholder")} oninput={change} onpick={change} />{/snippet}
  </Field>
  {#if resolved.length > 0}
    <div class="chips">
      {#each resolved as r (r.id)}
        {const label = $derived(templateNames(app.state.templates, r.value))}
        <span class="chip"><span class="mono">{r.value}</span>{#if label}<span class="muted">{label}</span>{/if}</span>
      {/each}
    </div>
  {/if}
  <Field label={t("common.description")}>
    {#snippet children(id)}<input {id} class="input" maxlength="200" bind:value={description} oninput={change} />{/snippet}
  </Field>
  <Check label={t("common.enabled")} bind:checked={enabled} onchange={change} />
</Dialog>
