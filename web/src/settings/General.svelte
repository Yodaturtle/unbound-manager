<script lang="ts">
  import Field from "../components/Field.svelte";
  import Note from "../components/Note.svelte";
  import Select from "../components/Select.svelte";
  import SettingsBar from "../components/SettingsBar.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { languages, t } from "../lib/i18n.svelte";
  import { Form, toasts } from "../lib/ui.svelte";

  interface Values { instance: string; language: string; accent: string; publicUrl: string; publicUrlEnv: boolean; defaultTtl: number; idleHours: number; maxHours: number; keyGenerated: boolean }
  let v = $state<Values | null>(null);
  let stored = $state("");
  const form = new Form(["instance", "publicUrl", "defaultTtl", "idleHours", "accent", "language"]);
  let dirty = $derived(v !== null && JSON.stringify(v) !== stored);
  async function load() { v = await api.get<Values>("/settings/general"); stored = JSON.stringify(v); }
  $effect(() => { load().catch((e) => toasts.error(e)); });
  async function save() {
    const { instance, language, accent, publicUrl, defaultTtl, idleHours } = v!;
    if (await form.run(() => api.put("/settings/general", { instance, language, accent, publicUrl, defaultTtl: Number(defaultTtl), idleHours: Number(idleHours) }))) {
      toasts.add(t("common.saved"));
      await load();
      await app.loadSession();
    }
  }
</script>

{#if v}
  <div class="stack">
    <SettingsBar {dirty} busy={form.busy} onsave={save} onreset={() => { v = JSON.parse(stored); form.clear(); }} />
    {#if form.general}<Note tone="bad">{form.general}</Note>{/if}
    <div class="grid-2">
      <section class="card form">
        <h2>{t("general.appearance")}</h2>
        <Field label={t("general.instance")} error={form.errors.instance}>{#snippet children(id)}<input {id} class="input" maxlength="60" bind:value={v!.instance} />{/snippet}</Field>
        <Field label={t("general.language")}>{#snippet children(id)}<Select {id} bind:value={v!.language} options={languages} />{/snippet}</Field>
        <Field label={t("general.accent")}>{#snippet children(id)}<Select {id} bind:value={v!.accent} options={["", "blue", "green", "teal", "violet", "red"].map((x) => ({ value: x, label: t(`general.accents.${x || "orange"}`) }))} />{/snippet}</Field>
      </section>
      <section class="card form">
        <h2>{t("general.operation")}</h2>
        <Field label={t("general.public_url")} error={form.errors.publicUrl}>{#snippet children(id)}<input {id} class="input" bind:value={v!.publicUrl} disabled={v!.publicUrlEnv} placeholder="https://dns.example.com" autocomplete="off" />{/snippet}</Field>
        {#if v.publicUrlEnv}<p class="muted small">{t("common.from_environment")}</p>{/if}
        <div class="cols">
          <Field label={t("general.default_ttl")} error={form.errors.defaultTtl}>{#snippet children(id)}<div class="with-unit"><input {id} class="input" type="number" min="0" bind:value={v!.defaultTtl} /><span class="unit">{t("unit.seconds")}</span></div>{/snippet}</Field>
          <Field label={t("general.idle")} error={form.errors.idleHours}>{#snippet children(id)}<div class="with-unit"><input {id} class="input" type="number" min="1" max="720" bind:value={v!.idleHours} /><span class="unit">{t("unit.hours")}</span></div>{/snippet}</Field>
        </div>
        {#if v.keyGenerated}<Note tone="plain">{t("general.key_generated")}</Note>{/if}
      </section>
    </div>
  </div>
{/if}
