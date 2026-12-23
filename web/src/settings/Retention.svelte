<script lang="ts">
  import Check from "../components/Check.svelte";
  import Field from "../components/Field.svelte";
  import Note from "../components/Note.svelte";
  import SettingsBar from "../components/SettingsBar.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { confirm, Form, toasts } from "../lib/ui.svelte";

  const all = ["changes", "logins", "stats", "serviceLog"];
  let v = $state<Record<string, number> | null>(null);
  let stored = $state<Record<string, number>>({});
  let keys = $derived(all.filter((k) => k === "changes" || k === "logins" || app.session?.resolverAvailable));
  const form = new Form(all);
  let dirty = $derived(!!v && keys.some((k) => Number(v![k]) !== stored[k]));
  async function load() { stored = await api.get("/settings/retention"); v = { ...stored }; }
  $effect(() => { load().catch((e) => toasts.error(e)); });
  async function save() {
    const shorter = keys.filter((k) => v![k] !== 0 && (stored[k] === 0 || v![k] < stored[k]));
    if (shorter.length > 0 && !(await confirm.ask({ title: t("retention.shorter_title"), text: t("retention.shorter_text"), items: shorter.map((k) => t(`retention.${k}`)), action: t("common.save"), danger: true }))) return;
    if (await form.run(() => api.put("/settings/retention", Object.fromEntries(keys.map((k) => [k, Number(v![k])]))))) { toasts.add(t("common.saved")); await load(); }
  }
</script>

{#if v}
  <div class="stack">
    <SettingsBar {dirty} busy={form.busy} onsave={save} onreset={() => { v = { ...stored }; form.clear(); }} />
    {#if form.general}<Note tone="bad">{form.general}</Note>{/if}
    <div class="grid-2">
      {#each keys as k (k)}
        <section class="card form">
          <h2>{t(`retention.${k}`)}</h2>
          <Check label={t("retention.forever")} checked={v[k] === 0} onchange={(on) => (v![k] = on ? 0 : stored[k] || 90)} />
          {#if v[k] !== 0}<Field label={t("retention.period")} error={form.errors[k]}>{#snippet children(id)}<div class="with-unit"><input {id} class="input" type="number" min="1" max="36500" bind:value={v![k]} /><span class="unit">{t("unit.days")}</span></div>{/snippet}</Field>{/if}
        </section>
      {/each}
    </div>
  </div>
{/if}
