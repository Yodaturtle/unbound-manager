<script lang="ts">
  import { t } from "../lib/i18n.svelte";
  import Check from "./Check.svelte";
  import Field from "./Field.svelte";

  // An individual lifetime appears only after ticking the box.
  let { value = $bindable(), fallback, error = "", onchange }: { value: number | null; fallback: number; error?: string; onchange?: () => void } = $props();
  let own = $derived(value !== null);
</script>

<div class="stack-tight">
  <Check label={t("ttl.individual")} checked={own} onchange={(on) => { value = on ? fallback : null; onchange?.(); }} />
  {#if own}
    <Field label={t("ttl.label")} {error}>
      {#snippet children(id)}
        <div class="with-unit"><input {id} class="input" type="number" min="0" bind:value oninput={() => { if (value === null || Number.isNaN(value)) value = 0; onchange?.(); }} /><span class="unit">{t("unit.seconds")}</span></div>
      {/snippet}
    </Field>
  {/if}
</div>

<style>.stack-tight { display: grid; gap: .5rem; }</style>
