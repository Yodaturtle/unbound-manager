<script lang="ts">
  import { t } from "../lib/i18n.svelte";
  import Badge from "./Badge.svelte";
  // A stored secret is never shown again; it can only be replaced.
  let { id, value = $bindable(), stored, env = false }: { id?: string; value: string; stored: boolean; env?: boolean } = $props();
  let replace = $state(false);
</script>

{#if env}<div class="secret-row"><Badge label={t("common.from_environment")} /></div>
{:else if stored && !replace}<div class="secret-row"><Badge tone="ok" label={t("common.stored")} /><button type="button" class="btn tiny" onclick={() => (replace = true)}>{t("common.replace")}</button></div>
{:else}
  <div class="line-row"><input {id} class="input mono" type="password" autocomplete="off" bind:value />{#if stored}<button type="button" class="btn quiet" onclick={() => { replace = false; value = ""; }}>{t("common.cancel")}</button>{/if}</div>
{/if}
