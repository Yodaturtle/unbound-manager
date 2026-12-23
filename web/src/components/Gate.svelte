<script lang="ts">
  import type { Snippet } from "svelte";
  import { app } from "../lib/app.svelte";
  import { languages } from "../lib/i18n.svelte";
  let { title, children }: { title: string; children: Snippet } = $props();
</script>

<main class="gate">
  <div class="gate-card">
    <div class="gate-brand"><img src="/logo.svg" alt="" /><div><h1>{app.session?.instance ?? ""}</h1><span class="muted">{title}</span></div></div>
    {@render children()}
    <div class="gate-foot">
      <span>{app.session?.product} {app.session?.version}</span>
      <span>{#each languages as l (l.value)}{#if l.value !== app.language}<button type="button" class="btn quiet tiny" lang={l.value} onclick={() => void app.setLanguage(l.value)}>{l.label}</button>{/if}{/each}</span>
    </div>
  </div>
</main>
