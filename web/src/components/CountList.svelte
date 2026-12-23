<script lang="ts">
  import { number, t } from "../lib/i18n.svelte";
  import type { Count } from "../lib/types";
  let { title, items }: { title: string; items: Count[] } = $props();
  let max = $derived(Math.max(1, ...items.map((i) => i.count)));
</script>

<section class="card">
  <h2>{title}</h2>
  {#each items.slice(0, 10) as i (i.name)}
    <div class="row"><span class="ellipsis" title={i.list ? `${i.name} (${i.list})` : i.name}>{i.name}</span><b>{number(i.count)}</b><i style:width="{(i.count / max) * 100}%"></i></div>
  {:else}<p class="muted small">{t("stats.none")}</p>{/each}
</section>

<style>
  .row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: .1rem 1rem; padding: .3rem 0; font-size: 13px; }
  b { font-weight: 600; font-variant-numeric: tabular-nums; }
  i { grid-column: 1 / -1; height: 3px; border-radius: 2px; background: var(--accent); min-width: 2px; }
</style>
