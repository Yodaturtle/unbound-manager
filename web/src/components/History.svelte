<script lang="ts">
  import { clock, number, t } from "../lib/i18n.svelte";
  import type { Stats } from "../lib/types";

  // Queries per interval; the blocked part stands at the bottom of each bar.
  let { history }: { history: Stats["history"] } = $props();
  let width = $state(600);
  let hover = $state(-1);
  const height = 190;
  const left = 44;
  const bottom = 22;
  const top = 8;
  let peak = $derived.by(() => {
    const max = Math.max(4, ...history.map((h) => h.total));
    const step = 10 ** Math.floor(Math.log10(max));
    return Math.ceil(max / step) * step;
  });
  let slot = $derived((width - left) / Math.max(1, history.length));
  let bar = $derived(Math.max(1, Math.min(18, slot - 2)));
  const y = (v: number) => top + (height - top - bottom) * (1 - v / peak);
  let every = $derived(Math.max(1, Math.ceil(history.length / Math.max(2, Math.floor(width / 90)))));
  let shown = $derived(history[hover] ?? null);
</script>

<div bind:clientWidth={width}>
  <div class="legend">
    <span><i></i>{t("stats.queries")}{#if shown}: {number(shown.total)}{/if}</span>
    <span><i class="b"></i>{t("stats.blocked")}{#if shown}: {number(shown.blocked)}{/if}</span>
    {#if shown}<span>{clock(shown.time)}</span>{/if}
  </div>
  <svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-label={t("stats.history")}>
    {#each [0, 0.5, 1] as f (f)}
      <line class="grid" x1={left} x2={width} y1={y(peak * f)} y2={y(peak * f)} />
      <text x={left - 8} y={y(peak * f) + 4} text-anchor="end">{number(peak * f)}</text>
    {/each}
    {#each history as h, i (h.time)}
      {const x = $derived(left + i * slot + (slot - bar) / 2)}
      <rect class="total" {x} width={bar} y={y(h.total)} height={y(0) - y(h.total)} rx="1.5" />
      {#if h.blocked > 0}<rect class="blocked" {x} width={bar} y={y(h.blocked)} height={y(0) - y(h.blocked)} rx="1.5" />{/if}
      {#if i % every === 0}<text x={left + i * slot + slot / 2} y={height - 5} text-anchor="middle">{clock(h.time)}</text>{/if}
    {/each}
    {#each history as h, i (h.time)}
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <rect class="hit" x={left + i * slot} width={slot} y={top} height={height - top - bottom} fill="transparent" onmouseenter={() => (hover = i)} onmouseleave={() => (hover = -1)} />
    {/each}
  </svg>
</div>
