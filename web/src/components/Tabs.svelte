<script lang="ts">
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import { t } from "../lib/i18n.svelte";
  import { fitting } from "../lib/overflow.svelte";
  import Menu from "./Menu.svelte";

  export interface Tab { id: string; label: string; count?: number }
  let { tabs, active, onselect, label }: { tabs: Tab[]; active: string; onselect: (id: string) => void; label: string } = $props();

  let width = $state(0);
  let measure = $state<HTMLElement>();
  let more = $state<HTMLElement>();
  let open = $state(false);
  let widths = $state<number[]>([]);

  $effect(() => {
    const labels = tabs.map((x) => `${x.label}${x.count}`).join();
    if (!measure || width === 0 || labels === undefined) return;
    const all = [...measure.children].map((c) => (c as HTMLElement).offsetWidth);
    widths = all;
  });

  let index = $derived(tabs.findIndex((x) => x.id === active));
  // The active tab always stays visible.
  let order = $derived([index, ...tabs.keys()].filter((x, i, list) => x >= 0 && list.indexOf(x) === i));
  let fit = $derived(widths.length === tabs.length + 1 ? fitting(order.map((i) => widths[i]), widths.at(-1)!, 2.4, width) : tabs.length);
  let shown = $derived.by(() => {
    const visible = new Set(order.slice(0, Math.max(fit, 1)));
    return tabs.filter((_, i) => visible.has(i));
  });
  let rest = $derived(tabs.filter((x) => !shown.includes(x)));

  function key(e: KeyboardEvent) {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = tabs[(index + step + tabs.length) % tabs.length];
    onselect(next.id);
    const list = e.currentTarget as HTMLElement;
    requestAnimationFrame(() => list.querySelector<HTMLElement>('[aria-selected="true"]')?.focus());
  }
</script>

<div class="tabs" bind:clientWidth={width}>
  <div class="bar-measure" aria-hidden="true" bind:this={measure}>
    {#each tabs as tab (tab.id)}<span class="tab active">{tab.label}{#if tab.count !== undefined}<span class="count">{tab.count}</span>{/if}</span>{/each}
    <span class="tab">{t("common.more")}<ChevronDown class="icon" /></span>
  </div>
  <div class="tab-list" role="tablist" tabindex="-1" aria-label={label} onkeydown={key}>
  {#each shown as tab (tab.id)}
    <button type="button" role="tab" class={["tab", { active: tab.id === active }]} aria-selected={tab.id === active} tabindex={tab.id === active ? 0 : -1} onclick={() => onselect(tab.id)}>
      {tab.label}{#if tab.count !== undefined}<span class="count">{tab.count}</span>{/if}
    </button>
  {/each}
  </div>
  {#if rest.length > 0}
    <button type="button" class="tab" bind:this={more} aria-haspopup="menu" aria-expanded={open} aria-label={t("common.more")} onclick={() => (open = !open)}>
      {#if fit <= 1}…{:else}{t("common.more")}<ChevronDown class="icon" />{/if}
    </button>
  {/if}
</div>
{#if open && more}
  <Menu anchor={more} onclose={() => (open = false)} actions={rest.map((x) => ({ id: x.id, label: x.label, run: () => onselect(x.id) }))} />
{/if}
