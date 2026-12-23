<script lang="ts">
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import { t } from "../lib/i18n.svelte";
  import { fitting } from "../lib/overflow.svelte";
  import type { Action } from "../lib/ui.svelte";
  import Menu from "./Menu.svelte";

  let { actions, end = false, tiny = false }: { actions: Action[]; end?: boolean; tiny?: boolean } = $props();

  let width = $state(0);
  let measure = $state<HTMLElement>();
  let more = $state<HTMLElement>();
  let open = $state(false);
  let fit = $state(99);
  let natural = $state(0);

  // The primary action stays visible longest, although it is shown last.
  const rank = (a: Action) => (a.primary ? 2 : a.keep ? 1 : 0);
  let order = $derived(actions.map((_, i) => i).sort((a, b) => rank(actions[b]) - rank(actions[a])));

  $effect(() => {
    const labels = actions.map((a) => a.label).join();
    if (!measure || width === 0 || labels === undefined) return;
    const all = [...measure.children].map((c) => (c as HTMLElement).offsetWidth);
    const menu = all.pop()!;
    natural = all.reduce((sum, w) => sum + w + 8, -8);
    fit = fitting(order.map((i) => all[i]), menu, 8, width);
  });

  let visible = $derived(new Set(order.slice(0, fit)));
  let hidden = $derived(actions.filter((_, i) => !visible.has(i)));
</script>

<div class={["bar", { end }]} style:--natural={`${natural}px`} bind:clientWidth={width}>
  <div class="bar-measure" aria-hidden="true" bind:this={measure}>
    {#each actions as a (a.id)}<span class={["btn", { tiny }]}>{#if a.icon}<a.icon class="icon" />{/if}{a.label}</span>{/each}
    <span class={["btn", { tiny }]}>{t("common.more")}<ChevronDown class="icon" /></span>
  </div>
  {#if hidden.length > 0}
    <button type="button" class={["btn", { tiny, square: fit <= 1 }]} bind:this={more} aria-haspopup="menu" aria-expanded={open} aria-label={t("common.more")} onclick={() => (open = !open)}>
      {#if fit <= 1}…{:else}{t("common.more")}<ChevronDown class="icon" />{/if}
    </button>
  {/if}
  {#each actions as a, i (a.id)}
    {#if visible.has(i)}
      <button type="button" class={["btn", { tiny, primary: a.primary, danger: a.danger }]} disabled={a.disabled} onclick={() => a.run()}>
        {#if a.icon}<a.icon class="icon" />{/if}{a.label}
      </button>
    {/if}
  {/each}
</div>
{#if open && more}<Menu anchor={more} actions={hidden} onclose={() => (open = false)} />{/if}
