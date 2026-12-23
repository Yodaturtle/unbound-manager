<script lang="ts">
  import { float } from "../lib/float";
  import type { Action } from "../lib/ui.svelte";

  let { anchor, actions, onclose, align = "end" }: { anchor: HTMLElement; actions: Action[]; onclose: () => void; align?: "start" | "end" } = $props();

  let element = $state<HTMLElement>();
  $effect(() => {
    element?.querySelector<HTMLElement>("button:not(:disabled)")?.focus();
  });
  function key(e: KeyboardEvent) {
    const items = [...element!.querySelectorAll<HTMLElement>("button:not(:disabled)")];
    const i = items.indexOf(document.activeElement as HTMLElement);
    if (e.key === "ArrowDown") items[(i + 1) % items.length]?.focus();
    else if (e.key === "ArrowUp") items[(i - 1 + items.length) % items.length]?.focus();
    else if (e.key === "Escape" || e.key === "Tab") { onclose(); anchor.focus(); }
    else return;
    e.preventDefault();
    e.stopPropagation();
  }
</script>

<div class="float" role="menu" tabindex="-1" bind:this={element} {@attach float({ anchor, onclose, align })} onkeydown={key}>
  {#each actions as a (a.id)}
    <button type="button" role="menuitem" class={["menu-item", { danger: a.danger }]} disabled={a.disabled} onclick={() => { onclose(); a.run(); }}>
      {#if a.icon}<a.icon class="icon" />{/if}{a.label}
    </button>
  {/each}
</div>
