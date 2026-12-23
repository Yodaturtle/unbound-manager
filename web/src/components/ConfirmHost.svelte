<script lang="ts">
  import { t } from "../lib/i18n.svelte";
  import { confirm } from "../lib/ui.svelte";

  let q = $derived(confirm.current);

  function show(node: HTMLDialogElement) {
    node.showModal();
    node.querySelector<HTMLElement>("[data-start]")?.focus();
    return () => node.close();
  }
</script>

{#if q}
  <dialog class="xs" {@attach show} aria-label={q.title} oncancel={(e) => { e.preventDefault(); q.done(false); }}>
    <div class="dialog-head"><h2>{q.title}</h2></div>
    <div class="dialog-body form">
      {#if q.text}<p>{q.text}</p>{/if}
      {#if q.items?.length}
        <ul class="items">
          {#each q.items.slice(0, 8) as item (item)}<li class="ellipsis mono" title={item}>{item}</li>{/each}
          {#if q.items.length > 8}<li class="muted">{t("common.more_items", { number: q.items.length - 8 })}</li>{/if}
        </ul>
      {/if}
      <div class="bar end">
        <button type="button" class="btn" data-start={q.danger ? "" : undefined} onclick={() => q.done(false)}>{q.dismiss ?? t("common.cancel")}</button>
        <button type="button" class="btn {q.danger ? 'danger' : 'primary'}" data-start={q.danger ? undefined : ""} onclick={() => q.done(true)}>{q.action}</button>
      </div>
    </div>
  </dialog>
{/if}

<style>
  .items { margin: 0; padding: .5rem .8rem; list-style: none; border: 1px solid var(--line); border-radius: var(--radius); background: var(--inner); display: grid; gap: .2rem; }
</style>
