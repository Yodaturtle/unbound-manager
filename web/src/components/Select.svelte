<script lang="ts" generics="T extends string | number">
  import CheckIcon from "@lucide/svelte/icons/check";
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import { float } from "../lib/float";
  import { t } from "../lib/i18n.svelte";

  interface Props {
    id?: string;
    value: T;
    options: { value: T; label: string; detail?: string }[];
    label?: string;
    disabled?: boolean;
    onchange?: (v: T) => void;
  }
  let { id, value = $bindable(), options, label, disabled = false, onchange }: Props = $props();

  let open = $state(false);
  let current = $state(0);
  let search = $state("");
  let button = $state<HTMLElement>();
  let list = $state<HTMLElement>();
  const listId = $props.id();

  let searchable = $derived(options.length > 10);
  let shown = $derived(search ? options.filter((o) => `${o.label} ${o.detail ?? ""}`.toLowerCase().includes(search.toLowerCase())) : options);
  let selected = $derived(options.find((o) => o.value === value));

  function show() {
    search = "";
    current = Math.max(0, options.findIndex((o) => o.value === value));
    open = true;
  }
  $effect(() => {
    if (open) list?.querySelector<HTMLElement>(searchable ? "input" : ".current")?.focus();
  });
  function pick(v: T) {
    open = false;
    button?.focus();
    if (v === value) return;
    value = v;
    onchange?.(v);
  }
  function key(e: KeyboardEvent) {
    if (!open) {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      show();
    } else if (e.key === "ArrowDown") current = Math.min(current + 1, shown.length - 1);
    else if (e.key === "ArrowUp") current = Math.max(current - 1, 0);
    else if ((e.key === "Enter" || (e.key === " " && !searchable)) && shown[current]) pick(shown[current].value);
    else if (e.key === "Escape" || e.key === "Tab") { open = false; button?.focus(); }
    else return;
    e.preventDefault();
    e.stopPropagation();
    requestAnimationFrame(() => list?.querySelector(".current")?.scrollIntoView({ block: "nearest" }));
  }
</script>

<button type="button" {id} class="input select" bind:this={button} {disabled} aria-label={label ? `${label}: ${selected?.label ?? ""}` : undefined} aria-haspopup="listbox" aria-expanded={open} onclick={() => (open ? (open = false) : show())} onkeydown={key}>
  <span class="ellipsis" title={selected?.label}>{selected?.label ?? ""}</span><ChevronDown class="icon" />
</button>
{#if open && button}
  <div class="float" role="listbox" tabindex="-1" id={listId} aria-label={label} bind:this={list} {@attach float({ anchor: button, onclose: () => (open = false), match: true })} onkeydown={key}>
    {#if searchable}<input class="input" type="search" placeholder={t("common.search")} aria-label={t("common.search")} bind:value={search} oninput={() => (current = 0)} />{/if}
    {#each shown as o, i (o.value)}
      <button type="button" role="option" aria-selected={o.value === value} tabindex="-1" class={["option", { current: i === current }]} onmousemove={() => (current = i)} onclick={() => pick(o.value)}>
        <span class="tick">{#if o.value === value}<CheckIcon size={14} />{/if}</span>
        <span class="name ellipsis" title={o.label}>{o.label}</span>
        {#if o.detail}<span class="detail ellipsis">{o.detail}</span>{/if}
      </button>
    {:else}
      <div class="options-empty">{t("common.no_match")}</div>
    {/each}
  </div>
{/if}

<style>
  .select { display: flex; align-items: center; justify-content: space-between; gap: .4rem; text-align: left; padding-right: .5rem; }
  .select :global(.icon) { color: var(--muted); }
</style>
