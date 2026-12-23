<script module lang="ts">
  export interface Suggestion {
    key: string;
    label: string;
    detail?: string;
    value: string;
    /** Additional text that the search considers. */
    search?: string;
  }
  export interface SuggestionGroup { label: string; items: Suggestion[] }
</script>

<script lang="ts">
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import { float } from "../lib/float";
  import { t } from "../lib/i18n.svelte";

  // An input with a searchable list. Typing filters the entries by name and
  // value; the name that belongs to a value follows it as a quiet label.
  interface Props {
    id?: string;
    value: string;
    groups: SuggestionGroup[];
    /** Name shown behind the value. It is not part of the value. */
    ghost?: string;
    placeholder?: string;
    label?: string;
    mono?: boolean;
    disabled?: boolean;
    autofocus?: boolean;
    onpick?: (item: Suggestion) => void;
    oninput?: () => void;
    /** Called for Enter without a selected entry, instead of submitting. */
    onenter?: () => void;
    onblur?: () => void;
  }
  let { id, value = $bindable(), groups, ghost = "", placeholder = "", label, mono = false, disabled = false, autofocus = false, onpick, oninput, onenter, onblur }: Props = $props();

  let open = $state(false);
  let typed = $state(false);
  let current = $state(-1);
  let box = $state<HTMLElement>();
  let input = $state<HTMLInputElement>();
  let list = $state<HTMLElement>();
  const listId = $props.id();

  const limit = 60;
  let filtered = $derived.by(() => {
    const needle = typed ? value.trim().toLowerCase() : "";
    const words = needle.split(/\s+/).filter(Boolean);
    return groups
      .map((g) => ({
        label: g.label,
        items: g.items.filter((i) => {
          const text = `${i.label} ${i.detail ?? ""} ${i.value} ${i.search ?? ""}`.toLowerCase();
          return words.every((w) => text.includes(w));
        }).slice(0, limit),
      }))
      .filter((g) => g.items.length > 0);
  });
  let flat = $derived(filtered.flatMap((g) => g.items));
  let total = $derived(groups.reduce((n, g) => n + g.items.length, 0));

  function show(all: boolean) {
    if (disabled || total === 0) return;
    typed = !all;
    current = -1;
    open = true;
  }
  function pick(item: Suggestion) {
    value = item.value;
    open = false;
    onpick?.(item);
    input?.focus();
  }
  function move(step: number) {
    if (!open) return show(true);
    if (flat.length === 0) return;
    current = (current + step + flat.length) % flat.length;
    requestAnimationFrame(() => list?.querySelector(".current")?.scrollIntoView({ block: "nearest" }));
  }
  function key(e: KeyboardEvent) {
    if (e.key === "ArrowDown") move(1);
    else if (e.key === "ArrowUp") move(-1);
    else if (e.key === "Enter" && open && current >= 0) pick(flat[current]);
    else if (e.key === "Enter" && onenter) { open = false; onenter(); }
    else if (e.key === "Escape" && open) { open = false; e.stopPropagation(); }
    else {
      if (e.key === "Tab" || e.key === "Enter") open = false;
      return;
    }
    e.preventDefault();
  }
</script>

<div class="suggest" bind:this={box}>
  <input
    {id}
    bind:this={input}
    bind:value
    class={["input", { mono }]}
    {placeholder}
    {disabled}
    aria-label={label}
    role="combobox"
    aria-expanded={open}
    aria-controls={open ? listId : undefined}
    aria-autocomplete="list"
    aria-activedescendant={open && current >= 0 ? `${listId}-${current}` : undefined}
    autocomplete="off"
    spellcheck="false"
    data-autofocus={autofocus ? "" : undefined}
    oninput={() => { show(false); oninput?.(); }}
    onclick={() => { if (!open && value === "") show(true); }}
    onkeydown={key}
    onblur={(e) => { if (!list?.contains(e.relatedTarget as Node)) { open = false; onblur?.(); } }}
  />
  {#if ghost && value}
    <div class={["ghost", { mono }]} aria-hidden="true"><span>{value}</span><i>{ghost}</i></div>
  {/if}
  {#if total > 0}
    <button type="button" class="arrow" tabindex="-1" {disabled} aria-label={t("suggest.open")} title={t("suggest.open")} onpointerdown={(e) => e.preventDefault()} onclick={() => { if (open) open = false; else { show(true); input?.focus(); } }}>
      <ChevronDown class="icon" />
    </button>
  {/if}
</div>
{#if open && box && (flat.length > 0 || typed === false)}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="float" id={listId} role="listbox" tabindex="-1" bind:this={list} {@attach float({ anchor: box, onclose: () => (open = false), match: true })} onpointerdown={(e) => e.preventDefault()}>
    {#each filtered as g (g.label)}
      {#if g.label}<div class="options-group">{g.label}</div>{/if}
      {#each g.items as item (item.key)}
        {const i = $derived(flat.indexOf(item))}
        <button type="button" id="{listId}-{i}" role="option" aria-selected={i === current} tabindex="-1" class={["option", { current: i === current }]} onmousemove={() => (current = i)} onclick={() => pick(item)}>
          <span class="name ellipsis" title={item.label}>{item.label}</span>
          {#if item.detail}<span class="detail mono ellipsis" title={item.detail}>{item.detail}</span>{/if}
        </button>
      {/each}
    {/each}
  </div>
{/if}

<style>
  .suggest { position: relative; min-width: 0; }
  .suggest .input { padding-right: 2.3rem; }
  .arrow { position: absolute; inset: 1px 1px 1px auto; width: 32px; display: grid; place-items: center; border: 0; border-radius: 0 5px 5px 0; background: none; color: var(--muted); }
  .arrow:hover:not(:disabled) { color: var(--accent); }
  .ghost { position: absolute; inset: 0 2.3rem 0 0; padding: 0 0 0 calc(.65rem + 1px); line-height: 34px; font-size: 13.5px; white-space: pre; overflow: hidden; pointer-events: none; text-overflow: ellipsis; }
  .ghost span { visibility: hidden; }
  .ghost i { font-style: normal; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 12.5px; color: var(--muted); padding-left: .7rem; }
</style>
