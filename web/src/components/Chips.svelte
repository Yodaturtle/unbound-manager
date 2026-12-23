<script lang="ts">
  import X from "@lucide/svelte/icons/x";
  import { t } from "../lib/i18n.svelte";
  import Suggest, { type SuggestionGroup } from "./Suggest.svelte";

  // A list of short values. Enter, comma, space or leaving the field adds one.
  interface Props {
    id?: string;
    values: string[];
    groups?: SuggestionGroup[];
    placeholder?: string;
    label?: string;
    /** Returns the canonical value, or an empty text if it is not valid. */
    clean?: (raw: string) => string;
    onchange?: () => void;
  }
  let { id, values = $bindable(), groups = [], placeholder = "", label, clean = (s) => s.trim(), onchange }: Props = $props();

  let draft = $state("");
  let invalid = $state(false);
  let open = $derived(groups.map((g) => ({ ...g, items: g.items.filter((i) => !values.includes(i.value)) })));

  function add() {
    // A picked or completely typed value may contain separators.
    const parts = clean(draft) ? [draft] : draft.split(/[\s,;]+/).filter(Boolean);
    const next = [...values];
    const wrong: string[] = [];
    for (const p of parts) {
      const v = clean(p);
      if (!v) wrong.push(p);
      else if (!next.includes(v)) next.push(v);
    }
    if (next.length !== values.length) {
      values = next;
      onchange?.();
    }
    draft = wrong.join(" ");
    invalid = wrong.length > 0;
  }
  /** Takes over a value that has not been confirmed yet. */
  export function flush(): boolean {
    add();
    return !invalid;
  }
</script>

<div class={["chips-field", { bad: invalid }]}>
  <Suggest {id} bind:value={draft} groups={open} {placeholder} {label} onpick={add} onenter={add} onblur={add}
    oninput={() => { invalid = false; if (/[\s,;]$/.test(draft) && clean(draft.slice(0, -1))) { draft = draft.slice(0, -1); add(); } }} />
  {#if invalid}<span class="field-error" role="alert">{t("chips.invalid", { value: draft })}</span>{/if}
  {#if values.length > 0}
    <div class="chips">
      {#each values as v (v)}
        <span class="chip mono"><span class="ellipsis" title={v}>{v}</span><button type="button" aria-label={t("chips.remove", { value: v })} title={t("chips.remove", { value: v })} onclick={() => { values = values.filter((x) => x !== v); onchange?.(); }}><X size={13} /></button></span>
      {/each}
    </div>
  {/if}
</div>

<style>
  .chips-field { display: grid; gap: .4rem; min-width: 0; }
  .chip button { display: grid; place-items: center; border: 0; background: none; padding: 0; color: var(--muted); }
  .chip button:hover { color: var(--bad); }
</style>
