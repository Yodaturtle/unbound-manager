<script module lang="ts">
  export interface Column<T> {
    id: string;
    label: string;
    /** Used for sorting, searching and as text of the cell. */
    value: (row: T) => string | number;
    /** Different sort key, for example for addresses. */
    sort?: (row: T) => string | number;
    /** Starts with the highest value, for example the newest entry. */
    descending?: boolean;
    width?: string;
    mono?: boolean;
    name?: boolean;
    wrap?: boolean;
    /** Hides the column on medium or small screens. */
    hide?: "m" | "s";
  }
</script>

<script lang="ts" generics="T">
  import type { Snippet } from "svelte";
  import ArrowDown from "@lucide/svelte/icons/arrow-down";
  import ArrowUp from "@lucide/svelte/icons/arrow-up";
  import ChevronLeft from "@lucide/svelte/icons/chevron-left";
  import ChevronRight from "@lucide/svelte/icons/chevron-right";
  import SearchIcon from "@lucide/svelte/icons/search";
  import { number, t } from "../lib/i18n.svelte";
  import { recall, remember, type Action } from "../lib/ui.svelte";
  import ActionBar from "./ActionBar.svelte";

  interface Props {
    id: string;
    rows: T[];
    columns: Column<T>[];
    key: (row: T) => string;
    empty: string;
    onrow?: (row: T) => void;
    off?: (row: T) => boolean;
    /** Shows checkboxes. The selection belongs to the caller. */
    selected?: string[];
    pickable?: (row: T) => boolean;
    actions?: Action[];
    search?: boolean;
    searchText?: (row: T) => string;
    filters?: Snippet;
    cell?: Snippet<[T, Column<T>]>;
    pageSize?: number;
  }
  let { id, rows, columns, key, empty, onrow, off, selected = $bindable(), pickable = () => true, actions = [], search = true, searchText, filters, cell, pageSize = 100 }: Props = $props();

  let query = $state("");
  // svelte-ignore state_referenced_locally
  const stored = recall(`sort.${id}`, "").split(":");
  // svelte-ignore state_referenced_locally
  let sortId = $state(columns.some((c) => c.id === stored[0]) ? stored[0] : (columns[0]?.id ?? ""));
  // svelte-ignore state_referenced_locally
  let descending = $state(columns.some((c) => c.id === stored[0]) ? stored[1] === "desc" : !!columns[0]?.descending);
  let page = $state(0);
  let anchor = -1;

  let found = $derived.by(() => {
    const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (words.length === 0) return rows;
    return rows.filter((r) => {
      const text = `${columns.map((c) => c.value(r)).join(" ")} ${searchText?.(r) ?? ""}`.toLowerCase();
      return words.every((w) => text.includes(w));
    });
  });
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  let sorted = $derived.by(() => {
    const c = columns.find((x) => x.id === sortId);
    if (!c) return found;
    const get = c.sort ?? c.value;
    const dir = descending ? -1 : 1;
    return [...found].sort((a, b) => {
      const x = get(a);
      const y = get(b);
      return dir * (typeof x === "number" && typeof y === "number" ? x - y : collator.compare(String(x), String(y)));
    });
  });
  let last = $derived(Math.max(0, Math.ceil(sorted.length / pageSize) - 1));
  let at = $derived(Math.min(page, last));
  let shown = $derived(sorted.slice(at * pageSize, (at + 1) * pageSize));
  let choosable = $derived(sorted.filter(pickable));
  let allPicked = $derived(!!selected && choosable.length > 0 && choosable.every((r) => selected!.includes(key(r))));

  // Entries that no longer exist leave the selection.
  $effect(() => {
    if (!selected || selected.length === 0) return;
    const known = new Set(rows.map(key));
    if (selected.some((k) => !known.has(k))) selected = selected.filter((k) => known.has(k));
  });

  function sortBy(c: Column<T>) {
    if (sortId === c.id) descending = !descending;
    else { sortId = c.id; descending = !!c.descending; }
    remember(`sort.${id}`, `${sortId}:${descending ? "desc" : "asc"}`);
  }
  function pick(index: number, e: MouseEvent) {
    const k = key(shown[index]);
    const on = !selected!.includes(k);
    const range = e.shiftKey && anchor >= 0 ? shown.slice(Math.min(anchor, index), Math.max(anchor, index) + 1).filter(pickable).map(key) : [k];
    selected = on ? [...new Set([...selected!, ...range])] : selected!.filter((x) => !range.includes(x));
    anchor = index;
  }
  function click(e: MouseEvent, row: T) {
    if ((e.target as Element).closest("button, a, input, label") || getSelection()?.toString()) return;
    onrow?.(row);
  }
</script>

{#if search || filters || actions.length > 0}
  <div class="tools">
    {#if search}
      <div class="search">
        <SearchIcon class="icon" />
        <input type="search" bind:value={query} placeholder={t("common.search")} aria-label={t("common.search")} oninput={() => (page = 0)} onkeydown={(e) => { if (e.key === "Escape" && query) { query = ""; e.stopPropagation(); e.preventDefault(); } }} />
      </div>
    {/if}
    {@render filters?.()}
    {#if actions.length > 0}<ActionBar {actions} end />{/if}
  </div>
{/if}
{#if rows.length === 0 || sorted.length === 0}
  <div class="empty">{rows.length === 0 ? empty : t("common.no_match")}</div>
{:else}
  <div class="table-box">
    <table>
      <thead>
        <tr>
          {#if selected}
            <th class="pick"><input type="checkbox" aria-label={t("common.select_all")} checked={allPicked} indeterminate={!allPicked && selected.length > 0} onclick={() => (selected = allPicked ? [] : choosable.map(key))} /></th>
          {/if}
          {#each columns as c (c.id)}
            <th class={c.hide ? `hide-${c.hide}` : ""} style:width={c.width} aria-sort={sortId === c.id ? (descending ? "descending" : "ascending") : undefined}>
              <button type="button" onclick={() => sortBy(c)}>{c.label}{#if sortId === c.id}{#if descending}<ArrowDown size={13} />{:else}<ArrowUp size={13} />{/if}{/if}</button>
            </th>
          {/each}
        </tr>
      </thead>
      <tbody>
        {#each shown as row, i (key(row))}
          <tr class={{ click: !!onrow, off: off?.(row) }} tabindex={onrow ? 0 : undefined} onclick={(e) => click(e, row)} onkeydown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) onrow?.(row); }}>
            {#if selected}
              <td class="pick"><input type="checkbox" aria-label={t("common.select_row", { name: String(columns[0].value(row)) })} checked={selected.includes(key(row))} disabled={!pickable(row)} onclick={(e) => pick(i, e)} /></td>
            {/if}
            {#each columns as c (c.id)}
              <td class={[c.hide && `hide-${c.hide}`, c.mono && "mono", c.name && "name-cell", c.wrap && "wrap"]} title={cell ? undefined : String(c.value(row))}>
                {#if cell}{@render cell(row, c)}{:else}{c.value(row)}{/if}
              </td>
            {/each}
          </tr>
        {/each}
      </tbody>
    </table>
    {#if sorted.length > pageSize}
      <div class="pager">
        {t("common.range", { from: number(at * pageSize + 1), to: number(Math.min(sorted.length, (at + 1) * pageSize)), total: number(sorted.length) })}
        <button type="button" class="btn tiny square" aria-label={t("common.previous")} disabled={at === 0} onclick={() => (page = at - 1)}><ChevronLeft class="icon" /></button>
        <button type="button" class="btn tiny square" aria-label={t("common.next")} disabled={at === last} onclick={() => (page = at + 1)}><ChevronRight class="icon" /></button>
      </div>
    {/if}
  </div>
{/if}
