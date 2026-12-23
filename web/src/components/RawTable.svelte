<script lang="ts">
  import { api, bodyOf } from "../lib/api";
  import { errorText, has, number, t } from "../lib/i18n.svelte";
  import Note from "./Note.svelte";
  import Select from "./Select.svelte";
  import Table from "./Table.svelte";

  interface Raw { columns: string[]; rows: string[][]; total: number }
  const names = ["cache", "servers", "data", "zones", "insecure", "counters"];
  let name = $state(names[0]);
  let raw = $state.raw<Raw | null>(null);
  let error = $state("");
  $effect(() => {
    const wanted = name;
    raw = null;
    api.get<Raw>(`/service/tables/${wanted}`).then((r) => { if (wanted === name) { raw = r; error = ""; } }, (e) => { if (wanted === name) error = errorText(bodyOf(e)); });
  });
  const label = (c: string) => (has(`table.column.${c}`) ? t(`table.column.${c}`) : c);
  let rows = $derived((raw?.rows ?? []).map((cells, i) => ({ id: String(i), cells })));
</script>

<div class="stack">
  <div class="pick"><Select label={t("table.title")} bind:value={name} options={names.map((n) => ({ value: n, label: t(`table.name.${n}`) }))} /></div>
  {#if error}<Note tone="bad">{error}</Note>
  {:else if raw}
    {#if raw.total > raw.rows.length}<Note tone="plain">{t("table.limited", { shown: number(raw.rows.length), total: number(raw.total) })}</Note>{/if}
    {#key raw}<div><Table id={`raw.${name}`} {rows} key={(r) => r.id} empty={t("table.empty")} columns={raw.columns.map((c, i) => ({ id: c, label: label(c), value: (r: { cells: string[] }) => r.cells[i] ?? "", mono: true, hide: i > 3 ? "m" as const : undefined }))} /></div>{/key}
  {/if}
</div>

<style>.pick { width: 260px; }</style>
