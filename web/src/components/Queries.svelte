<script lang="ts">
  import RefreshCw from "@lucide/svelte/icons/refresh-cw";
  import { api, bodyOf } from "../lib/api";
  import { dateTime, errorText, t } from "../lib/i18n.svelte";
  import Badge from "./Badge.svelte";
  import Note from "./Note.svelte";
  import Table, { type Column } from "./Table.svelte";

  interface Query { time: string; client: string; domain: string; type: string; action: string; source: string; rcode: string; list: string }
  let rows = $state.raw<(Query & { id: string })[]>([]);
  let error = $state("");
  let loaded = $state(false);
  async function load() {
    try { rows = (await api.get<Query[]>("/service/queries")).map((q, i) => ({ ...q, id: String(i) })); error = ""; } catch (e) { error = errorText(bodyOf(e)); }
    loaded = true;
  }
  $effect(() => void load());
  const blocked = (q: Query) => /block/i.test(q.action);
  let columns = $derived<Column<Query & { id: string }>[]>([
    { id: "time", label: t("common.time"), value: (q) => dateTime(q.time), sort: (q) => -Number(q.id), descending: true, width: "190px" },
    { id: "client", label: t("query.client"), value: (q) => q.client, mono: true, width: "17%", hide: "s" },
    { id: "domain", label: t("terms.domain"), value: (q) => q.domain, name: true },
    { id: "type", label: t("common.type"), value: (q) => q.type, width: "80px", hide: "s" },
    { id: "action", label: t("query.result"), value: (q) => q.action, width: "130px" },
    { id: "source", label: t("query.source"), value: (q) => q.source, width: "120px", hide: "m" },
    { id: "list", label: t("query.list"), value: (q) => q.list, hide: "m" },
  ]);
</script>

{#snippet cell(q: Query & { id: string }, c: Column<Query & { id: string }>)}
  {#if c.id === "action"}<Badge tone={blocked(q) ? "bad" : "ok"} label={blocked(q) ? t("query.blocked") : t("query.passed")} title={q.action} />{:else}<span title={String(c.value(q))}>{c.value(q)}</span>{/if}
{/snippet}

{#if error}<Note tone="bad">{error}</Note>
{:else if loaded}<Table id="queries" {rows} {columns} {cell} key={(q) => q.id} empty={t("query.empty")} actions={[{ id: "refresh", label: t("common.refresh"), icon: RefreshCw, run: load }]} />{/if}
