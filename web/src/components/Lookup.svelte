<script lang="ts">
  import Eraser from "@lucide/svelte/icons/eraser";
  import { api, bodyOf } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { errorText, t } from "../lib/i18n.svelte";
  import { toasts } from "../lib/ui.svelte";
  import Badge from "./Badge.svelte";
  import Note from "./Note.svelte";
  import Select from "./Select.svelte";
  import Suggest from "./Suggest.svelte";
  import Table, { type Column } from "./Table.svelte";

  interface Answer { name: string; type: string; ttl: number; value: string }
  interface Result { name: string; type: string; rcode: string; answers: Answer[]; secure: boolean; local: boolean; blocked?: string; millis: number; server: string }
  let name = $state("");
  let type = $state("A");
  let result = $state<Result | null>(null);
  let error = $state("");
  let busy = $state(false);
  const types = ["A", "AAAA", "CNAME", "MX", "TXT", "PTR", "NS", "SOA", "SRV", "CAA", "DS", "DNSKEY", "HTTPS"];

  let groups = $derived([{ label: t("terms.records"), items: app.names.map((n) => ({ key: n.name, label: n.name, detail: n.records.map((r) => r.value).join(", "), value: n.name })) },
    { label: t("terms.aliases"), items: app.state.aliases.map((a) => { const x = a.host ? `${a.host}.${a.zone}` : a.zone; return { key: a.id, label: x, detail: a.target, value: x }; }) }]);

  async function run() {
    if (!name.trim() || busy) return;
    busy = true;
    try { result = await api.post<Result>("/lookup", { name, type }); error = ""; } catch (e) { result = null; error = errorText(bodyOf(e)); }
    busy = false;
  }
  async function flush() {
    try { await api.post("/service/flush", { name: result!.name }); toasts.add(t("service.flush_name_done", { name: result!.name })); } catch (e) { toasts.error(e); }
    await run();
  }
  let columns = $derived<Column<Answer>[]>([
    { id: "name", label: t("common.name"), value: (a) => a.name, name: true, width: "34%" },
    { id: "type", label: t("common.type"), value: (a) => a.type, width: "90px" },
    { id: "ttl", label: t("ttl.short"), value: (a) => a.ttl, width: "90px", hide: "s" },
    { id: "value", label: t("common.value"), value: (a) => a.value, mono: true },
  ]);
</script>

<div class="stack">
  <form class="query" onsubmit={(e) => { e.preventDefault(); void run(); }}>
    <div class="grow"><Suggest bind:value={name} {groups} label={t("lookup.name")} placeholder={t("lookup.placeholder")} onpick={run} onenter={run} autofocus /></div>
    <div class="type"><Select label={t("common.type")} bind:value={type} options={types.map((x) => ({ value: x, label: x }))} onchange={run} /></div>
    <button class="btn primary" disabled={busy || !name.trim()}>{t("lookup.run")}</button>
  </form>
  {#if error}<Note tone="bad">{error}</Note>{/if}
  {#if result}
    <div class="line">
      <Badge tone={result.rcode === "NOERROR" ? "ok" : "warn"} label={t(`rcode.${result.rcode}`)} title={result.rcode} />
      {#if result.blocked}<Badge tone="bad" label={t("lookup.blocked", { name: result.blocked })} />{/if}
      {#if result.local}<Badge label={t("lookup.local")} />{/if}
      {#if result.secure}<Badge tone="ok" label="DNSSEC" />{/if}
      <span class="muted small">{result.server} · {result.millis.toFixed(1)} ms</span>
      {#if app.state.backend === "resolver" && !result.local && app.can("editor")}<button type="button" class="btn tiny" onclick={flush}><Eraser class="icon" />{t("lookup.flush")}</button>{/if}
    </div>
    <div><Table id="lookup" rows={result.answers} {columns} key={(a) => `${a.name}${a.type}${a.value}`} empty={t("lookup.empty")} search={false} /></div>
  {/if}
</div>

<style>
  .query { display: flex; gap: .6rem; flex-wrap: wrap; max-width: 820px; }
  .grow { flex: 1 1 260px; min-width: 0; }
  .type { width: 130px; }
  .line { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
</style>
