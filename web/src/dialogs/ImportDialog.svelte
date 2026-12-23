<script lang="ts">
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Note from "../components/Note.svelte";
  import Suggest from "../components/Suggest.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import { app } from "../lib/app.svelte";
  import { fullName, parseImport } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import { Form, toasts, type Action } from "../lib/ui.svelte";

  let { zone = "", onclose }: { zone?: string; onclose: () => void } = $props();

  let text = $state("");
  // svelte-ignore state_referenced_locally
  let fallback = $state(zone || (app.zoneNames.length === 1 ? app.zoneNames[0] : ""));
  let step = $state<"input" | "preview">("input");
  const form = new Form([]);

  let zones = $derived([{ label: t("terms.zones"), items: app.zoneNames.map((z) => ({ key: z, label: z, value: z })) }]);
  let parsed = $derived(parseImport(text, app.zoneNames, fallback.trim().toLowerCase()));
  interface Row { key: string; name: string; type: string; value: string; known: boolean }
  let rows = $derived.by<Row[]>(() => {
    const have = new Set([...app.state.records.map((r) => `${fullName(r.host, r.zone)}|${r.type}|${r.value}`), ...app.state.aliases.map((a) => `${fullName(a.host, a.zone)}|ALIAS|${a.target}`)]);
    const seen = new Set<string>();
    const list = [
      ...parsed.records.map((r) => ({ name: fullName(r.host, r.zone), type: r.type as string, value: r.value })),
      ...parsed.aliases.map((a) => ({ name: fullName(a.host, a.zone), type: "ALIAS", value: a.target })),
    ];
    return list.flatMap((r) => {
      const key = `${r.name}|${r.type}|${r.value}`;
      if (seen.has(key)) return [];
      seen.add(key);
      return [{ key, ...r, known: have.has(key) }];
    });
  });
  let fresh = $derived(rows.filter((r) => !r.known));
  const columns: Column<Row>[] = [
    { id: "name", label: t("common.name"), value: (r) => r.name, name: true, width: "45%" },
    { id: "type", label: t("common.type"), value: (r) => (r.type === "ALIAS" ? t("terms.alias") : r.type), width: "90px" },
    { id: "value", label: t("common.value"), value: (r) => r.value, mono: true },
    { id: "state", label: t("common.state"), value: (r) => t(r.known ? "import.known" : "import.new"), width: "130px", hide: "s" },
  ];

  async function read(files: FileList | null) {
    const f = files?.[0];
    if (!f) return;
    if (f.size > 2_000_000) return toasts.add(t("errors.request_too_large"), true);
    text = await f.text();
  }
  async function run() {
    const keys = new Set(fresh.map((r) => r.key));
    const once = <T,>(list: T[], key: (x: T) => string) => list.filter((x) => keys.delete(key(x)));
    const records = once(parsed.records, (r) => `${fullName(r.host, r.zone)}|${r.type}|${r.value}`);
    const aliases = once(parsed.aliases, (a) => `${fullName(a.host, a.zone)}|ALIAS|${a.target}`);
    if (await form.run(() => app.change({ records: { create: records }, aliases: { create: aliases } }, t("import.done", { number: records.length + aliases.length })))) onclose();
  }
  let actions = $derived<Action[]>(step === "preview" ? [{ id: "back", label: t("common.back"), run: () => (step = "input") }] : []);
</script>

<Dialog title={t("import.title")} size="l" {actions} submit={step === "input" ? t("common.continue") : t("import.run", { number: fresh.length })} disabled={step === "input" ? !text.trim() : fresh.length === 0} dirty={!!text} {form}
  onsubmit={() => (step === "input" ? (step = "preview") : run())} {onclose}>
  {#if step === "input"}
    <div class="cols">
      <Field label={t("import.zone")}>{#snippet children(id)}<Suggest {id} bind:value={fallback} groups={zones} placeholder="home.example.org" />{/snippet}</Field>
      <Field label={t("import.file")}>{#snippet children(id)}<input {id} class="input file" type="file" accept=".txt,.csv,.hosts,text/plain,text/csv" onchange={(e) => read(e.currentTarget.files)} />{/snippet}</Field>
    </div>
    <Field label={t("import.text")}>
      {#snippet children(id)}<textarea {id} class="input mono area" bind:value={text} spellcheck="false" placeholder={"192.0.2.10  nas.home.example.org  files\nprinter;A;192.0.2.20\nwww;ALIAS;nas.home.example.org"}></textarea>{/snippet}
    </Field>
  {:else}
    {#if parsed.skipped.length > 0}<Note tone="warn">{t("import.skipped", { lines: parsed.skipped.slice(0, 20).map((s) => s.line).join(", ") })}</Note>{/if}
    <Table id="import" {rows} {columns} key={(r) => r.key} off={(r) => r.known} empty={t("import.nothing")} />
  {/if}
</Dialog>

<style>
  .area { min-height: 380px; white-space: pre; }
  .file { padding: 4px; }
  .file::file-selector-button { height: 24px; border: 1px solid var(--line-strong); border-radius: 4px; background: var(--inner); color: var(--text); margin-right: .6rem; }
</style>
