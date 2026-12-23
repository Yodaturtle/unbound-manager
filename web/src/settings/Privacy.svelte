<script lang="ts">
  import Badge from "../components/Badge.svelte";
  import { api } from "../lib/api";
  import { dateTime, lang, t } from "../lib/i18n.svelte";
  import { toasts } from "../lib/ui.svelte";

  interface Term { term: string; text: string }
  interface Category { id: string; title: string; type: string; state: string; persons: string[]; fields: { name: string; flags: string[] }[]; purpose: string; origin: Term[]; storage: Term[]; retention: { text: string }; deletion: Term; access: string[]; transfer: { recipient: string; kind: string; data: string; purpose: string; location: string; country: string; state: string }[]; flags: string[]; note: string }
  interface Report { schema: string; application: string; kind: string; version: string; installation: string; created: string; scope: string; categories: Category[]; notices: Record<string, string[]> }
  let r = $state<Report | null>(null);
  $effect(() => { api.get<Report>(`/privacy?lang=${lang.current}`).then((x) => (r = x), (e) => toasts.error(e)); });

  const p = (k: string) => t(`privacy.${k}`);
  const terms = (kind: string, l: Term[]) => l.map((x) => p(`${kind}.${x.term}`) + (x.text ? ` – ${x.text}` : "")).join(", ");
  const names = (flags: string[]) => flags.map((f) => p(`flag.${f}`)).join(", ");
  const transfer = (c: Category) => c.transfer.map((x) => `${x.recipient} (${p(`transfer_kind.${x.kind}`)}, ${p(`location.${x.location}`)}${x.country ? `: ${x.country}` : ""}): ${x.data} – ${x.purpose}${x.state === "disabled" ? ` (${p("switched_off")})` : ""}`).join("; ") || p("none");
  let notices = $derived(Object.entries(r?.notices ?? {}).filter(([, l]) => l.length > 0));
  const title = (id: string) => r!.categories.find((c) => c.id === id)?.title ?? id;
  const warning = ["forever", "third_party", "third_country", "special", "minors", "unclassified"];
</script>

{#if r}
  <div class="stack">
    <div class="tools"><div class="bar end">
      <a class="btn" href="/api/v1/privacy/export?format=json&lang={lang.current}" download>JSON</a>
      <a class="btn primary" href="/api/v1/privacy/export?lang={lang.current}" download>{t("privacy.export")}</a>
    </div></div>
    <section class="card">
      <h2>{p("title")}</h2>
      <dl class="facts">
        <dt>{p("head.application")}</dt><dd>{r.application}</dd>
        <dt>{p("head.kind")}</dt><dd>{p(`kind.${r.kind}`)}</dd>
        <dt>{p("head.version")}</dt><dd>{r.version}</dd>
        <dt>{p("head.installation")}</dt><dd>{r.installation || "–"}</dd>
        <dt>{p("head.created")}</dt><dd>{dateTime(r.created)}</dd>
        <dt>{p("head.schema")}</dt><dd>{r.schema}</dd>
      </dl>
    </section>
    <section class="card">
      <h2>{p("notices")}</h2>
      {#if notices.length > 0}<dl class="facts">{#each notices as [k, l] (k)}<dt>{p(`flag.${k}`)}</dt><dd>{l.map(title).join(", ")}</dd>{/each}</dl>{:else}<p>{p("none")}</p>{/if}
    </section>
    <section class="card"><h2>{p("head.scope")}</h2><p>{r.scope}</p></section>
    {#each r.categories as c (c.id)}
      <section class={["card", { off: c.state === "disabled" }]}>
        <div class="card-head"><h2>{c.title}</h2><Badge label={p(`type.${c.type}`)} />{#each c.flags as f (f)}<Badge tone={warning.includes(f) ? "warn" : ""} label={p(`flag.${f}`)} />{/each}</div>
        <dl class="facts">
          <dt>{p("part.persons")}</dt><dd>{c.persons.join(", ")}</dd>
          <dt>{p("part.fields")}</dt><dd>{c.fields.map((f) => f.name + (f.flags.length ? ` (${names(f.flags)})` : "")).join("; ")}</dd>
          <dt>{p("part.purpose")}</dt><dd>{c.purpose}</dd>
          <dt>{p("part.origin")}</dt><dd>{terms("origin", c.origin)}</dd>
          <dt>{p("part.storage")}</dt><dd>{terms("storage", c.storage)}</dd>
          <dt>{p("part.retention")}</dt><dd>{c.retention.text}</dd>
          <dt>{p("part.deletion")}</dt><dd>{terms("deletion_term", [c.deletion])}</dd>
          <dt>{p("part.access")}</dt><dd>{c.access.join(", ")}</dd>
          <dt>{p("part.transfer")}</dt><dd>{transfer(c)}</dd>
          {#if c.note}<dt>{p("part.note")}</dt><dd>{c.note}</dd>{/if}
        </dl>
      </section>
    {/each}
  </div>
{/if}

<style>
  .card-head { flex-wrap: wrap; }
  .off { border-style: dashed; }
</style>
