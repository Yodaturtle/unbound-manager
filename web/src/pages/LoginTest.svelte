<script lang="ts">
  import Badge from "../components/Badge.svelte";
  import Note from "../components/Note.svelte";
  import { api, bodyOf } from "../lib/api";
  import type { Entry, Mapping } from "../lib/identity";
  import { flatten } from "../lib/events";
  import { errorText, t } from "../lib/i18n.svelte";
  import type { ErrorBody } from "../lib/types";

  interface Result { principal?: { username: string; name: string; email: string; entries: Entry[] | null; claims: Record<string, unknown> }; mappings: Mapping[]; role: string; account: string; outcome: string; error?: ErrorBody }
  let r = $state<Result | null>(null);
  let error = $state("");
  $effect(() => { api.get<Result>("/identity/test").then((x) => (r = x), (e) => (error = errorText(bodyOf(e)))); });
</script>

<main class="body stack page">
  <div class="card-head"><h2>{t("identity.test")}</h2><div class="bar end"><button type="button" class="btn" onclick={() => window.close()}>{t("common.close")}</button></div></div>
  {#if error}<Note tone="bad">{error}</Note>{/if}
  {#if r?.error}<Note tone="bad">{errorText(r.error)}{#if r.error.params?.message}: {r.error.params.message}{/if}</Note>{/if}
  {#if r?.principal}
    <section class="card">
      <h2>{t("test.result")}</h2>
      <dl class="facts">
        <dt>{t("test.outcome")}</dt><dd>{t(`test.outcomes.${r.outcome}`)}{#if r.account}: {r.account}{/if}</dd>
        <dt>{t("identity.permissions")}</dt><dd>{r.role ? t(`role.${r.role}`) : t("privacy.none")}</dd>
        <dt>{t("test.mappings")}</dt><dd>{r.mappings.map((m) => m.name).join(", ") || t("privacy.none")}</dd>
      </dl>
    </section>
    <section class="card"><h2>{t("test.entries")}</h2><div class="chips">{#each r.principal.entries ?? [] as e (e.kind + (e.path || e.name))}<Badge label={`${t(`identity.kind.${e.kind}`)}: ${e.path || e.name}`} />{:else}<span class="muted">{t("privacy.none")}</span>{/each}</div></section>
    <section class="card"><h2>{t("test.claims")}</h2><dl class="facts">{#each flatten(r.principal.claims) as [k, x] (k)}<dt class="mono">{k}</dt><dd class="mono">{x}</dd>{/each}</dl></section>
  {/if}
</main>

<style>.page { max-width: 820px; margin: 0 auto; }</style>
