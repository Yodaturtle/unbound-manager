<script lang="ts">
  import Field from "../components/Field.svelte";
  import Gate from "../components/Gate.svelte";
  import Note from "../components/Note.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import { Form } from "../lib/ui.svelte";

  let username = $state("");
  let password = $state("");
  const form = new Form([]);
  let provider = $derived(app.session?.provider);
  let local = $derived(router.query.get("local") === "1");
  let target = $derived.by(() => {
    const wanted = router.path === "/login" ? (router.query.get("return") ?? "/") : router.path + location.search;
    return /^\/(?![/\\])/.test(wanted) ? wanted : "/";
  });
  let start = $derived(`/auth/oidc/login?return=${encodeURIComponent(target)}`);
  $effect(() => { if (provider?.redirect && !local) location.replace(start); });

  async function login() {
    if (await form.run(() => api.post("/login", { username, password }))) { router.go(target, true); await app.loadSession(); }
    else password = "";
  }
</script>

{#if !(provider?.redirect && !local)}
  <Gate title={t("login.title")}>
    {#if provider && !local}<a class="btn primary" href={start}>{t("login.with", { name: provider.name })}</a><div class="or">{t("login.or")}</div>{/if}
    <form class="form" onsubmit={(e) => { e.preventDefault(); void login(); }}>
      {#if form.general}<Note tone="bad">{form.general}</Note>{/if}
      <Field label={t("user.username")}>{#snippet children(id)}<!-- svelte-ignore a11y_autofocus --><input {id} class="input" name="username" autocomplete="username" autofocus required bind:value={username} />{/snippet}</Field>
      <Field label={t("user.password")}>{#snippet children(id)}<input {id} class="input" type="password" name="password" autocomplete="current-password" required bind:value={password} />{/snippet}</Field>
      <button class={["btn", { primary: !provider || local }]} disabled={form.busy || !username || !password}>{t("login.action")}</button>
    </form>
  </Gate>
{/if}
