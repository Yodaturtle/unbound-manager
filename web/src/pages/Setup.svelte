<script lang="ts">
  import Field from "../components/Field.svelte";
  import Gate from "../components/Gate.svelte";
  import Note from "../components/Note.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import { Form } from "../lib/ui.svelte";

  let username = $state("admin");
  let displayName = $state("");
  let password = $state("");
  let repeat = $state("");
  let publicUrl = $state(location.protocol === "https:" ? location.origin : "");
  const form = new Form(["username", "displayName", "password", "repeat", "publicUrl"]);
  async function save() {
    form.clear();
    if (password !== repeat) return form.fail("repeat", "password_mismatch");
    if (await form.run(() => api.post("/setup", { username, displayName, password, publicUrl, language: app.language }))) { router.go("/settings/connection", true); await app.loadSession(); }
  }
</script>

<Gate title={t("setup.first")}>
  <form class="form" onsubmit={(e) => { e.preventDefault(); void save(); }}>
    {#if form.general}<Note tone="bad">{form.general}</Note>{/if}
    <Field label={t("user.username")} error={form.errors.username}>{#snippet children(id)}<input {id} class="input" autocomplete="username" required bind:value={username} />{/snippet}</Field>
    <Field label={t("user.name")} error={form.errors.displayName}>{#snippet children(id)}<input {id} class="input" autocomplete="name" bind:value={displayName} />{/snippet}</Field>
    <Field label={t("user.password")} error={form.errors.password}>{#snippet children(id)}<input {id} class="input" type="password" autocomplete="new-password" required bind:value={password} />{/snippet}</Field>
    <Field label={t("user.repeat_password")} error={form.errors.repeat}>{#snippet children(id)}<input {id} class="input" type="password" autocomplete="new-password" required bind:value={repeat} />{/snippet}</Field>
    <Field label={t("general.public_url")} error={form.errors.publicUrl}>{#snippet children(id)}<input {id} class="input" bind:value={publicUrl} placeholder="https://dns.example.com" autocomplete="off" />{/snippet}</Field>
    <button class="btn primary" disabled={form.busy || !username || !password || !repeat}>{t("setup.action")}</button>
  </form>
</Gate>
