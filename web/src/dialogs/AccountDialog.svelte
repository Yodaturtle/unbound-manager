<script lang="ts">
  import KeyRound from "@lucide/svelte/icons/key-round";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Select from "../components/Select.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { languages, t } from "../lib/i18n.svelte";
  import { Form, theme, toasts, type ThemeMode } from "../lib/ui.svelte";

  let { onclose }: { onclose: () => void } = $props();
  let user = $derived(app.session!.user!);
  let changing = $state(false);
  let current = $state("");
  let password = $state("");
  let repeat = $state("");
  const form = new Form(["current", "password", "repeat"]);
  async function save() {
    form.clear();
    if (password !== repeat) return form.fail("repeat", "password_mismatch");
    if (await form.run(() => api.put("/me/password", { current, password }))) { toasts.add(t("user.password_changed")); onclose(); }
  }
</script>

<Dialog title={user.displayName || user.username} submit={changing ? t("common.save") : undefined} actions={!changing && !user.external ? [{ id: "password", label: t("user.change_password"), icon: KeyRound, run: () => (changing = true) }] : []} {form} onsubmit={save} {onclose}>
  <div class="cols">
    <Field label={t("general.language")}>{#snippet children(id)}<Select {id} value={app.language} options={languages} onchange={(l) => void app.setLanguage(l)} />{/snippet}</Field>
    <Field label={t("theme.title")}>{#snippet children(id)}<Select {id} value={theme.mode} options={(["system", "light", "dark"] as ThemeMode[]).map((m) => ({ value: m, label: t(`theme.${m}`) }))} onchange={(m) => theme.set(m)} />{/snippet}</Field>
  </div>
  <dl class="facts">
    <dt>{t("user.username")}</dt><dd>{user.username}</dd>
    {#if user.email}<dt>{t("user.email")}</dt><dd>{user.email}</dd>{/if}
    <dt>{t("user.role")}</dt><dd>{t(`role.${user.role}`)}</dd>
    {#if user.external}<dt>{t("user.source")}</dt><dd>{t("user.managed", { name: app.session?.provider?.name ?? t("user.external") })}</dd>{/if}
  </dl>
  {#if changing}
    <input class="sr" type="text" autocomplete="username" value={user.username} readonly tabindex="-1" aria-hidden="true" />
    <Field label={t("user.current_password")} error={form.errors.current}>{#snippet children(id)}<input {id} class="input" type="password" autocomplete="current-password" bind:value={current} />{/snippet}</Field>
    <Field label={t("user.new_password")} error={form.errors.password}>{#snippet children(id)}<input {id} class="input" type="password" autocomplete="new-password" bind:value={password} />{/snippet}</Field>
    <Field label={t("user.repeat_password")} error={form.errors.repeat}>{#snippet children(id)}<input {id} class="input" type="password" autocomplete="new-password" bind:value={repeat} />{/snippet}</Field>
  {/if}
</Dialog>
