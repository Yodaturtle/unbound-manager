<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Check from "../components/Check.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Select from "../components/Select.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { Forward } from "../lib/types";
  import { confirm, Form, type Action } from "../lib/ui.svelte";

  let { forward = null, onclose }: { forward?: Forward | null; onclose: () => void } = $props();
  const blank: Forward = { id: "", enabled: true, domain: "", tls: false, server: "", port: 53, tlsName: "", first: false, tcp: false, insecure: false, description: "" };
  // svelte-ignore state_referenced_locally
  let f = $state({ ...blank, ...forward });
  // svelte-ignore state_referenced_locally
  let scope = $state(forward?.domain ? "domain" : forward ? "all" : "domain");
  let dirty = $state(false);
  const form = new Form(["domain", "server", "port", "tlsName", "tls"]);
  const change = () => { dirty = true; };
  const own = $derived(app.state.backend === "resolver");

  async function save() {
    form.clear();
    if (scope === "domain" && !f.domain.trim()) return form.fail("domain", "required");
    const value = { ...f, domain: scope === "all" ? "" : f.domain, port: Number(f.port) || 0 };
    if (await form.run(() => app.change({ forwards: forward ? { update: [value] } : { create: [value] } }))) onclose();
  }
  async function remove() {
    if (!(await confirm.ask({ title: t("forward.delete_title", { name: forward!.server }), action: t("common.delete"), danger: true }))) return;
    if (await form.run(() => app.change({ forwards: { delete: [forward!.id] } }, t("common.deleted")))) onclose();
  }
  let actions = $derived<Action[]>(forward ? [{ id: "delete", label: t("common.delete"), icon: Trash2, danger: true, run: remove }] : []);
</script>

<Dialog title={forward ? t("forward.edit") : t("forward.create")} size="m" {actions} submit={forward ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  <div class="cols">
    <Field label={t("forward.scope")}>{#snippet children(id)}<Select {id} bind:value={scope} onchange={change} options={[{ value: "domain", label: t("forward.one") }, { value: "all", label: t("forward.all") }]} />{/snippet}</Field>
    {#if scope === "domain"}
      <Field label={t("forward.domain")} error={form.errors.domain}>{#snippet children(id)}<input {id} class="input" bind:value={f.domain} data-autofocus autocomplete="off" spellcheck="false" placeholder="office.example.com" oninput={change} />{/snippet}</Field>
    {/if}
  </div>
  <div class="cols">
    <Field label={t("forward.server")} error={form.errors.server}>{#snippet children(id)}<input {id} class="input mono" bind:value={f.server} autocomplete="off" spellcheck="false" placeholder="192.0.2.53" oninput={change} />{/snippet}</Field>
    <Field label={t("forward.port")} error={form.errors.port}>{#snippet children(id)}<input {id} class="input" type="number" min="1" max="65535" bind:value={f.port} oninput={change} />{/snippet}</Field>
  </div>
  <Check label="DNS over TLS" bind:checked={f.tls} onchange={(on) => { if (on && f.port === 53) f.port = 853; if (!on && f.port === 853) f.port = 53; change(); }} />
  {#if form.errors.tls}<span class="field-error">{form.errors.tls}</span>{/if}
  {#if f.tls}<Field label={t("forward.tls_name")} error={form.errors.tlsName}>{#snippet children(id)}<input {id} class="input" bind:value={f.tlsName} autocomplete="off" spellcheck="false" placeholder="dns.example.net" oninput={change} />{/snippet}</Field>{/if}
  <div>
    <Check label={t("common.enabled")} bind:checked={f.enabled} onchange={change} />
    <Check label={t("forward.first")} bind:checked={f.first} onchange={change} />
    {#if !f.tls}<Check label={t("forward.tcp")} bind:checked={f.tcp} onchange={change} />{/if}
    {#if own && scope === "domain"}<Check label={t("forward.insecure")} bind:checked={f.insecure} onchange={change} />{/if}
  </div>
  <Field label={t("common.description")}>{#snippet children(id)}<input {id} class="input" maxlength="200" bind:value={f.description} oninput={change} />{/snippet}</Field>
</Dialog>
