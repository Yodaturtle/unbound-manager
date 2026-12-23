<script lang="ts">
  import ArrowLeftRight from "@lucide/svelte/icons/arrow-left-right";
  import ShieldCheck from "@lucide/svelte/icons/shield-check";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Upload from "@lucide/svelte/icons/upload";
  import ActionBar from "../components/ActionBar.svelte";
  import Badge from "../components/Badge.svelte";
  import CheckBox from "../components/Check.svelte";
  import Field from "../components/Field.svelte";
  import Note from "../components/Note.svelte";
  import Secret from "../components/Secret.svelte";
  import Steps, { type StepView } from "../components/Steps.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import CertificateDialog from "../dialogs/CertificateDialog.svelte";
  import SwitchDialog from "../dialogs/SwitchDialog.svelte";
  import { api, bodyOf } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { date, dateTime, errorText, t } from "../lib/i18n.svelte";
  import type { Certificate, CheckStep, ErrorBody, ResolverState } from "../lib/types";
  import { confirm, Form, toasts, type Action } from "../lib/ui.svelte";

  interface Check { ok: boolean; at: string }
  interface View {
    active: string;
    certificates: Certificate[] | null;
    opnsense: { url: string; urlEnv: boolean; keyStored: boolean; keyEnv: boolean; secretStored: boolean; secretEnv: boolean; timeout: number; private: boolean; configured: boolean; check: Check | null };
    resolver: { available: boolean; state: ResolverState; check: Check | null };
  }
  let v = $state<View | null>(null);
  let url = $state("");
  let timeout = $state(10);
  let internal = $state(false);
  let key = $state("");
  let secret = $state("");
  let steps = $state<Record<string, StepView[]>>({});
  let busy = $state("");
  let trusting = $state(false);
  let target = $state<"" | "opnsense" | "resolver">("");
  let removing = $state<string[]>([]);
  let file = $state<HTMLInputElement>();
  const form = new Form(["url", "timeout"]);
  let dirty = $derived(!!v && (url !== v.opnsense.url || Number(timeout) !== v.opnsense.timeout || internal !== v.opnsense.private || !!key || !!secret));

  async function load() {
    v = await api.get<View>("/settings/connection");
    url = v.opnsense.url; timeout = v.opnsense.timeout; internal = v.opnsense.private; key = ""; secret = "";
  }
  $effect(() => { load().catch((e) => toasts.error(e)); });

  async function save() {
    if (await form.run(() => api.put("/settings/connection", { url: url.trim(), key, secret, timeout: Number(timeout), private: internal }))) {
      toasts.add(t("common.saved"));
      steps = {};
      await load();
      if (v!.opnsense.configured) await check("opnsense");
    }
  }
  /** The first activation has nothing to transfer and needs no dialog. */
  async function first(name: "opnsense" | "resolver") {
    busy = name;
    try {
      const r = await api.post<{ ok: boolean; steps: CheckStep[] }>("/backend/activate", { target: name, transfer: "none" });
      steps = { ...steps, [name]: r.steps.map(view) };
      if (r.ok) toasts.add(t("connection.switched"));
      else toasts.add(t("errors.check_failed"), true);
    } catch (e) { toasts.error(e); }
    busy = "";
    await load().catch(() => {});
    await app.refresh();
  }
  const view = (s: CheckStep): StepView => ({ key: s.key, status: s.ok ? "ok" : s.warning ? "warning" : "failed", error: s.error as ErrorBody, params: s.params });
  async function check(name: "opnsense" | "resolver") {
    busy = name;
    try { const r = await api.post<{ steps: CheckStep[] }>("/backend/check", { target: name, transfer: "" }); steps = { ...steps, [name]: r.steps.map(view) }; } catch (e) { toasts.error(e); }
    busy = "";
    await load().catch(() => {});
  }
  let untrusted = $derived(steps.opnsense?.some((s) => s.error?.code === "opnsense_certificate"));

  function status(name: "opnsense" | "resolver"): { label: string; tone: "" | "ok" | "warn" | "bad" } {
    const known = name === "opnsense" ? v!.opnsense.configured : v!.resolver.available;
    if (!known) return { label: t("status.none"), tone: "" };
    const last = v![name].check;
    if (v!.active !== name) return { label: t("status.saved"), tone: "" };
    const broken = last?.ok === false || (name === "opnsense" ? !!app.state.sync?.error : !!v!.resolver.state.error);
    return broken ? { label: t("status.active_error"), tone: "bad" } : { label: t("status.active"), tone: "ok" };
  }
  async function upload(files: FileList | null) {
    if (!files?.[0]) return;
    const bytes = new Uint8Array(await files[0].arrayBuffer());
    try { await api.post("/certificates", { content: btoa(String.fromCharCode(...bytes)) }); toasts.add(t("certificate.added")); await load(); } catch (e) { toasts.add(errorText(bodyOf(e)), true); }
    file!.value = "";
  }
  async function removeCertificates() {
    const list = v!.certificates!.filter((c) => removing.includes(c.fingerprint));
    if (!(await confirm.ask({ title: t("certificate.delete_title", { number: list.length }), items: list.map((c) => c.subject), action: t("common.delete"), danger: true }))) return;
    try { for (const c of list) await api.post("/certificates/delete", { fingerprint: c.fingerprint }); toasts.add(t("common.deleted")); } catch (e) { toasts.error(e); }
    await load();
  }
  let columns = $derived<Column<Certificate>[]>([
    { id: "subject", label: t("certificate.subject"), value: (c) => c.subject, name: true },
    { id: "kind", label: t("common.type"), value: (c) => t(c.isCa ? "certificate.authority" : "certificate.single"), width: "210px", hide: "s" },
    { id: "expires", label: t("certificate.expires"), value: (c) => date(c.notAfter), sort: (c) => c.notAfter, width: "140px" },
    { id: "fingerprint", label: t("certificate.fingerprint"), value: (c) => c.fingerprint, mono: true, hide: "m" },
  ]);
  const buttons = (name: "opnsense" | "resolver", known: boolean): Action[] => [
    { id: "check", label: t(busy === name ? "check.running" : "check.run"), icon: ShieldCheck, disabled: !known || !!busy || dirty, run: () => check(name) },
    { id: "activate", label: t(v!.active === name ? "status.active" : "connection.activate"), icon: ArrowLeftRight, primary: v!.active !== name, disabled: !known || v!.active === name || !!busy || dirty, run: () => (v!.active ? (target = name) : void first(name)) },
  ];
</script>

{#if v}
  {const fire = $derived(status("opnsense"))}
  {const own = $derived(status("resolver"))}
  <div class="stack">
    <div class="grid-2">
      <section class="card form">
        <div class="card-head"><h2>{t("backend.opnsense")}</h2><Badge tone={fire.tone} label={fire.label} /></div>
        {#if form.general}<Note tone="bad">{form.general}</Note>{/if}
        <ActionBar actions={[...buttons("opnsense", v.opnsense.configured).map((a) => ({ ...a, primary: a.primary && !dirty })), { id: "save", label: t("common.save"), primary: dirty, disabled: !dirty || form.busy, run: save }]} />
        <Field label={t("connection.url")} error={form.errors.url}>{#snippet children(id)}<input {id} class="input" bind:value={url} disabled={v!.opnsense.urlEnv} placeholder="https://firewall.example.com" autocomplete="off" spellcheck="false" />{/snippet}</Field>
        <CheckBox label={t("connection.private")} bind:checked={internal} disabled={v.opnsense.urlEnv} />
        <div class="cols">
          <Field label={t("connection.key")}>{#snippet children(id)}<Secret {id} bind:value={key} stored={v!.opnsense.keyStored} env={v!.opnsense.keyEnv} />{/snippet}</Field>
          <Field label={t("connection.secret")}>{#snippet children(id)}<Secret {id} bind:value={secret} stored={v!.opnsense.secretStored} env={v!.opnsense.secretEnv} />{/snippet}</Field>
        </div>
        <Field label={t("connection.timeout")} error={form.errors.timeout}>{#snippet children(id)}<div class="with-unit"><input {id} class="input" type="number" min="5" max="60" bind:value={timeout} /><span class="unit">{t("unit.seconds")}</span></div>{/snippet}</Field>
        {#if steps.opnsense}<hr class="rule" /><Steps steps={steps.opnsense} />{:else if v.opnsense.check}<p class="muted small">{t("check.last", { date: dateTime(v.opnsense.check.at) })}</p>{/if}
        {#if untrusted}<div><button type="button" class="btn" onclick={() => (trusting = true)}><ShieldCheck class="icon" />{t("certificate.show")}</button></div>{/if}
        <details>
          <summary>{t("connection.privileges")}</summary>
          <ul class="muted small">{#each ["Services: Unbound", "Services: Unbound DNS: Log File", "Services: DHCP: Kea(v4)", "Services: DHCP: Kea(v6)", "System: Settings: Cron"] as p (p)}<li>{p}</li>{/each}</ul>
        </details>
      </section>
      <section class="card form">
        <div class="card-head"><h2>{t("backend.resolver")}</h2><Badge tone={own.tone} label={own.label} /></div>
        {#if v.resolver.available}
          <ActionBar actions={buttons("resolver", true)} />
          <dl class="facts">
            <dt>{t("resolver.process")}</dt><dd>{t(v.resolver.state.reachable ? "status.running" : "status.unreachable")}</dd>
            <dt>{t("terms.configuration")}</dt><dd>{t(v.resolver.state.applied ? "resolver.applied" : "resolver.pending")}</dd>
          </dl>
          {#if v.resolver.state.error}<Note tone="bad">{errorText(v.resolver.state.error)}</Note>{/if}
          {#if steps.resolver}<hr class="rule" /><Steps steps={steps.resolver} />{:else if v.resolver.check}<p class="muted small">{t("check.last", { date: dateTime(v.resolver.check.at) })}</p>{/if}
        {:else}<p class="muted">{t("errors.resolver_missing")}</p>{/if}
      </section>
    </div>
    <section>
      <h2 class="section-title gap">{t("certificate.title")}</h2>
      <input class="sr" type="file" tabindex="-1" aria-hidden="true" accept=".pem,.crt,.cer,.der" bind:this={file} onchange={(e) => upload(e.currentTarget.files)} />
      <Table id="certificates" rows={v.certificates ?? []} {columns} key={(c) => c.fingerprint} empty={t("certificate.empty")} bind:selected={removing} actions={[
        { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: removing.length === 0, run: removeCertificates },
        { id: "import", label: t("certificate.import"), icon: Upload, run: () => file!.click() }]} />
    </section>
  </div>
  {#if trusting}<CertificateDialog url={v.opnsense.url} onclose={() => (trusting = false)} ondone={() => check("opnsense")} />{/if}
  {#if target}<SwitchDialog {target} onclose={() => { target = ""; void load(); }} />{/if}
{/if}

<style>
  .gap { margin-bottom: .7rem; }
  summary { cursor: pointer; font-size: 13px; color: var(--muted); }
  summary:hover { color: var(--strong); }
  ul { margin: .5rem 0 0; padding-left: 1.1rem; }
  .card-head { margin: 0; }
</style>
