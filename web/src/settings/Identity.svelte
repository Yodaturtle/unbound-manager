<script lang="ts">
  import Copy from "@lucide/svelte/icons/copy";
  import FlaskConical from "@lucide/svelte/icons/flask-conical";
  import Plus from "@lucide/svelte/icons/plus";
  import RefreshCw from "@lucide/svelte/icons/refresh-cw";
  import ShieldCheck from "@lucide/svelte/icons/shield-check";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import UserMinus from "@lucide/svelte/icons/user-minus";
  import UserPlus from "@lucide/svelte/icons/user-plus";
  import Badge from "../components/Badge.svelte";
  import Check from "../components/Check.svelte";
  import Field from "../components/Field.svelte";
  import Note from "../components/Note.svelte";
  import Secret from "../components/Secret.svelte";
  import Select from "../components/Select.svelte";
  import SettingsBar from "../components/SettingsBar.svelte";
  import Steps, { type StepView } from "../components/Steps.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import MappingDialog from "../dialogs/MappingDialog.svelte";
  import OrphansDialog from "../dialogs/OrphansDialog.svelte";
  import ProvisionDialog from "../dialogs/ProvisionDialog.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import type { IdentityView, Mapping, Provider } from "../lib/identity";
  import { dateTime, errorText, t } from "../lib/i18n.svelte";
  import { confirm, copy, Form, toasts, type Action } from "../lib/ui.svelte";
  import SetupPanel from "./SetupPanel.svelte";

  let v = $state<IdentityView | null>(null);
  let p = $state<Provider | null>(null);
  let stored = $state("");
  let secret = $state("");
  let hours = $state(12);
  let busy = $state(false);
  let expires = $state(false);
  let more = $state(false);
  let selected = $state<string[]>([]);
  let dialog = $state<"" | "mapping" | "provision" | "orphans">("");
  let editing = $state<Mapping | null>(null);
  const fields = ["profile", "displayName", "serverUrl", "realm", "tenant", "issuerUrl", "private", "clientId", "secretExpires", "redirect", "logoutAlso", "autoCreate", "linkByEmail", "deleteOrphans", "orphanDays", "directory", "autoSync", "syncMinutes", "scopes", "claimGroups", "claimUsername", "claimName", "claimEmail", "skewSeconds"] as const;
  const form = new Form(["serverUrl", "issuerUrl", "tenant", "secretExpires", "maxSessionHours", "clientId"]);

  function take(next: IdentityView) {
    v = next;
    p = Object.fromEntries(fields.map((k) => [k, (next.provider as any)[k]])) as unknown as Provider;
    hours = next.provider.maxSessionHours;
    secret = "";
    expires = p.secretExpires !== "";
    stored = JSON.stringify([p, hours]);
  }
  const load = () => api.get<IdentityView>("/settings/identity").then(take, (e: unknown) => toasts.error(e));
  $effect(() => void load());
  let dirty = $derived(p !== null && (JSON.stringify([p, hours]) !== stored || secret !== ""));

  async function save() {
    const active = v!.provider.status.startsWith("active");
    const ok = await form.run(async () => take(await api.put<IdentityView>("/settings/identity", { provider: { ...p, orphanDays: Number(p!.orphanDays), syncMinutes: Number(p!.syncMinutes), skewSeconds: Number(p!.skewSeconds), secretExpires: expires ? p!.secretExpires : "" }, secret, maxSessionHours: Number(hours) })));
    if (!ok) return;
    toasts.add(t("common.saved"));
    if (active) {
      await run("/identity/check");
      if (!v!.provider.state.checkOk && !(await confirm.ask({ title: t("identity.keep_title"), text: t("identity.keep_text"), action: t("identity.keep"), dismiss: t("identity.deactivate") }))) await activate(false);
    }
  }
  async function run(path: string, body: unknown = {}): Promise<boolean> {
    busy = true;
    let ok = true;
    try { take(await api.post<IdentityView>(path, body)); } catch (e) { toasts.error(e); ok = false; await load(); }
    busy = false;
    return ok;
  }
  async function activate(on: boolean) {
    if (await run("/identity/activate", { active: on })) toasts.add(t(on ? "identity.activated" : "identity.deactivated"));
    await app.loadSession();
  }
  function test() {
    const w = window.open("/auth/oidc/login?test=1", "login-test", "width=760,height=820");
    const timer = setInterval(() => { if (!w || w.closed) { clearInterval(timer); void load(); } }, 800);
  }
  let result = $derived(v?.provider.state);
  let steps = $derived<StepView[]>((result?.steps ?? []).map((s) => ({ key: s.key, status: s.status, error: s.error, params: s.params })));
  const tone = (s: string) => (s === "active" ? "ok" : s === "active_error" ? "bad" : "");
  let localUrl = $derived(`${v?.provider.publicUrl || location.origin}/login?local=1`);
  let saved = $derived(!!v && v.provider.status !== "none" && !dirty);
  let directory = $derived(!!p?.directory && p.profile !== "generic");
  let bar = $derived<Action[]>([
    ...(directory ? [
      { id: "orphans", label: t("identity.orphans"), icon: UserMinus, disabled: !saved || busy, run: () => (dialog = "orphans") },
      { id: "provision", label: t("identity.provision"), icon: UserPlus, disabled: !saved || busy, run: () => (dialog = "provision") },
      { id: "sync", label: t("identity.sync"), icon: RefreshCw, disabled: !saved || busy, run: async () => { if (await run("/identity/sync")) toasts.add(t("identity.synced")); } },
    ] : [{ id: "orphans", label: t("identity.orphans"), icon: UserMinus, disabled: !saved || busy, run: () => (dialog = "orphans") }]),
    { id: "test", keep: true, label: t("identity.test"), icon: FlaskConical, disabled: !saved || busy || !v?.provider.publicUrl, run: test },
    { id: "check", keep: true, label: t(busy ? "check.running" : "check.run"), icon: ShieldCheck, disabled: !saved || busy, run: () => run("/identity/check") },
  ]);
  let columns = $derived<Column<Mapping>[]>([
    { id: "kind", label: t("common.type"), value: (m) => t(`identity.kind.${m.kind}`), width: "150px" },
    { id: "name", label: t("identity.name_path"), value: (m) => m.name, name: true },
    { id: "role", label: t("identity.permissions"), value: (m) => t(`role.${m.role}`), width: "170px" },
    { id: "status", label: t("common.state"), value: (m) => t(`identity.mapping.${m.status}`), width: "140px", hide: "s" },
  ]);
  async function remove() {
    const list = v!.mappings.filter((m) => selected.includes(String(m.id)));
    if (await confirm.ask({ title: t("identity.mapping_delete", { number: list.length }), items: list.map((m) => m.name), action: t("common.delete"), danger: true })) if (await run("/identity/mappings/delete", { ids: list.map((m) => m.id) })) toasts.add(t("common.deleted"));
  }
</script>

{#snippet cell(m: Mapping, c: Column<Mapping>)}
  {#if c.id === "status"}<Badge tone={m.status === "linked" ? "ok" : m.status === "orphaned" ? "bad" : ""} label={String(c.value(m))} />{:else}<span title={String(c.value(m))}>{c.value(m)}</span>{/if}
{/snippet}

{#if v && p && result}
  <div class="stack">
    <SettingsBar {dirty} busy={form.busy || busy} onsave={save} onreset={() => { take(v!); form.clear(); }} more={bar}>
      <Badge tone={tone(v.provider.status)} label={t(`status.${v.provider.status}`)} />
      <Check label={t("identity.active")} checked={v.provider.status.startsWith("active")} disabled={!saved || busy} onchange={(on) => void activate(on)} />
    </SettingsBar>
    {#if form.general}<Note tone="bad">{form.general}</Note>{/if}
    {#if !v.provider.publicUrl}<Note tone="warn">{t("errors.public_url_missing")}<a class="btn tiny" href="/settings">{t("settings.general")}</a></Note>{/if}
    {#if result.syncError}<Note tone="bad">{t("identity.sync")}: {errorText({ code: result.syncError })}</Note>{/if}
    <div class="grid-2">
      <section class="card form">
        <h2>{t("identity.connection")}</h2>
        <div class="cols">
          <Field label={t("identity.provider")}>{#snippet children(id)}<Select {id} bind:value={p!.profile} options={["keycloak", "entra", "generic"].map((x) => ({ value: x, label: t(`identity.profile.${x}`) }))} />{/snippet}</Field>
          <Field label={t("identity.display_name")}>{#snippet children(id)}<input {id} class="input" maxlength="60" bind:value={p!.displayName} placeholder={t(`identity.profile.${p!.profile}`)} />{/snippet}</Field>
          {#if p.profile === "keycloak"}
            <Field label={t("identity.server")} error={form.errors.serverUrl}>{#snippet children(id)}<input {id} class="input" bind:value={p!.serverUrl} placeholder="https://id.example.com" autocomplete="off" spellcheck="false" />{/snippet}</Field>
            <Field label={t("identity.realm")}>{#snippet children(id)}<input {id} class="input" bind:value={p!.realm} autocomplete="off" spellcheck="false" />{/snippet}</Field>
          {:else if p.profile === "entra"}
            <Field label={t("identity.tenant")} error={form.errors.tenant} all>{#snippet children(id)}<input {id} class="input mono" bind:value={p!.tenant} placeholder="00000000-0000-0000-0000-000000000000" autocomplete="off" spellcheck="false" />{/snippet}</Field>
          {:else}
            <Field label={t("identity.issuer")} error={form.errors.issuerUrl} all>{#snippet children(id)}<input {id} class="input" bind:value={p!.issuerUrl} placeholder="https://id.example.com" autocomplete="off" spellcheck="false" />{/snippet}</Field>
          {/if}
          {#if p.profile !== "generic"}<Field label="Issuer" all>{#snippet children(id)}<input {id} class="input mono" value={v!.provider.issuer} disabled />{/snippet}</Field>{/if}
          <Field label={t("identity.client_id")}>{#snippet children(id)}<input {id} class="input" bind:value={p!.clientId} autocomplete="off" spellcheck="false" />{/snippet}</Field>
          <Field label={t("identity.client_secret")}>{#snippet children(id)}<Secret {id} bind:value={secret} stored={v!.provider.secretStored} env={v!.provider.secretEnv} />{/snippet}</Field>
        </div>
        {#if p.profile !== "entra"}<Check label={t("connection.private")} bind:checked={p.private} />{/if}
        <Check label={t("identity.secret_expires")} bind:checked={expires} onchange={(on) => { if (!on) p!.secretExpires = ""; }} />
        {#if expires}<Field label={t("identity.expiry_date")} error={form.errors.secretExpires}>{#snippet children(id)}<input {id} class="input short" type="date" bind:value={p!.secretExpires} />{/snippet}</Field>{/if}
      </section>
      <section class="card form">
        <h2>{t("identity.behaviour")}</h2>
        <Field label={t("identity.login_behaviour")}>{#snippet children(id)}<Select {id} bind:value={() => String(p!.redirect), (x) => (p!.redirect = x === "true")} options={[{ value: "false", label: t("identity.button") }, { value: "true", label: t("identity.redirect") }]} />{/snippet}</Field>
        <div>
          <Check label={t("identity.logout_also")} bind:checked={p.logoutAlso} />
          <Check label={t("identity.auto_create")} bind:checked={p.autoCreate} />
          <Check label={t("identity.link_email")} bind:checked={p.linkByEmail} />
          <Check label={t("identity.delete_orphans")} bind:checked={p.deleteOrphans} />
          {#if p.deleteOrphans}<div class="indent"><Field label={t("identity.orphan_days")}>{#snippet children(id)}<div class="with-unit short"><input {id} class="input" type="number" min="1" max="3650" bind:value={p!.orphanDays} /><span class="unit">{t("unit.days")}</span></div>{/snippet}</Field></div>{/if}
          {#if p.profile !== "generic"}
            <Check label={t("identity.directory")} bind:checked={p.directory} />
            {#if p.directory}
              <div class="indent">
                <Check label={t("identity.auto_sync")} bind:checked={p.autoSync} />
                {#if p.autoSync}<Field label={t("identity.interval")}>{#snippet children(id)}<div class="with-unit short"><input {id} class="input" type="number" min="5" max="1440" bind:value={p!.syncMinutes} /><span class="unit">{t("unit.minutes")}</span></div>{/snippet}</Field>{/if}
                {#if result.syncedAt}<p class="muted small">{t("identity.last_sync", { date: dateTime(result.syncedAt) })}</p>{/if}
              </div>
            {/if}
          {/if}
          <Check label={t("identity.advanced")} bind:checked={more} />
        </div>
        {#if more}
          <div class="cols">
            <Field label={t("identity.scopes")} all>{#snippet children(id)}<input {id} class="input mono" bind:value={p!.scopes} />{/snippet}</Field>
            {#if p.profile !== "entra"}<Field label={t("identity.claim_groups")}>{#snippet children(id)}<input {id} class="input mono" bind:value={p!.claimGroups} />{/snippet}</Field>{/if}
            <Field label={t("identity.claim_username")}>{#snippet children(id)}<input {id} class="input mono" bind:value={p!.claimUsername} />{/snippet}</Field>
            <Field label={t("identity.claim_name")}>{#snippet children(id)}<input {id} class="input mono" bind:value={p!.claimName} />{/snippet}</Field>
            <Field label={t("identity.claim_email")}>{#snippet children(id)}<input {id} class="input mono" bind:value={p!.claimEmail} />{/snippet}</Field>
            <Field label={t("identity.skew")}>{#snippet children(id)}<div class="with-unit"><input {id} class="input" type="number" min="0" max="120" bind:value={p!.skewSeconds} /><span class="unit">{t("unit.seconds")}</span></div>{/snippet}</Field>
            <Field label={t("identity.max_hours")} error={form.errors.maxSessionHours}>{#snippet children(id)}<div class="with-unit"><input {id} class="input" type="number" min="1" max="720" bind:value={hours} /><span class="unit">{t("unit.hours")}</span></div>{/snippet}</Field>
          </div>
        {/if}
      </section>
      {#if steps.length > 0}<section class="card"><h2>{t("check.title")}</h2><Steps {steps} /><p class="muted small last">{t("check.last", { date: dateTime(result.checkedAt) })}</p></section>{/if}
      <SetupPanel provider={p} base={v.provider.publicUrl} />
    </div>
    <section>
      <h2 class="section-title gap">{t("identity.permissions")}</h2>
      <Table id="mappings" rows={v.mappings} {columns} {cell} key={(m) => String(m.id)} empty={t("identity.no_mappings")} bind:selected onrow={(m) => { editing = m; dialog = "mapping"; }} actions={[
        { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove },
        { id: "create", label: t("identity.mapping_create"), icon: Plus, primary: true, disabled: v.provider.status === "none", run: () => { editing = null; dialog = "mapping"; } }]} />
    </section>
    <section class="card local">
      <h2>{t("identity.local_login")}</h2>
      <div class="line-row"><input class="input mono" readonly value={localUrl} aria-label={t("identity.local_login")} /><button type="button" class="btn square" aria-label={t("common.copy")} title={t("common.copy")} onclick={() => copy(localUrl, t("common.copied"))}><Copy class="icon" /></button></div>
    </section>
  </div>
  {#if dialog === "mapping"}<MappingDialog mapping={editing} provider={v.provider} onclose={() => (dialog = "")} ondone={take} />{/if}
  {#if dialog === "provision"}<ProvisionDialog mappings={v.mappings} onclose={() => (dialog = "")} />{/if}
  {#if dialog === "orphans"}<OrphansDialog onclose={() => (dialog = "")} />{/if}
{/if}

<style>
  .indent { padding: .2rem 0 .5rem 1.6rem; display: grid; gap: .5rem; }
  .short { max-width: 12rem; }
  .gap { margin-bottom: .7rem; }
  .last { margin-top: .8rem; }
  .local .line-row { max-width: 560px; }
</style>
