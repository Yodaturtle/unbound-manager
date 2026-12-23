<script lang="ts">
  import Check from "../components/Check.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Select from "../components/Select.svelte";
  import Suggest from "../components/Suggest.svelte";
  import { api } from "../lib/api";
  import { kinds, type Entry, type IdentityView, type Mapping, type ProviderView } from "../lib/identity";
  import { t } from "../lib/i18n.svelte";
  import { Form, toasts } from "../lib/ui.svelte";

  let { mapping, provider, onclose, ondone }: { mapping: Mapping | null; provider: ProviderView; onclose: () => void; ondone: (v: IdentityView) => void } = $props();
  // svelte-ignore state_referenced_locally
  let m = $state<Mapping>(mapping ? { ...mapping } : { id: 0, kind: kinds[provider.profile][0], externalId: "", name: "", subgroups: true, role: "viewer", status: "" });
  // svelte-ignore state_referenced_locally
  let manual = $state(!provider.directory);
  let catalog = $state<Entry[]>([]);
  let dirty = $state(false);
  const form = new Form(["name", "kind", "role"]);
  const change = () => { dirty = true; };
  $effect(() => { if (provider.directory) api.get<Entry[]>("/identity/catalog").then((c) => (catalog = c), (e) => toasts.error(e)); });

  const label = (e: Entry) => e.path || e.name;
  const short = (p: string) => { const parts = p.split("/").filter(Boolean); return parts.length > 3 ? `…/${parts.slice(-2).join("/")}` : p; };
  let groups = $derived(kinds[provider.profile].map((k) => ({ label: t(`identity.kind.${k}`), items: catalog.filter((e) => e.kind === k).map((e) => ({ key: `${k}|${e.id}`, label: short(label(e)), detail: label(e) === short(label(e)) ? undefined : label(e), value: label(e) })) })));

  async function save() {
    const ok = await form.run(async () => { ondone(await api.post<IdentityView>("/identity/mappings", m)); toasts.add(t("common.saved")); });
    if (ok) onclose();
  }
</script>

<Dialog title={t(mapping ? "identity.mapping_edit" : "identity.mapping_create")} submit={mapping ? t("common.save") : t("common.add")} {dirty} {form} onsubmit={save} {onclose}>
  {#if provider.directory}<Check label={t("identity.manual")} bind:checked={manual} />{/if}
  {#if manual}
    <div class="cols">
      <Field label={t("common.type")}>{#snippet children(id)}<Select {id} bind:value={m.kind} onchange={change} options={kinds[provider.profile].map((k) => ({ value: k, label: t(`identity.kind.${k}`) }))} />{/snippet}</Field>
      <Field label={t("identity.name_path")} error={form.errors.name}>{#snippet children(id)}<input {id} class="input" bind:value={m.name} data-autofocus autocomplete="off" oninput={() => { m.externalId = ""; m.status = ""; change(); }} />{/snippet}</Field>
    </div>
  {:else}
    <Field label={t("identity.entry")} error={form.errors.name}>
      {#snippet children(id)}<Suggest {id} bind:value={m.name} {groups} autofocus placeholder={t("common.search")} oninput={() => { m.externalId = ""; m.status = ""; change(); }} onpick={(i) => { const [kind, ...rest] = i.key.split("|"); m.kind = kind; m.externalId = rest.join("|"); m.status = "linked"; change(); }} />{/snippet}
    </Field>
  {/if}
  {#if m.kind === "group" && provider.profile === "keycloak"}<Check label={t("identity.subgroups")} bind:checked={m.subgroups} onchange={change} />{/if}
  <Field label={t("user.role")} error={form.errors.role}>{#snippet children(id)}<Select {id} bind:value={m.role} onchange={change} options={["viewer", "editor", "admin"].map((r) => ({ value: r, label: t(`role.${r}`) }))} />{/snippet}</Field>
</Dialog>
