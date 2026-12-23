<script lang="ts">
  import CopyIcon from "@lucide/svelte/icons/copy";
  import Minus from "@lucide/svelte/icons/minus";
  import Plus from "@lucide/svelte/icons/plus";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import AddressList from "../components/AddressList.svelte";
  import Check from "../components/Check.svelte";
  import Chips from "../components/Chips.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Suggest from "../components/Suggest.svelte";
  import TtlField from "../components/TtlField.svelte";
  import Self from "./NameDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { changeCount, fullName, hostName, isIPv4, nameChanges, normalizeIPv6, splitName, type NameEntry } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Template } from "../lib/types";
  import { confirm, Form, type Action } from "../lib/ui.svelte";

  // Creates or edits a name with everything that belongs to it.
  interface Props { entry?: NameEntry | null; zone?: string; address?: string; copy?: boolean; onclose: () => void }
  let { entry = null, zone = "", address = "", copy = false, onclose }: Props = $props();

  // svelte-ignore state_referenced_locally
  const before = copy ? null : entry;
  // svelte-ignore state_referenced_locally
  const source = entry;
  const records = source?.records ?? [];
  const values = (type: string) => records.filter((r) => r.type === type).map((r) => r.value);
  const list = (v: string[]) => (v.length > 0 ? v : [""]);
  const first = records.find((r) => r.type === "A" || r.type === "AAAA") ?? records[0];

  let host = $state(before ? before.host || "@" : source && source.records.every((r) => !r.id) ? source.host : "");
  // svelte-ignore state_referenced_locally
  let zoneName = $state(source?.zone ?? (zone || (app.zoneNames.length === 1 ? app.zoneNames[0] : "")));
  // svelte-ignore state_referenced_locally
  let ipv4 = $state(list(source ? values("A") : isIPv4(address) ? [address] : []));
  // svelte-ignore state_referenced_locally
  let ipv6 = $state(list(source ? values("AAAA") : normalizeIPv6(address) ? [normalizeIPv6(address)] : []));
  let withMx = $state(values("MX").length > 0);
  let mx = $state(records.filter((r) => r.type === "MX").map((r) => ({ priority: r.priority, target: r.value })));
  let withTxt = $state(values("TXT").length > 0);
  let txt = $state(list(values("TXT")));
  let aliases = $state((before?.aliases ?? []).map((a) => fullName(a.host, a.zone)));
  let ttl = $state<number | null>(first?.ttl ?? null);
  let ptr = $state(first && (first.type === "A" || first.type === "AAAA") ? first.ptr : true);
  let enabled = $state(source?.enabled ?? true);
  let description = $state(first?.description ?? "");

  let dirty = $state(false);
  let touched = $state<Record<string, boolean>>({});
  let chips = $state<Chips>();
  const form = new Form(["host", "zone", "ipv4", "ipv6", "value", "priority", "ttl", "target"]);
  const change = () => { dirty = true; };

  let cleanHost = $derived(host.trim().replace(/\.+$/, "") === "@" ? "" : host.trim().toLowerCase().replace(/\.+$/, ""));
  let preview = $derived(zoneName ? fullName(cleanHost, zoneName.trim()) : "");
  let zones = $derived([{ label: t("terms.zones"), items: app.state.zones.map((z) => ({ key: z.name, label: z.name, detail: z.description, value: z.name })) }]);
  let mailHosts = $derived([{ label: t("suggest.in_use"), items: app.names.filter((n) => n.records.some((r) => r.type === "A" || r.type === "AAAA")).map((n) => ({ key: n.name, label: n.name, value: n.name })) }]);

  /** A complete name in the host field moves its zone to the other field. */
  function splitHost() {
    const typed = host.trim().toLowerCase().replace(/\.+$/, "");
    if (!typed.includes(".")) return;
    const p = splitName(typed, app.zoneNames);
    if (app.zoneNames.includes(p.zone)) { host = p.host || "@"; zoneName = p.zone; }
    else if (!zoneName) { host = p.host; zoneName = p.zone; }
  }
  function useTemplate(x: Template) {
    if (x.ipv4 && !ipv4.some((v) => v.trim())) ipv4 = [x.ipv4];
    if (x.ipv6 && !ipv6.some((v) => v.trim())) ipv6 = [x.ipv6];
    if (x.ttl !== null && ttl === null) { ttl = x.ttl; touched.ttl = true; }
  }
  function cleanAlias(raw: string): string {
    const n = raw.trim().toLowerCase().replace(/\.+$/, "");
    if (!hostName.test(n)) return "";
    return n.includes(".") || !zoneName.trim() ? n : fullName(n, zoneName.trim());
  }

  async function save() {
    splitHost();
    form.clear();
    const a = ipv4.map((v) => v.trim()).filter(Boolean);
    const aaaa = ipv6.map((v) => v.trim()).filter(Boolean);
    if (!zoneName.trim()) form.fail("zone", "invalid_zone");
    if (!host.trim()) form.fail("host", "required");
    if (a.some((v) => !isIPv4(v))) form.fail("ipv4", "invalid_ipv4");
    if (aaaa.some((v) => !normalizeIPv6(v))) form.fail("ipv6", "invalid_ipv6");
    const mail = withMx ? mx.filter((m) => m.target.trim()) : [];
    const text = withTxt ? txt.filter((v) => v !== "") : [];
    if (!form.failed && a.length + aaaa.length + mail.length + text.length === 0) form.fail("ipv4", "address_required");
    if (chips && !chips.flush()) form.fail("target", "invalid_host");
    if (form.failed) return;
    const next = {
      host: cleanHost, zone: zoneName.trim().toLowerCase().replace(/\.+$/, ""), ipv4: [...new Set(a)], ipv6: [...new Set(aaaa.map(normalizeIPv6))],
      mx: mail.map((m) => ({ priority: Number(m.priority) || 0, target: m.target.trim() })), txt: text, aliases: aliases.map(cleanAlias), ttl, ptr, enabled, description: description.trim(),
    };
    const untouched = (["ttl", "ptr", "enabled", "description"] as const).filter((k) => before && !touched[k]);
    const changes = nameChanges(before, next, [...app.zoneNames, next.zone], untouched);
    if (changeCount(changes) === 0) return onclose();
    const parallel = !before && app.names.find((n) => n.name === fullName(next.host, next.zone));
    if (parallel && !(await confirm.ask({ title: t("record.exists_title", { name: parallel.name }), items: parallel.records.map((r) => `${r.type} ${r.value}`), action: t("record.exists_add") }))) return;
    if (await form.run(() => app.change(changes))) onclose();
  }

  async function remove() {
    const names = before!.aliases.map((a) => fullName(a.host, a.zone));
    if (!(await confirm.ask({ title: t("record.delete_title", { name: before!.name }), text: names.length > 0 ? t("record.delete_aliases") : undefined, items: names, action: t("common.delete"), danger: true }))) return;
    if (await form.run(() => app.change({ records: { delete: before!.records.map((r) => r.id) } }, t("common.deleted")))) onclose();
  }

  let copying = $state(false);
  let actions = $derived<Action[]>(before ? [
    { id: "delete", label: t("common.delete"), icon: Trash2, run: remove, danger: true, disabled: form.busy },
    { id: "copy", label: t("common.duplicate"), icon: CopyIcon, run: () => (copying = true), disabled: dirty },
  ] : []);
</script>

<Dialog title={before ? before.name : t("record.create")} size="l" {actions} submit={before ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  <div class="cols">
    <Field label={t("record.host")} error={form.errors.host}>
      {#snippet children(id)}<input {id} class="input" bind:value={host} data-autofocus autocomplete="off" spellcheck="false" placeholder="nas" oninput={change} onblur={splitHost} />{/snippet}
    </Field>
    <Field label={t("terms.zone")} error={form.errors.zone}>
      {#snippet children(id)}<Suggest {id} bind:value={zoneName} groups={zones} placeholder="home.example.org" oninput={change} onpick={change} />{/snippet}
    </Field>
    <Field label={t("record.ipv4")} error={form.errors.ipv4}>
      {#snippet children(id)}<AddressList {id} bind:values={ipv4} family={4} ontemplate={useTemplate} onchange={change} />{/snippet}
    </Field>
    <Field label={t("record.ipv6")} error={form.errors.ipv6}>
      {#snippet children(id)}<AddressList {id} bind:values={ipv6} family={6} ontemplate={useTemplate} onchange={change} />{/snippet}
    </Field>
    <Field label={t("terms.aliases")} error={form.errors.target} all>
      {#snippet children(id)}<Chips {id} bind:this={chips} bind:values={aliases} clean={cleanAlias} placeholder={t("record.alias_placeholder")} onchange={change} />{/snippet}
    </Field>
  </div>
  {#if preview}<p class="muted small ellipsis">{t("record.full_name")}: <span class="mono">{preview}</span></p>{/if}
  <hr class="rule" />
  <div class="cols">
    <div class="group">
      <Check label={t("common.enabled")} bind:checked={enabled} onchange={() => { touched.enabled = true; change(); }} />
      <Check label={t("record.ptr")} bind:checked={ptr} disabled={cleanHost === "*"} onchange={() => { touched.ptr = true; change(); }} />
      <Check label={t("record.with_mx")} bind:checked={withMx} onchange={(on) => { if (on && mx.length === 0) mx = [{ priority: 10, target: "" }]; change(); }} />
      <Check label={t("record.with_txt")} bind:checked={withTxt} onchange={change} />
    </div>
    <div class="group">
      <TtlField bind:value={ttl} fallback={app.state.zones.find((z) => z.name === zoneName)?.defaultTtl ?? app.state.defaultTtl} error={form.errors.ttl} onchange={() => { touched.ttl = true; change(); }} />
      <Field label={t("common.description")}>
        {#snippet children(id)}<input {id} class="input" maxlength="200" bind:value={description} oninput={() => { touched.description = true; change(); }} />{/snippet}
      </Field>
    </div>
  </div>
  {#if withMx}
    <Field label={t("record.mx")} error={form.errors.value || form.errors.priority}>
      {#snippet children(id)}
        {#each mx as m, i (i)}
          <div class="mx">
            <input class="input" type="number" min="0" max="65535" aria-label={t("record.priority")} title={t("record.priority")} bind:value={m.priority} oninput={change} />
            <Suggest id={i === 0 ? id : undefined} label={t("record.mail_server")} bind:value={m.target} groups={mailHosts} placeholder="mail.example.org" oninput={change} onpick={change} />
            <button type="button" class="btn quiet square" aria-label={t("common.remove")} title={t("common.remove")} disabled={mx.length === 1} onclick={() => { mx = mx.filter((_, x) => x !== i); change(); }}><Minus class="icon" /></button>
            <button type="button" class="btn quiet square" aria-label={t("common.add")} title={t("common.add")} onclick={() => { mx = [...mx, { priority: 10, target: "" }]; change(); }}><Plus class="icon" /></button>
          </div>
        {/each}
      {/snippet}
    </Field>
  {/if}
  {#if withTxt}
    <Field label={t("record.txt")} error={withMx ? "" : form.errors.value}>
      {#snippet children(id)}
        {#each txt as _, i (i)}
          <div class="line-row">
            <input id={i === 0 ? id : undefined} class="input mono" aria-label={t("record.txt")} maxlength="255" bind:value={txt[i]} oninput={change} />
            <button type="button" class="btn quiet square" aria-label={t("common.remove")} title={t("common.remove")} disabled={txt.length === 1} onclick={() => { txt = txt.filter((_, x) => x !== i); change(); }}><Minus class="icon" /></button>
            <button type="button" class="btn quiet square" aria-label={t("common.add")} title={t("common.add")} onclick={() => { txt = [...txt, ""]; change(); }}><Plus class="icon" /></button>
          </div>
        {/each}
      {/snippet}
    </Field>
  {/if}
</Dialog>
{#if copying}<Self {entry} copy onclose={() => { copying = false; onclose(); }} />{/if}

<style>
  .group { display: grid; gap: .5rem; align-content: start; }
  .mx { display: grid; grid-template-columns: 5rem minmax(0, 1fr) auto auto; gap: .5rem; margin-bottom: .4rem; }
</style>
