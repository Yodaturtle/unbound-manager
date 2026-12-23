<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Check from "../components/Check.svelte";
  import Chips from "../components/Chips.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Select from "../components/Select.svelte";
  import Tabs from "../components/Tabs.svelte";
  import { app } from "../lib/app.svelte";
  import { dateTime, errorText, number, t } from "../lib/i18n.svelte";
  import type { Blocklist } from "../lib/types";
  import { confirm, Form, type Action } from "../lib/ui.svelte";
  import { knownLists, type ListSettings } from "./blocklists";
  import { cleanNetwork } from "./networks";

  let { list = null, settings, onclose }: { list?: Blocklist | null; settings: ListSettings; onclose: () => void } = $props();
  const blank: Blocklist = { id: "", enabled: true, name: "", providers: [], urls: [], allow: [], block: [], wildcards: [], networks: [], nxdomain: true, address: "" };
  // svelte-ignore state_referenced_locally
  let b = $state<Blocklist>({ ...blank, ...(list ? $state.snapshot(list) : {}) });
  // One field for exact names and for names with all subdomains ("*.").
  // svelte-ignore state_referenced_locally
  let block = $state([...b.block, ...b.wildcards.map((w) => `*.${w}`)].sort().join("\n"));
  // svelte-ignore state_referenced_locally
  let allow = $state(b.allow.join("\n"));
  // svelte-ignore state_referenced_locally
  let limited = $state(b.networks.length > 0);
  // svelte-ignore state_referenced_locally
  let answer = $state(b.nxdomain ? "nxdomain" : b.address ? "address" : "zero");
  let tab = $state("lists");
  let dirty = $state(false);
  const form = new Form(["name", "urls", "allow", "block", "wildcards", "networks", "address"]);
  const change = () => { dirty = true; };
  let urls = $state<Chips>();
  let networks = $state<Chips>();
  let own = $derived(app.state.backend === "resolver");

  const lines = (s: string) => [...new Set(s.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];
  const cleanUrl = (raw: string) => { try { const u = new URL(raw.trim()); return /^https?:$/.test(u.protocol) ? raw.trim() : ""; } catch { return ""; } };
  let providerNames = $derived(b.providers.map((p) => settings.providers.find((x) => x.id === p)?.name ?? p));

  async function save() {
    form.clear();
    if (urls && !urls.flush()) { tab = "lists"; return form.fail("urls", "invalid_url", { value: "" }); }
    if (networks && !networks.flush()) { tab = "scope"; return form.fail("networks", "networks_required"); }
    const all = lines(block);
    const value = { ...$state.snapshot(b), allow: lines(allow), block: all.filter((x) => !x.startsWith("*.")), wildcards: all.filter((x) => x.startsWith("*.")).map((x) => x.slice(2)), networks: limited ? $state.snapshot(b.networks) : [], nxdomain: answer === "nxdomain", address: answer === "address" ? b.address : "" };
    if (await form.run(() => app.change({ blocklists: list ? { update: [value] } : { create: [value] } }))) return onclose();
    const field = Object.keys(form.errors)[0];
    if (field) tab = ["allow", "block", "wildcards"].includes(field) ? "domains" : ["networks", "address"].includes(field) ? "scope" : "lists";
  }
  async function remove() {
    if (!(await confirm.ask({ title: t("blocklist.delete_title", { name: list!.name }), action: t("common.delete"), danger: true }))) return;
    if (await form.run(() => app.change({ blocklists: { delete: [list!.id] } }, t("common.deleted")))) onclose();
  }
  let actions = $derived<Action[]>(list ? [{ id: "delete", label: t("common.delete"), icon: Trash2, danger: true, run: remove }] : []);
</script>

<Dialog title={list ? list.name : t("blocklist.create")} size="l" {actions} submit={list ? t("common.save") : t("common.create")} {dirty} {form} onsubmit={save} {onclose}>
  <div class="cols">
    <Field label={t("common.name")} error={form.errors.name}>{#snippet children(id)}<input {id} class="input" maxlength="200" data-autofocus bind:value={b.name} oninput={change} />{/snippet}</Field>
    <div class="state"><Check label={t("common.enabled")} bind:checked={b.enabled} onchange={change} /></div>
  </div>
  <div>
    <Tabs label={t("nav.blocklists")} active={tab} onselect={(x) => (tab = x)} tabs={[{ id: "lists", label: t("blocklist.sources"), count: b.urls.length + b.providers.length }, { id: "domains", label: t("blocklist.domains"), count: lines(block).length + lines(allow).length }, { id: "scope", label: t("blocklist.scope") }]} />
    <div class="form" hidden={tab !== "lists"}>
      {#if settings.providers.length > 0}
        <Field label={t("blocklist.providers")}>
          {#snippet children(id)}
            <Chips {id} bind:values={() => providerNames, (v) => { b.providers = v.map((n) => settings.providers.find((x) => x.name === n)?.id ?? n); change(); }} groups={[{ label: "", items: settings.providers.map((p) => ({ key: p.id, label: p.name, detail: p.group, value: p.name })) }]}
              clean={(raw) => settings.providers.find((p) => p.name === raw || p.id === raw)?.name ?? ""} />
          {/snippet}
        </Field>
      {/if}
      <Field label={t("blocklist.urls")} error={form.errors.urls}>
        {#snippet children(id)}<Chips {id} bind:this={urls} bind:values={b.urls} clean={cleanUrl} placeholder="https://" onchange={change} groups={[{ label: "", items: knownLists.map((l) => ({ key: l.url, label: l.name, detail: l.url, value: l.url })) }]} />{/snippet}
      </Field>
      {#if own && b.urls.length > 0}
        <dl class="facts">
          {#each settings.sources.filter((s) => b.urls.includes(s.url)) as s (s.url)}
            <dt class="ellipsis source" title={s.url}>{s.url}</dt><dd>{s.error ? errorText({ code: s.error }) : t("blocklist.source_state", { number: number(s.entries), date: dateTime(s.fetchedAt) })}</dd>
          {/each}
        </dl>
      {/if}
    </div>
    <div class="cols" hidden={tab !== "domains"}>
      <Field label={t("blocklist.block")} error={form.errors.block || form.errors.wildcards}>{#snippet children(id)}<textarea {id} class="input mono tall" bind:value={block} spellcheck="false" placeholder={"ads.example.net\n*.tracker.example.net"} oninput={change}></textarea>{/snippet}</Field>
      <Field label={t("blocklist.exceptions")} error={form.errors.allow}>{#snippet children(id)}<textarea {id} class="input mono tall" bind:value={allow} spellcheck="false" placeholder="shop.example.net" oninput={change}></textarea>{/snippet}</Field>
    </div>
    <div class="form" hidden={tab !== "scope"}>
      <div class="cols">
        <Field label={t("blocklist.answer")}>{#snippet children(id)}<Select {id} bind:value={answer} onchange={change} options={["nxdomain", "zero", "address"].map((x) => ({ value: x, label: t(`blocklist.answers.${x}`) }))} />{/snippet}</Field>
        {#if answer === "address"}<Field label={t("record.ipv4")} error={form.errors.address}>{#snippet children(id)}<input {id} class="input mono" bind:value={b.address} placeholder="192.0.2.80" oninput={change} />{/snippet}</Field>{/if}
      </div>
      <Check label={t("blocklist.limited")} bind:checked={limited} onchange={change} />
      {#if limited}<Field label={t("terms.networks")} error={form.errors.networks}>{#snippet children(id)}<Chips {id} bind:this={networks} bind:values={b.networks} clean={cleanNetwork} placeholder="192.0.2.0/24" onchange={change} />{/snippet}</Field>{/if}
    </div>
  </div>
</Dialog>

<style>
  [hidden] { display: none; }
  .tall { min-height: 340px; }
  .state { align-self: end; padding-bottom: .25rem; }
  .source { max-width: 26rem; }
</style>
