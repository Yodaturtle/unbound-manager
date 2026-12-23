<script lang="ts">
  import Minus from "@lucide/svelte/icons/minus";
  import Plus from "@lucide/svelte/icons/plus";
  import { app } from "../lib/app.svelte";
  import { addressKey, fullName, templateNames } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Template } from "../lib/types";
  import Suggest, { type Suggestion } from "./Suggest.svelte";

  // One or more addresses of one family, with templates and addresses that
  // are already in use as suggestions.
  interface Props {
    id?: string;
    values: string[];
    family: 4 | 6;
    autofocus?: boolean;
    ontemplate?: (t: Template) => void;
    onchange?: () => void;
  }
  let { id, values = $bindable(), family, autofocus = false, ontemplate, onchange }: Props = $props();

  let templates = $derived(app.state.templates.filter((x) => (family === 4 ? x.ipv4 : x.ipv6)));
  let groups = $derived.by(() => {
    const used = new Map<string, string[]>();
    for (const r of app.state.records) {
      if (r.type !== (family === 4 ? "A" : "AAAA")) continue;
      used.set(r.value, [...(used.get(r.value) ?? []), fullName(r.host, r.zone)]);
    }
    const own = new Set(templates.map((x) => (family === 4 ? x.ipv4 : x.ipv6)));
    const items: Suggestion[] = templates.map((x) => {
      const value = family === 4 ? x.ipv4 : x.ipv6;
      return { key: `t${x.id}`, label: x.name, detail: value, value, search: x.description };
    });
    const rest = [...used].filter(([ip]) => !own.has(ip)).sort((a, b) => addressKey(a[0]).localeCompare(addressKey(b[0])));
    return [
      { label: t("suggest.templates"), items },
      { label: t("suggest.in_use"), items: rest.map(([ip, names]) => ({ key: ip, label: names[0], detail: ip, value: ip, search: names.join(" ") })) },
    ];
  });

  function picked(item: Suggestion) {
    onchange?.();
    const template = templates.find((x) => `t${x.id}` === item.key);
    if (template) ontemplate?.(template);
  }
</script>

<div class="addresses">
  {#each values as _, i (i)}
    <div class="line-row">
      <Suggest id={i === 0 ? id : undefined} label={i === 0 ? undefined : t(family === 4 ? "record.ipv4" : "record.ipv6")} bind:value={values[i]} {groups} mono autofocus={autofocus && i === 0} ghost={templateNames(templates, values[i])} placeholder={family === 4 ? "192.0.2.10" : "2001:db8::10"} onpick={picked} oninput={onchange} />
      {#if values.length > 1}
        <button type="button" class="btn quiet square" aria-label={t("record.remove_address")} title={t("record.remove_address")} onclick={() => { values = values.filter((_, x) => x !== i); onchange?.(); }}><Minus class="icon" /></button>
      {/if}
      {#if i === values.length - 1}
        <button type="button" class="btn quiet square" aria-label={t("record.add_address")} title={t("record.add_address")} disabled={!values[i]?.trim()} onclick={() => (values = [...values, ""])}><Plus class="icon" /></button>
      {/if}
    </div>
  {/each}
</div>

<style>.addresses { display: grid; gap: .4rem; }</style>
