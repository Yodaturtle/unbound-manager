<script lang="ts">
  import { api, bodyOf } from "../lib/api";
  import { errorText, t } from "../lib/i18n.svelte";
  import type { Option } from "../lib/types";
  import { Form, toasts } from "../lib/ui.svelte";
  import ActionBar from "./ActionBar.svelte";
  import Check from "./Check.svelte";
  import Chips from "./Chips.svelte";
  import Field from "./Field.svelte";
  import Note from "./Note.svelte";
  import Select from "./Select.svelte";

  // The options of the DNS service. The backend describes them.
  let schema = $state.raw<Option[]>([]);
  let values = $state<Record<string, any>>({});
  let stored = $state.raw<Record<string, any>>({});
  let advanced = $state(false);
  let failed = $state("");
  const form = new Form([]);

  async function load() {
    try {
      const r = await api.get<{ schema: Option[]; values: Record<string, any> }>("/service/options");
      schema = r.schema;
      stored = r.values;
      values = structuredClone(r.values);
      failed = "";
    } catch (e) { failed = errorText(bodyOf(e)); }
  }
  $effect(() => void load());

  const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  let changed = $derived(schema.filter((o) => !same(values[o.key], stored[o.key])));
  let groups = $derived([...new Set(schema.map((o) => o.group))].map((g) => ({ id: g, options: schema.filter((o) => o.group === g && (advanced || !o.advanced || changed.includes(o)) && (!o.showIf || values[o.showIf])) })).filter((g) => g.options.length > 0));
  const key = (k: string) => k.replaceAll(".", "_");
  let errors = $state<Record<string, string>>({});

  async function save() {
    errors = {};
    form.clear();
    form.busy = true;
    try {
      await api.put("/service/options", Object.fromEntries(changed.map((o) => [o.key, values[o.key] ?? null])));
      toasts.add(t("common.saved"));
      await load();
    } catch (e) {
      const b = bodyOf(e);
      if (b.field && schema.some((o) => o.key === b.field)) errors = { [b.field]: errorText(b) };
      else form.general = errorText(b);
    } finally { form.busy = false; }
  }
</script>

{#if failed}<Note tone="bad">{failed}</Note>
{:else if schema.length > 0}
  <div class="stack">
    <div class="tools">
      <Check label={t("option.advanced")} bind:checked={advanced} />
      <ActionBar end actions={[
        { id: "reset", label: t("common.reset"), disabled: changed.length === 0 || form.busy, run: () => { values = structuredClone($state.snapshot(stored)); errors = {}; form.clear(); } },
        { id: "save", label: t("common.save"), primary: true, disabled: changed.length === 0 || form.busy, run: save },
      ]} />
    </div>
    {#if form.general}<Note tone="bad">{form.general}</Note>{/if}
    <div class="grid-2">
      {#each groups as g (g.id)}
        <section class="card form">
          <h2>{t(`option.group.${g.id}`)}</h2>
          {#each g.options as o (o.key)}
            {const label = $derived(t(`option.name.${key(o.key)}`))}
            {#if o.type === "bool"}<Check {label} bind:checked={values[o.key]} />
            {:else}
              <Field {label} error={errors[o.key]}>
                {#snippet children(id)}
                  {#if o.type === "select"}<Select {id} {label} bind:value={values[o.key]} options={(o.choices ?? []).map((c) => ({ value: c, label: t(`option.choice.${key(o.key)}.${c}`) }))} />
                  {:else if o.type === "int"}
                    <div class="with-unit"><input {id} class="input" type="number" min={o.min} max={o.max} placeholder={o.optional ? t("option.automatic") : ""} bind:value={values[o.key]} />{#if o.unit}<span class="unit">{t(`unit.${o.unit}`)}</span>{/if}</div>
                  {:else if o.type === "text"}<input {id} class="input" bind:value={values[o.key]} autocomplete="off" spellcheck="false" />
                  {:else}<Chips {id} bind:values={values[o.key]} />{/if}
                {/snippet}
              </Field>
            {/if}
          {/each}
        </section>
      {/each}
    </div>
  </div>
{/if}
