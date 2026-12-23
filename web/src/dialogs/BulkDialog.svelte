<script lang="ts">
  import Check from "../components/Check.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Select from "../components/Select.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { DnsRecord } from "../lib/types";
  import { Form } from "../lib/ui.svelte";

  let { records, onclose }: { records: DnsRecord[]; onclose: () => void } = $props();

  let setState = $state(false);
  let enabled = $state("on");
  let setTtl = $state(false);
  let ttlMode = $state("default");
  let ttl = $state(app.state.defaultTtl);
  let setPtr = $state(false);
  let ptr = $state("on");
  let setText = $state(false);
  let description = $state("");
  const form = new Form(["ttl"]);

  async function save() {
    const update = records.map((r) => ({
      ...r,
      enabled: setState ? enabled === "on" : r.enabled,
      ttl: setTtl ? (ttlMode === "own" ? Number(ttl) : null) : r.ttl,
      ptr: setPtr && (r.type === "A" || r.type === "AAAA") ? ptr === "on" : r.ptr,
      description: setText ? description.trim() : r.description,
    }));
    if (await form.run(() => app.change({ records: { update } }))) onclose();
  }
  const onOff = () => [{ value: "on", label: t("common.on") }, { value: "off", label: t("common.off") }];
</script>

<Dialog title={t("bulk.title", { number: records.length })} size="s" submit={t("common.apply")} disabled={!setState && !setTtl && !setPtr && !setText} {form} onsubmit={save} {onclose}>
  <Check label={t("bulk.state")} bind:checked={setState} />
  {#if setState}<Select label={t("bulk.state")} bind:value={enabled} options={[{ value: "on", label: t("common.enabled") }, { value: "off", label: t("common.disabled") }]} />{/if}
  <Check label={t("ttl.label")} bind:checked={setTtl} />
  {#if setTtl}
    <div class="cols">
      <Select label={t("ttl.label")} bind:value={ttlMode} options={[{ value: "default", label: t("ttl.default") }, { value: "own", label: t("ttl.individual") }]} />
      {#if ttlMode === "own"}<Field label={t("ttl.label")} error={form.errors.ttl}>{#snippet children(id)}<div class="with-unit"><input {id} class="input" type="number" min="0" bind:value={ttl} /><span class="unit">{t("unit.seconds")}</span></div>{/snippet}</Field>{/if}
    </div>
  {/if}
  <Check label={t("record.ptr")} bind:checked={setPtr} />
  {#if setPtr}<Select label={t("record.ptr")} bind:value={ptr} options={onOff()} />{/if}
  <Check label={t("common.description")} bind:checked={setText} />
  {#if setText}<input class="input" aria-label={t("common.description")} maxlength="200" bind:value={description} />{/if}
</Dialog>
