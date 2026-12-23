<script lang="ts">
  import AddressList from "../components/AddressList.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { fullName, isIPv4, normalizeIPv6, replaceAddress } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import { Form } from "../lib/ui.svelte";

  // Replaces an address in all records and in the template that contains it.
  let { from, onclose, ondone }: { from: string; onclose: () => void; ondone?: () => void } = $props();

  let four = $derived(isIPv4(from));
  let values = $state([""]);
  const form = new Form(["ipv4", "ipv6"]);
  let affected = $derived(replaceAddress(app.state, from, "").records!.update!);
  let templates = $derived(app.state.templates.filter((x) => x.ipv4 === from || x.ipv6 === from));

  async function save() {
    const to = four ? values[0].trim() : normalizeIPv6(values[0]);
    if (four ? !isIPv4(to) : !to) return form.fail(four ? "ipv4" : "ipv6", four ? "invalid_ipv4" : "invalid_ipv6");
    const ok = await form.run(async () => {
      for (const x of templates) await api.post("/templates", { ...x, ipv4: x.ipv4 === from ? to : x.ipv4, ipv6: x.ipv6 === from ? to : x.ipv6 });
      await app.change(replaceAddress(app.state, from, to));
    });
    if (ok) { onclose(); ondone?.(); }
  }
</script>

<Dialog title={t("address.replace")} submit={t("address.replace_action")} {form} onsubmit={save} {onclose}>
  <Field label={t("address.current")}>{#snippet children(id)}<input {id} class="input mono" value={from} disabled />{/snippet}</Field>
  <Field label={t("address.new")} error={form.errors.ipv4 || form.errors.ipv6}>
    {#snippet children(id)}<AddressList {id} bind:values family={four ? 4 : 6} autofocus />{/snippet}
  </Field>
  <div>
    <p class="label">{t("address.affected", { number: affected.length + templates.length })}</p>
    <div class="chips affected">
      {#each affected.slice(0, 40) as r (r.id)}<span class="chip">{fullName(r.host, r.zone)}</span>{/each}
      {#each templates as x (x.id)}<span class="chip">{t("terms.template")}: {x.name}</span>{/each}
      {#if affected.length > 40}<span class="muted">{t("common.more_items", { number: affected.length - 40 })}</span>{/if}
    </div>
  </div>
</Dialog>

<style>.affected { margin-top: .4rem; }</style>
