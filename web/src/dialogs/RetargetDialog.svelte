<script lang="ts">
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Suggest from "../components/Suggest.svelte";
  import { app } from "../lib/app.svelte";
  import { fullName } from "../lib/dns";
  import { t } from "../lib/i18n.svelte";
  import type { Alias } from "../lib/types";
  import { Form } from "../lib/ui.svelte";
  import { targetGroups } from "./targets";

  let { aliases, onclose }: { aliases: Alias[]; onclose: () => void } = $props();
  let target = $state("");
  const form = new Form(["target"]);
  async function save() {
    if (!target.trim()) return form.fail("target", "required");
    if (await form.run(() => app.change({ aliases: { update: aliases.map((a) => ({ ...a, target: target.trim().toLowerCase() })) } }))) onclose();
  }
</script>

<Dialog title={t("alias.retarget")} submit={t("common.apply")} {form} onsubmit={save} {onclose}>
  <Field label={t("alias.target")} error={form.errors.target}>
    {#snippet children(id)}<Suggest {id} bind:value={target} groups={targetGroups()} autofocus placeholder={t("alias.target_placeholder")} />{/snippet}
  </Field>
  <div class="chips">{#each aliases.slice(0, 40) as a (a.id)}<span class="chip">{fullName(a.host, a.zone)}</span>{/each}{#if aliases.length > 40}<span class="muted">{t("common.more_items", { number: aliases.length - 40 })}</span>{/if}</div>
</Dialog>
