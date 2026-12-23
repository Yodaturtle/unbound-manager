<script lang="ts">
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import Note from "../components/Note.svelte";
  import Select from "../components/Select.svelte";
  import Steps, { type StepView } from "../components/Steps.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import type { CheckStep } from "../lib/types";
  import { Form, toasts } from "../lib/ui.svelte";

  let { target, onclose }: { target: "opnsense" | "resolver"; onclose: () => void } = $props();
  // Moving to the own resolver usually means taking the entries along.
  // svelte-ignore state_referenced_locally
  let transfer = $state(target === "resolver" ? "add" : "none");
  let steps = $state<StepView[]>([]);
  const form = new Form([]);
  let count = $derived(app.state.records.length + app.state.aliases.length);

  async function save() {
    let ok = false;
    await form.run(async () => {
      const r = await api.post<{ ok: boolean; copied: number; steps: CheckStep[] }>("/backend/activate", { target, transfer });
      steps = r.steps.map((s) => ({ key: s.key, status: s.ok ? "ok" : s.warning ? "warning" : "failed", error: s.error, params: s.params }));
      ok = r.ok;
      if (ok) toasts.add(r.copied > 0 ? t("connection.switched_copied", { number: r.copied }) : t("connection.switched"));
    });
    if (ok) { await app.refresh(); onclose(); }
  }
</script>

<Dialog title={t("connection.switch_title", { name: t(`backend.${target}`) })} submit={t("connection.activate")} {form} onsubmit={save} {onclose}>
    <Field label={t("connection.transfer", { number: count })}>
      {#snippet children(id)}<Select {id} bind:value={transfer} options={["none", "add", "replace"].map((x) => ({ value: x, label: t(`connection.transfers.${x}`) }))} />{/snippet}
    </Field>
    {#if transfer === "replace"}<Note tone="warn">{t("connection.replace_warning", { name: t(`backend.${target}`) })}</Note>{/if}
  {#if steps.some((s) => s.status === "failed")}<Note tone="bad">{t("errors.check_failed")}</Note><Steps {steps} />{/if}
</Dialog>
