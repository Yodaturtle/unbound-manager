<script lang="ts">
  import Check from "../components/Check.svelte";
  import Chips from "../components/Chips.svelte";
  import Dialog from "../components/Dialog.svelte";
  import Field from "../components/Field.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { Form, toasts } from "../lib/ui.svelte";
  import type { ListSettings } from "./blocklists";
  import { cleanNetwork } from "./networks";

  let { settings, onclose }: { settings: ListSettings; onclose: () => void } = $props();
  // svelte-ignore state_referenced_locally
  let on = $state(settings.schedule !== "");
  // svelte-ignore state_referenced_locally
  let time = $state(settings.schedule || "04:15");
  // svelte-ignore state_referenced_locally
  let targets = $state(settings.targets.split(",").map((x) => x.trim()).filter(Boolean));
  // svelte-ignore state_referenced_locally
  let internal = $state(targets.length > 0);
  let chips = $state<Chips>();
  const form = new Form(["time", "targets"]);
  let own = $derived(app.state.backend === "resolver");

  async function save() {
    if (internal && chips && !chips.flush()) return;
    const body = { schedule: on ? time : "", ...(own ? { targets: internal ? targets.join(",") : "" } : {}) };
    if (await form.run(() => api.put("/blocklists/settings", body))) { toasts.add(t("common.saved")); onclose(); }
  }
</script>

<Dialog title={t("blocklist.schedule")} submit={t("common.save")} {form} onsubmit={save} {onclose}>
  <Check label={t("blocklist.daily")} bind:checked={on} />
  {#if on}<Field label={t("common.time_of_day")} error={form.errors.time}>{#snippet children(id)}<input {id} class="input time" type="time" bind:value={time} required />{/snippet}</Field>{/if}
  {#if own}
    <Check label={t("blocklist.internal")} bind:checked={internal} />
    {#if internal}<Field label={t("blocklist.internal_targets")} error={form.errors.targets}>{#snippet children(id)}<Chips {id} bind:this={chips} bind:values={targets} clean={cleanNetwork} placeholder="192.0.2.0/24" />{/snippet}</Field>{/if}
  {/if}
</Dialog>

<style>.time { max-width: 10rem; }</style>
