<script lang="ts">
  import CircleAlert from "@lucide/svelte/icons/circle-alert";
  import CircleCheck from "@lucide/svelte/icons/circle-check";
  import CircleMinus from "@lucide/svelte/icons/circle-minus";
  import CircleX from "@lucide/svelte/icons/circle-x";
  import { errorText, t } from "../lib/i18n.svelte";
  import type { ErrorBody } from "../lib/types";
  export interface StepView { key: string; status: "ok" | "failed" | "warning" | "skipped"; error?: ErrorBody; params?: Record<string, unknown> }
  let { steps }: { steps: StepView[] } = $props();
</script>

<ul>
  {#each steps as s (s.key)}
    <li class={s.status}>
      {#if s.status === "ok"}<CircleCheck class="icon" />{:else if s.status === "failed"}<CircleX class="icon" />{:else if s.status === "warning"}<CircleAlert class="icon" />{:else}<CircleMinus class="icon" />{/if}
      <span>{t(`check.${s.key}`)}{#if s.params?.count !== undefined && s.status !== "failed"}<span class="muted">{" · "}{t("check.count", { number: s.params.count })}</span>{/if}
        {#if s.error}<small>{errorText(s.error)}</small>{/if}</span>
    </li>
  {/each}
</ul>

<style>
  ul { list-style: none; margin: 0; padding: 0; display: grid; gap: .5rem; }
  li { display: flex; gap: .6rem; align-items: flex-start; font-size: 13.5px; }
  li :global(.icon) { margin-top: 2px; }
  .ok :global(.icon) { color: var(--ok); }
  .failed :global(.icon) { color: var(--bad); }
  .warning :global(.icon) { color: var(--warn); }
  .skipped :global(.icon) { color: var(--muted); }
  small { display: block; color: var(--muted); font-size: 12.5px; overflow-wrap: anywhere; }
</style>
