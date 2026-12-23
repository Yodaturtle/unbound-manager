<script lang="ts">
  import { storedError, t } from "../lib/i18n.svelte";
  import type { Sync } from "../lib/types";
  import Badge from "./Badge.svelte";

  let { sync, enabled = true, incomplete = false }: { sync?: Sync; enabled?: boolean; incomplete?: boolean } = $props();
</script>

{#if sync?.state === "error"}<Badge tone="bad" label={t("sync.failed")} title={storedError(sync.error ?? "")} />
{:else if sync?.state === "pending"}<Badge tone="warn" label={t("sync.pending")} />
{:else if !enabled}<Badge label={t("common.disabled")} />
{:else if incomplete}<Badge tone="warn" label={t("alias.incomplete")} />
{:else}<Badge tone="ok" label={t("common.active")} />{/if}
