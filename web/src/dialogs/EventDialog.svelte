<script lang="ts">
  import Dialog from "../components/Dialog.svelte";
  import { flatten, objectName, type AuditEvent } from "../lib/events";
  import { dateTime, t } from "../lib/i18n.svelte";
  let { event, label, onclose }: { event: AuditEvent; label: string; onclose: () => void } = $props();
  let detail = $derived(flatten(event.detail));
</script>

<Dialog title={label} size="m" {onclose}>
  <dl class="facts">
    <dt>{t("common.time")}</dt><dd>{dateTime(event.at)}</dd>
    <dt>{t("terms.user")}</dt><dd>{event.username || "–"}</dd>
    <dt>{t("terms.address")}</dt><dd class="mono">{event.clientIp || "–"}</dd>
    <dt>{t("queue.object")}</dt><dd>{objectName(event) || "–"}</dd>
    {#each detail as [k, v] (k)}<dt class="mono">{k}</dt><dd class="mono">{v}</dd>{/each}
  </dl>
</Dialog>
