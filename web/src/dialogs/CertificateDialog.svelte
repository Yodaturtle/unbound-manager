<script lang="ts">
  import Dialog from "../components/Dialog.svelte";
  import { api, bodyOf } from "../lib/api";
  import { date, t } from "../lib/i18n.svelte";
  import type { Certificate } from "../lib/types";
  import { Form } from "../lib/ui.svelte";

  let { url, onclose, ondone }: { url: string; onclose: () => void; ondone: () => void } = $props();
  let c = $state<Certificate | null>(null);
  const form = new Form([]);
  $effect(() => { api.post<Certificate>("/certificates/fetch", { url }).then((r) => (c = r), (e) => form.show(bodyOf(e))); });
  async function save() {
    if (await form.run(() => api.post("/certificates/confirm", { url, fingerprint: c!.fingerprint }))) { onclose(); ondone(); }
  }
</script>

<Dialog title={t("certificate.confirm")} size="s" submit={t("certificate.trust")} disabled={!c} {form} onsubmit={save} {onclose}>
  {#if c}
    <dl class="facts">
      <dt>{t("connection.url")}</dt><dd>{url}</dd>
      <dt>{t("certificate.subject")}</dt><dd>{c.subject}</dd>
      <dt>{t("certificate.issuer")}</dt><dd>{c.issuer}</dd>
      <dt>{t("certificate.expires")}</dt><dd>{date(c.notAfter)}</dd>
      <dt>{t("certificate.fingerprint")}</dt><dd class="mono">{c.fingerprint}</dd>
    </dl>
  {/if}
</Dialog>
