<script lang="ts">
  import Leases from "../components/Leases.svelte";
  import Page from "../components/Page.svelte";
  import Records from "../components/Records.svelte";
  import Tabs from "../components/Tabs.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  let { tab }: { tab: string } = $props();
</script>

<Page title={t("nav.records")}>
  <div>
    {#if app.state.backend === "opnsense"}
      <Tabs label={t("nav.records")} active={tab || "records"} onselect={(id) => router.go(id === "records" ? "/records" : `/records/${id}`, true)} tabs={[{ id: "records", label: t("name.records"), count: app.state.records.length }, { id: "leases", label: t("lease.title") }]} />
    {/if}
    {#if tab === "leases"}<Leases />{:else}<Records />{/if}
  </div>
</Page>
