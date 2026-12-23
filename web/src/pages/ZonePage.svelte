<script lang="ts">
  import Settings2 from "@lucide/svelte/icons/settings-2";
  import Aliases from "../components/Aliases.svelte";
  import Leases from "../components/Leases.svelte";
  import Names from "../components/Names.svelte";
  import Page from "../components/Page.svelte";
  import Records from "../components/Records.svelte";
  import Tabs from "../components/Tabs.svelte";
  import ZoneDialog from "../dialogs/ZoneDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";

  let { name, tab }: { name: string; tab: string } = $props();
  let zone = $derived(app.state.zones.find((z) => z.name === name));
  let editing = $state(false);
  let tabs = $derived([
    { id: "names", label: t("name.tab"), count: app.names.filter((n) => n.zone === name).length },
    { id: "records", label: t("name.records"), count: zone?.records ?? 0 },
    { id: "aliases", label: t("terms.aliases"), count: zone?.aliases ?? 0 },
    ...(app.state.backend === "opnsense" ? [{ id: "leases", label: t("lease.title") }] : []),
  ]);
  const go = (id: string) => router.go(`/zones/${encodeURIComponent(name)}${id === "names" ? "" : `/${id}`}`, true);
</script>

<Page title={name} crumb={{ href: "/zones", label: t("terms.zones") }} actions={zone && app.can("editor") ? [{ id: "edit", label: t("zone.edit"), icon: Settings2, run: () => (editing = true) }] : []}>
  {#if zone}
    <div>
      <Tabs {tabs} active={tab || "names"} onselect={go} label={name} />
      {#if tab === "records"}<Records zone={name} />
      {:else if tab === "aliases"}<Aliases zone={name} />
      {:else if tab === "leases"}<Leases zone={name} />
      {:else}<Names zone={name} />{/if}
    </div>
  {:else if app.loaded}<div class="empty">{t("zone.unknown")}</div>{/if}
</Page>
{#if editing && zone}<ZoneDialog {zone} onclose={() => (editing = false)} ondone={(n) => router.go(n ? `/zones/${encodeURIComponent(n)}` : "/zones", true)} />{/if}
