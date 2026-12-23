<script lang="ts">
  import Eraser from "@lucide/svelte/icons/eraser";
  import Play from "@lucide/svelte/icons/play";
  import RotateCw from "@lucide/svelte/icons/rotate-cw";
  import Square from "@lucide/svelte/icons/square";
  import Lookup from "../components/Lookup.svelte";
  import Page from "../components/Page.svelte";
  import Queries from "../components/Queries.svelte";
  import RawTable from "../components/RawTable.svelte";
  import Statistics from "../components/Statistics.svelte";
  import Tabs from "../components/Tabs.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import { confirm, toasts, type Action } from "../lib/ui.svelte";

  let { tab }: { tab: string } = $props();
  let busy = $state(false);
  let fire = $derived(app.state.backend === "opnsense");
  async function control(action: string) {
    if (action !== "flush" && action !== "start" && !(await confirm.ask({ title: t(`service.${action}_title`), text: t("service.interruption"), action: t(`service.${action}`), danger: action === "stop" }))) return;
    busy = true;
    try {
      if (action === "flush") await api.post("/service/flush", { name: "" });
      else await api.post("/service/control", { action });
      toasts.add(t(`service.${action}_done`));
    } catch (e) { toasts.error(e); }
    busy = false;
    await app.refresh();
  }
  let actions = $derived<Action[]>([
    ...(app.can("admin") && fire ? [{ id: "stop", label: t("service.stop"), icon: Square, danger: true, disabled: busy, run: () => control("stop") }, { id: "start", label: t("service.start"), icon: Play, disabled: busy, run: () => control("start") }] : []),
    ...(app.can("admin") ? [{ id: "restart", label: t("service.restart"), icon: RotateCw, disabled: busy, run: () => control("restart") }] : []),
    ...(app.can("editor") ? [{ id: "flush", label: t("service.flush"), icon: Eraser, disabled: busy, run: () => control("flush") }] : []),
  ]);
  let tabs = $derived([
    { id: "lookup", label: t("lookup.title") },
    { id: "statistics", label: t("stats.title") },
    ...(app.can("editor") ? [{ id: "data", label: t("table.title") }] : []),
    ...(fire && app.can("admin") ? [{ id: "queries", label: t("query.title") }] : []),
  ]);
</script>

<Page title={t("nav.diagnostics")} actions={app.state.backend ? actions : []}>
  {#if app.state.backend}
    <div>
      <Tabs {tabs} label={t("nav.diagnostics")} active={tab || "lookup"} onselect={(id) => router.go(id === "lookup" ? "/diagnostics" : `/diagnostics/${id}`, true)} />
      {#if tab === "statistics"}<Statistics />
      {:else if tab === "data"}{#key app.state.backend}<RawTable />{/key}
      {:else if tab === "queries"}<Queries />
      {:else}<Lookup />{/if}
    </div>
  {/if}
</Page>
