<script lang="ts">
  import Forwards from "../components/Forwards.svelte";
  import OptionForm from "../components/OptionForm.svelte";
  import Page from "../components/Page.svelte";
  import Tabs from "../components/Tabs.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import { toasts } from "../lib/ui.svelte";

  let { tab }: { tab: string } = $props();
  let busy = $state(false);
  let ready = $derived(app.state.forwards.some((f) => f.enabled && !f.domain));

  async function setMode(mode: string) {
    busy = true;
    try { await api.put("/service/mode", { mode }); toasts.add(t("common.saved")); } catch (e) { toasts.error(e); }
    await app.refresh();
    busy = false;
  }
</script>

<Page title={t("nav.resolver")}>
  <div>
    <Tabs label={t("nav.resolver")} active={tab || "mode"} onselect={(id) => router.go(id === "mode" ? "/resolver" : `/resolver/${id}`, true)} tabs={[{ id: "mode", label: t(app.state.backend === "resolver" ? "mode.title" : "forward.title") }, { id: "options", label: t("option.title") }]} />
    {#if tab === "options"}{#key app.state.backend}<OptionForm />{/key}
    {:else}
      <div class="stack">
        {#if app.state.backend === "resolver"}
          <div class="grid-2" role="radiogroup" aria-label={t("mode.title")}>
            {#each ["recursive", "forward"] as mode (mode)}
              <label class={["card mode", { on: app.state.mode === mode, locked: mode === "forward" && !ready }]}>
                <input type="radio" name="mode" value={mode} checked={app.state.mode === mode} disabled={busy || (mode === "forward" && !ready)} onchange={() => setMode(mode)} />
                <span><b>{t(`mode.${mode}`)}</b><small class="muted">{t(mode === "forward" && !ready ? "mode.forward_missing" : `mode.${mode}_detail`)}</small></span>
              </label>
            {/each}
          </div>
        {/if}
        <div>
          {#if app.state.backend === "resolver"}<h2 class="section-title title">{t("forward.title")}</h2>{/if}
          <Forwards />
        </div>
      </div>
    {/if}
  </div>
</Page>

<style>
  .mode { display: flex; gap: .8rem; align-items: center; cursor: pointer; }
  .mode:hover { border-color: var(--line-strong); }
  .mode.on { border-color: var(--accent); }
  .mode.locked { cursor: default; }
  .mode b { display: block; font-weight: 650; color: var(--strong); }
  .title { margin-bottom: .7rem; }
</style>
