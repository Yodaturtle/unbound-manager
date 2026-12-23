<script module lang="ts">
  /** Opens the navigation on small screens. */
  export const navigation = $state({ open: false });
</script>

<script lang="ts">
  import type { Snippet } from "svelte";
  import ChevronLeft from "@lucide/svelte/icons/chevron-left";
  import MenuIcon from "@lucide/svelte/icons/menu";
  import { app } from "../lib/app.svelte";
  import { errorText, t } from "../lib/i18n.svelte";
  import type { Action } from "../lib/ui.svelte";
  import ActionBar from "./ActionBar.svelte";
  import Note from "./Note.svelte";

  let { title, crumb, actions = [], children }: { title: string; crumb?: { href: string; label: string }; actions?: Action[]; children: Snippet } = $props();
  let resolver = $derived(app.state.resolver);
  let sync = $derived(app.state.sync);
</script>

<header class="head">
  <button type="button" class="btn quiet square menu-toggle" aria-label={t("nav.open")} onclick={() => (navigation.open = true)}><MenuIcon class="icon" /></button>
  <div class="head-title">
    {#if crumb}<a class="crumb" href={crumb.href}><ChevronLeft size={13} />{crumb.label}</a>{/if}
    <h1 class="ellipsis" {title}>{title}</h1>
  </div>
  {#if actions.length > 0}<ActionBar {actions} end />{/if}
</header>
<div class="body stack">
  {#if app.offline}<Note tone="bad">{t("errors.server_unreachable")}</Note>{/if}
  {#if sync?.error}<Note tone="bad">{t("backend.opnsense")}: {errorText(sync.error)}</Note>{/if}
  {#if sync && sync.failed > 0}<Note tone="bad">{t("sync.failed_count", { number: sync.failed })}<a class="btn tiny" href="/queue">{t("sync.show")}</a></Note>{/if}
  {#if resolver?.error}<Note tone="bad">{t("backend.resolver")}: {errorText(resolver.error)}</Note>{/if}
  {@render children()}
</div>
